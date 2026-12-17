//! Gun transports proxy bytes in a protobuf bytes field over a streaming HTTP/2 POST.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime};

use bytes::{BufMut, Bytes, BytesMut};
use futures_util::StreamExt as _;
use h2::client::ResponseFuture;
pub use h2::ext::GoResponseHeader;
use h2::{RecvStream, SendStream, server};
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, DATE, TE, USER_AGENT, X_CONTENT_TYPE_OPTIONS};
use http::{
    HeaderMap, HeaderValue, Method, Request, Response as HttpResponse, StatusCode, Uri, Version,
};
use http_body_util::{BodyExt as _, Empty, StreamBody};
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use crate::h2stream::pool::{H2Pool, Lease, PendingStream};
use crate::h2stream::{ReceiveBody, WRITE_CHUNK, poll_send_capacity};
use crate::stream_limits::StreamLimits;
use crate::xhttp::{ResponseBody, ServerStream};

pub mod http1;

#[derive(Clone, Debug, Default)]
pub struct GrpcOptions {
    pub service_name: String,
    pub user_agent: String,
    pub ping_interval: Duration,
    pub max_connections: i64,
    pub min_streams: i64,
    pub max_streams: i64,
}

/// Reuses HTTP/2 connections for one outbound proxy.
#[derive(Debug)]
pub struct GrpcClient {
    options: GrpcOptions,
    limits: StreamLimits,
    transports: Mutex<Vec<Arc<GrpcTransport>>>,
}

/// One configured transport can use another physical connection when its peer limits streams.
#[derive(Debug)]
struct GrpcTransport {
    pool: H2Pool,
    streams: Arc<AtomicUsize>,
}

impl GrpcTransport {
    fn new(ping_interval: Duration) -> Self {
        Self {
            pool: H2Pool::new(
                StreamLimits {
                    max_connections: 1,
                    ..Default::default()
                },
                ping_interval,
                h2::client::Builder::new(),
                true,
            ),
            streams: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl Drop for GrpcTransport {
    fn drop(&mut self) {
        self.pool.close();
    }
}

struct ActiveStream(Arc<AtomicUsize>);

impl Drop for ActiveStream {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

struct GrpcLease {
    _carrier: Lease,
    _active: ActiveStream,
}

impl GrpcClient {
    pub fn new(mut options: GrpcOptions) -> Self {
        if options.max_connections == 0 && options.min_streams == 0 && options.max_streams == 0 {
            options.max_connections = 1;
        }
        let limits = StreamLimits {
            max_connections: options.max_connections,
            min_streams: options.min_streams,
            max_streams: options.max_streams,
        };
        Self {
            options,
            limits,
            transports: Mutex::new(Vec::new()),
        }
    }

    /// Uses the same gRPC settings with a separate connection pool.
    pub fn independent(&self) -> Self {
        Self::new(self.options.clone())
    }

    pub async fn open<IO, Dial, Connect>(
        &self,
        authority: &str,
        dial: Dial,
    ) -> io::Result<(GrpcStream, Option<IpAddr>)>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        Dial: Fn() -> Connect,
        Connect: Future<Output = io::Result<(IO, Option<IpAddr>)>>,
    {
        let request = self.request(authority)?;
        let (transport, active) = self.reserve_transport();
        let PendingStream {
            lease,
            response,
            send,
        } = transport.pool.open(request, dial, true).await?;
        let peer = lease.peer();
        let lease = GrpcLease {
            _carrier: lease,
            _active: active,
        };
        Ok((
            GrpcStream::new(
                Sender::Streaming(send),
                Response::Waiting(response),
                Some(lease),
            ),
            peer,
        ))
    }

    fn reserve_transport(&self) -> (Arc<GrpcTransport>, ActiveStream) {
        let mut transports = self
            .transports
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let selected = transports
            .iter()
            .map(|transport| (transport.streams.load(Relaxed), transport))
            .min_by_key(|&(active, _)| active)
            .filter(|&(active, _)| self.limits.reuse(active, transports.len()));
        let transport = if let Some((_, transport)) = selected {
            transport.clone()
        } else {
            let transport = Arc::new(GrpcTransport::new(self.options.ping_interval));
            transports.push(transport.clone());
            transport
        };
        transport.streams.fetch_add(1, Relaxed);
        let active = ActiveStream(transport.streams.clone());
        (transport, active)
    }

    fn request(&self, authority: &str) -> io::Result<Request<()>> {
        let service = if self.options.service_name.is_empty() {
            "GunService"
        } else {
            &self.options.service_name
        };
        let agent = if self.options.user_agent.is_empty() {
            "grpc-go/1.36.0"
        } else {
            &self.options.user_agent
        };
        let uri = Uri::builder()
            .scheme("https")
            .authority(authority)
            .path_and_query(service_path(service))
            .build()
            .map_err(io::Error::other)?;
        Request::builder()
            .method(Method::POST)
            .version(Version::HTTP_2)
            .uri(uri)
            .header(CONTENT_TYPE, "application/grpc")
            .header(USER_AGENT, agent)
            .body(())
            .map_err(io::Error::other)
    }
}

pub fn service_path(service: &str) -> String {
    if service.starts_with('/') {
        service.to_owned()
    } else {
        format!("/{service}/Tun")
    }
}

pub(crate) const HTTP2_MAX_CONCURRENT_STREAMS: u32 = 250;
pub(crate) const HTTP2_RECEIVE_WINDOW: u32 = 1 << 20;
pub(crate) const HTTP2_MAX_FRAME_SIZE: u32 = 1 << 20;
/// The 1 MiB HTTP header limit plus 32 bytes of overhead for ten fields.
pub(crate) const HTTP2_MAX_HEADER_LIST_SIZE: u32 = (1 << 20) + 10 * 32;
pub(crate) const HTTP2_TLS_PREFACE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const HTTP2_INITIAL_SETTINGS_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const HTTP2_HEADER_TABLE_SIZE: u32 = 4096;

/// The named XHTTP and Mekya listeners share the HTTP/2 handshake and settings.
pub(crate) fn http2_builder(
    http2_alpn: bool,
    idle_timeout: Duration,
) -> http2::Builder<TokioExecutor> {
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .max_concurrent_streams(HTTP2_MAX_CONCURRENT_STREAMS)
        .initial_stream_window_size(HTTP2_RECEIVE_WINDOW)
        .initial_connection_window_size(HTTP2_RECEIVE_WINDOW)
        .max_frame_size(HTTP2_MAX_FRAME_SIZE)
        .max_header_list_size(HTTP2_MAX_HEADER_LIST_SIZE)
        .header_table_size(HTTP2_HEADER_TABLE_SIZE)
        .go_settings_order(true)
        .handshake_timeouts(
            http2_alpn.then_some(HTTP2_TLS_PREFACE_TIMEOUT),
            Some(HTTP2_INITIAL_SETTINGS_TIMEOUT),
        )
        .timer(TokioTimer::new())
        .idle_timeout(idle_timeout);
    builder
}

pub const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Reads enough bytes to distinguish an H2 preface from HTTP/1 and returns those bytes.
pub async fn peek_http2(io: &mut (impl AsyncRead + Unpin)) -> io::Result<(bool, Vec<u8>)> {
    let mut prefix = [0; H2_PREFACE.len()];
    let bytes = read_protocol_prefix(io, &mut prefix).await?;
    Ok((bytes == H2_PREFACE, bytes.to_vec()))
}

// The Go HTTP server peeks the request line and then the entire preface.
// Neither peek has an idle deadline before the protocol is selected.
async fn read_protocol_prefix<'a>(
    io: &mut (impl AsyncRead + Unpin),
    prefix: &'a mut [u8; H2_PREFACE.len()],
) -> io::Result<&'a [u8]> {
    let mut read = 0;
    for end in [b"PRI * HTTP/2.0".len(), H2_PREFACE.len()] {
        while read < end {
            let count = io.read(&mut prefix[read..end]).await?;
            if count == 0 {
                return Ok(&prefix[..read]);
            }
            read += count;
        }
        if prefix[..read] != H2_PREFACE[..read] {
            break;
        }
    }
    Ok(&prefix[..read])
}

/// Serves independent Gun streams on one accepted HTTP/2 connection.
pub async fn serve_grpc<IO, Handle, Task>(io: IO, service: &str, handle: Handle) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
    Handle: Fn(GrpcStream) -> Task + Send,
    Task: Future<Output = ()> + Send + 'static,
{
    serve_grpc_with_fallback(io, service, false, handle, |_| None).await
}

/// Serves Gun streams and sends a fallback response to other HTTP/2 requests.
pub async fn serve_grpc_with_fallback<IO, Handle, Task>(
    mut io: IO,
    service: &str,
    http2_alpn: bool,
    handle: Handle,
    fallback: impl Fn(&Request<RecvStream>) -> Option<HttpResponse<Bytes>> + Send,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
    Handle: Fn(GrpcStream) -> Task + Send,
    Task: Future<Output = ()> + Send + 'static,
{
    let mut handle =
        move |stream| -> Pin<Box<dyn Future<Output = ()> + Send>> { Box::pin(handle(stream)) };
    let mut fallback = move |request: &Request<RecvStream>| fallback(request);
    serve_grpc_inner(&mut io, service, http2_alpn, &mut handle, &mut fallback).await
}

async fn serve_grpc_inner(
    mut io: &mut dyn crate::sing_mux::MuxStream,
    service: &str,
    http2_alpn: bool,
    handle: &mut (dyn FnMut(GrpcStream) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send),
    fallback: &mut (dyn FnMut(&Request<RecvStream>) -> Option<HttpResponse<Bytes>> + Send),
) -> io::Result<()> {
    let preface: &[u8] = if http2_alpn {
        &[]
    } else {
        // Verify cleartext prior knowledge before sending SETTINGS.
        if read_protocol_prefix(&mut io, &mut [0; H2_PREFACE.len()]).await? != H2_PREFACE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP/2 preface",
            ));
        }
        H2_PREFACE
    };
    let (reader, writer) = tokio::io::split(io);
    let io = tokio::io::join(preface.chain(reader), writer);
    let path = service_path(service);
    let mut connection: server::Connection<_, Bytes> = server::Builder::new()
        .max_concurrent_streams(HTTP2_MAX_CONCURRENT_STREAMS)
        .initial_window_size(HTTP2_RECEIVE_WINDOW)
        .initial_connection_window_size(HTTP2_RECEIVE_WINDOW)
        .max_frame_size(HTTP2_MAX_FRAME_SIZE)
        .max_header_list_size(HTTP2_MAX_HEADER_LIST_SIZE)
        .header_table_size(HTTP2_HEADER_TABLE_SIZE)
        .go_settings_order(true)
        .handshake_timeouts(
            http2_alpn.then_some(HTTP2_TLS_PREFACE_TIMEOUT),
            Some(HTTP2_INITIAL_SETTINGS_TIMEOUT),
        )
        .handshake(io)
        .await
        .map_err(io::Error::other)?;
    let mut streams = JoinSet::new();
    let result = loop {
        let accepted = tokio::select! {
            request = connection.accept() => request,
            _ = streams.join_next(), if !streams.is_empty() => continue,
            () = sleep(Duration::from_secs(30)), if streams.is_empty() => {
                connection.notify_shutdown();
                let _ = timeout(
                    Duration::from_secs(1),
                    std::future::poll_fn(|cx| connection.poll_closed(cx)),
                ).await;
                break Ok(());
            }
        };
        let (request, mut reply) = match accepted {
            Some(Ok(request)) => request,
            Some(Err(error)) => break Err(io::Error::other(error)),
            None => break Ok(()),
        };
        if !matches_request(&request, &path) {
            let mut response = fallback(&request).unwrap_or_else(not_found);
            response
                .headers_mut()
                .entry(DATE)
                .or_insert_with(current_date);
            let size = response.body().len() as u64;
            buffered_http2(
                &mut response,
                request.method() == Method::HEAD,
                Some(size),
                Bytes::new,
            );
            let (parts, bytes) = response.into_parts();
            let end_stream = bytes.is_empty();
            if let Ok(mut body) =
                reply.send_response(HttpResponse::from_parts(parts, ()), end_stream)
                && !end_stream
            {
                let _ = body.send_data(bytes, true);
            }
            continue;
        }
        let receive = Response::Reading(ReceiveBody::new(request.into_body()));
        streams.spawn(handle(GrpcStream::new(
            Sender::Pending(reply),
            receive,
            None,
        )));
    };
    // Let the proxy handlers observe the connection ending and unregister their statistics.
    streams.detach_all();
    result
}

pub fn matches_request<T>(request: &Request<T>, path: &str) -> bool {
    request.method() == Method::POST
        && percent_decode_str(request.uri().path())
            .decode_utf8()
            .is_ok_and(|received| received == path)
        && request
            .headers()
            .get(CONTENT_TYPE)
            .is_some_and(|value| value.as_bytes().starts_with(b"application/grpc"))
}

/// Finish a buffered HTTP/2 response like the Go server. A HEAD reply
/// carries the size of a non-empty representation, without any DATA.
pub fn buffered_http2<B>(
    response: &mut HttpResponse<B>,
    head: bool,
    size: Option<u64>,
    empty: impl FnOnce() -> B,
) {
    if let Some(size) = size
        && (!head || size != 0)
        && response.extensions().get::<GoResponseHeader>().is_none()
    {
        response
            .headers_mut()
            .entry(CONTENT_LENGTH)
            .or_insert_with(|| HeaderValue::from(size));
    }
    if head {
        *response.body_mut() = empty();
    }
}

fn current_date() -> HeaderValue {
    HeaderValue::from_str(&httpdate::fmt_http_date(SystemTime::now())).unwrap()
}

fn response<B>(body: B) -> HttpResponse<B> {
    let mut response = HttpResponse::new(body);
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    response
        .headers_mut()
        .insert(TE, HeaderValue::from_static("trailers"));
    response
}

/// Serves a Gun call on an HTTP connection shared with another protocol.
/// The caller checks the request path, method and content type first.
pub async fn handle_http_request<F, Fut>(
    request: Request<Incoming>,
    handler: F,
) -> HttpResponse<ResponseBody>
where
    F: FnOnce(HttpGrpcStream) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let http2 = request.version() == Version::HTTP_2;
    let (body, mut response_body) = ServerStream::from_body(request.into_body());
    let stream = HttpGrpcStream {
        body,
        header: MessageHeader::default(),
        remaining: 0,
    };
    tokio::spawn(handler(stream));
    // net/http buffers the status until Gun flushes its first write. A handler
    // that finishes without writing responds with Content-Length: 0 instead.
    let mut reply = match response_body.frame().await {
        Some(first) => {
            let frames = futures_util::stream::iter([first]).chain(response_body.into_stream());
            response(StreamBody::new(frames).boxed_unsync())
        }
        None => {
            let mut reply = response(Empty::new().map_err(|never| match never {}).boxed_unsync());
            reply
                .headers_mut()
                .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
            reply
        }
    };
    if http2 {
        // Hyper removes TE from responses. Opt in to the literal Go Gun
        // response field without passing through caller-supplied headers.
        reply.headers_mut().remove(TE);
        reply.extensions_mut().insert(GoResponseHeader::GunTrailers);
    }
    reply
}

/// Gun framing over a request and response body managed by the shared HTTP server.
pub struct HttpGrpcStream {
    body: ServerStream,
    header: MessageHeader,
    remaining: usize,
}

impl AsyncRead for HttpGrpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let stream = self.get_mut();
        while stream.remaining == 0 {
            let Some(length) = ready!(stream.header.poll_length(cx, |cx, read| {
                stream.body.poll_read_limit(cx, read, usize::MAX)
            }))?
            else {
                return Poll::Ready(Ok(()));
            };
            stream.remaining = length;
        }
        let start = output.filled().len();
        ready!(stream.body.poll_read_limit(cx, output, stream.remaining))?;
        let length = output.filled().len() - start;
        if length == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        stream.remaining -= length;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for HttpGrpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let length = input.len().min(WRITE_CHUNK - FRAME_OVERHEAD);
        if length != 0 {
            ready!(
                self.get_mut()
                    .body
                    .poll_send(cx, || encode_frame(&input[..length]))
            )?;
        }
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().body).poll_shutdown(cx)
    }
}

fn not_found() -> HttpResponse<Bytes> {
    let mut response = HttpResponse::new(Bytes::from_static(b"404 page not found\n"));
    *response.status_mut() = StatusCode::NOT_FOUND;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

enum Response {
    Waiting(ResponseFuture),
    Reading(ReceiveBody),
    Ended,
}

#[derive(Default)]
struct MessageHeader {
    bytes: [u8; 16],
    used: usize,
}

impl MessageHeader {
    /// Returns None at an aligned end of stream.
    fn poll_length(
        &mut self,
        cx: &mut Context<'_>,
        mut read_body: impl FnMut(&mut Context<'_>, &mut ReadBuf<'_>) -> Poll<io::Result<()>>,
    ) -> Poll<io::Result<Option<usize>>> {
        while self.used < self.bytes.len() {
            let end = if self.used < 6 { 6 } else { self.used + 1 };
            let mut read = ReadBuf::new(&mut self.bytes[self.used..end]);
            ready!(read_body(cx, &mut read))?;
            if read.filled().is_empty() {
                return if self.used < 6 {
                    Poll::Ready(Ok(None))
                } else {
                    Poll::Ready(Err(Self::invalid_length()))
                };
            }
            self.used += read.filled().len();
            if self.used > 6 && self.bytes[self.used - 1] < 128 {
                let length = self.length()?;
                self.used = 0;
                return Poll::Ready(Ok(Some(length)));
            }
        }
        Poll::Ready(Err(Self::invalid_length()))
    }

    fn invalid_length() -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, "invalid gRPC message length")
    }

    fn length(&self) -> io::Result<usize> {
        let varint = &self.bytes[6..self.used];
        if varint.len() == 10 && varint[9] > 1 {
            return Err(Self::invalid_length());
        }
        // Gun skips the gRPC envelope and protobuf tag and reads the payload length alone.
        let length = varint.iter().enumerate().fold(0_u64, |len, (index, byte)| {
            len | u64::from(byte & 0x7f) << (index * 7)
        }) as isize;
        Ok(usize::try_from(length).unwrap_or_default())
    }
}

// Like net/http, keep the 200 status buffered until the handler flushes its
// first Gun message or returns. Clients already opened their request stream.
enum Sender {
    Pending(server::SendResponse<Bytes>),
    Streaming(SendStream<Bytes>),
}

impl Sender {
    fn start(&mut self, end_stream: bool) -> io::Result<&mut SendStream<Bytes>> {
        if let Self::Pending(reply) = self {
            let mut headers = response(());
            if end_stream {
                headers
                    .headers_mut()
                    .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
            }
            headers.headers_mut().insert(DATE, current_date());
            *self = Self::Streaming(
                reply
                    .send_response(headers, end_stream)
                    .map_err(io::Error::other)?,
            );
        }
        let Self::Streaming(stream) = self else {
            unreachable!()
        };
        Ok(stream)
    }

    fn finish(&mut self) -> io::Result<()> {
        match self {
            Self::Pending(_) => self.start(true).map(|_| ()),
            Self::Streaming(send) => send.send_data(Bytes::new(), true).map_err(io::Error::other),
        }
    }
}

pub struct GrpcStream {
    send: Sender,
    receive: Response,
    header: MessageHeader,
    remaining: usize,
    shutdown: bool,
    lease: Option<GrpcLease>,
    _client: Option<Box<GrpcClient>>,
}

impl GrpcStream {
    fn new(send: Sender, receive: Response, lease: Option<GrpcLease>) -> Self {
        Self {
            send,
            receive,
            header: MessageHeader::default(),
            remaining: 0,
            shutdown: false,
            lease,
            _client: None,
        }
    }

    /// Keeps a separate control dial's pool alive as long as the stream needs it.
    pub fn keep_client(&mut self, client: GrpcClient) {
        self._client = Some(Box::new(client));
    }
}

impl Drop for GrpcStream {
    fn drop(&mut self) {
        if self.lease.is_none() && !self.shutdown {
            let _ = self.send.finish();
        }
    }
}

fn check_status(headers: &HeaderMap) -> io::Result<()> {
    if let Some(status) = headers.get("grpc-status").filter(|value| *value != "0") {
        return Err(io::Error::other(format!(
            "gRPC status {}",
            status.to_str().unwrap_or("invalid")
        )));
    }
    Ok(())
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let stream = self.get_mut();
        if let Response::Waiting(response) = &mut stream.receive {
            let response = ready!(Pin::new(response).poll(cx));
            stream.receive = Response::Ended;
            let response = response.map_err(io::Error::other)?;
            if !response.status().is_success() {
                return Poll::Ready(Err(io::Error::other(format!(
                    "gRPC proxy request returned {}",
                    response.status()
                ))));
            }
            check_status(response.headers())?;
            stream.receive = Response::Reading(ReceiveBody::new(response.into_body()));
        }
        let Response::Reading(body) = &mut stream.receive else {
            return Poll::Ready(Ok(()));
        };
        while stream.remaining == 0 {
            match ready!(
                stream
                    .header
                    .poll_length(cx, |cx, read| body.poll_read(cx, read))
            )? {
                Some(length) => stream.remaining = length,
                None => {
                    let trailers = ready!(body.poll_trailers(cx))?;
                    stream.receive = Response::Ended;
                    if let Some(trailers) = trailers {
                        check_status(&trailers)?;
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
        let start = output.filled().len();
        ready!(body.poll_read_limit(cx, output, stream.remaining))?;
        let length = output.filled().len() - start;
        if length == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        stream.remaining -= length;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let wanted = input.len().min(WRITE_CHUNK - FRAME_OVERHEAD);
        let send = self.send.start(false)?;
        let capacity = ready!(poll_send_capacity(send, cx, wanted + FRAME_OVERHEAD))?;
        // h2 buffers the few extra bytes when the window only fits part of the header.
        let length = wanted.min(capacity.saturating_sub(FRAME_OVERHEAD).max(1));
        send.send_data(encode_frame(&input[..length]), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown {
            self.send.finish()?;
            self.shutdown = true;
        }
        Poll::Ready(Ok(()))
    }
}

const FRAME_OVERHEAD: usize = 8;

fn encode_frame(input: &[u8]) -> Bytes {
    let length = input.len();
    let varint_len = if length < 128 { 1 } else { 2 };
    let size = 1 + varint_len + length;
    let mut frame = BytesMut::with_capacity(5 + size);
    frame.put_u8(0);
    frame.put_u32(size as u32);
    frame.put_u8(0x0a);
    if varint_len == 2 {
        frame.put_u8(((length & 0x7f) as u8) | 0x80);
        frame.put_u8((length >> 7) as u8);
    } else {
        frame.put_u8(length as u8);
    }
    frame.put_slice(input);
    frame.freeze()
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    #[test]
    fn buffered_replies_keep_head_metadata_and_omit_empty_head_lengths() {
        for (head, input, length) in [
            (false, "", Some("0")),
            (true, "", None),
            (false, "hello", Some("5")),
            (true, "hello", Some("5")),
        ] {
            let mut response = HttpResponse::new(input);
            buffered_http2(&mut response, head, Some(input.len() as u64), || "");
            assert_eq!(
                response
                    .headers()
                    .get(CONTENT_LENGTH)
                    .map(|v| v.to_str().unwrap()),
                length
            );
            assert_eq!(*response.body(), if head { "" } else { input });
        }
    }

    #[tokio::test(start_paused = true)]
    async fn protocol_selection_waits_for_both_peeks_and_preserves_the_prefix() {
        for (input, boundary) in [
            (&b"GET /missing HTTP/1.1\r\n\r\n"[..], 14),
            (&b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\nrest"[..], 24),
        ] {
            let (mut client, mut server) = tokio::io::duplex(64);
            client.write_all(&input[..boundary - 1]).await.unwrap();
            let (is_h2, prefix) = {
                let selection = peek_http2(&mut server);
                tokio::pin!(selection);
                assert!(
                    timeout(Duration::from_secs(32), &mut selection)
                        .await
                        .is_err()
                );
                client.write_all(&input[boundary - 1..]).await.unwrap();
                selection.await.unwrap()
            };
            assert!(!is_h2);
            assert_eq!(prefix, input[..boundary]);
            assert_eq!(server.read_u8().await.unwrap(), input[boundary]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn gun_waits_for_cleartext_protocol_selection_before_starting_http2() {
        let (mut client, server) = tokio::io::duplex(256);
        let task = tokio::spawn(serve_grpc(server, "Gun", |_| async {}));
        client.write_all(&H2_PREFACE[..12]).await.unwrap();
        assert!(
            timeout(Duration::from_secs(32), client.read_u8())
                .await
                .is_err()
        );
        client.write_all(&H2_PREFACE[12..]).await.unwrap();
        let mut header = [0; 9];
        client.read_exact(&mut header).await.unwrap();
        assert_eq!(header[3], 4, "expected initial SETTINGS");
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn response_waits_for_the_handler_and_empty_calls_end_in_headers() {
        let (client, server) = tokio::io::duplex(4096);
        let server = tokio::spawn(serve_grpc(server, "Gun", |mut stream| async move {
            if let Ok(byte) = stream.read_u8().await {
                stream.write_u8(byte).await.unwrap();
            }
        }));
        let (mut client, connection) = h2::client::handshake(client).await.unwrap();
        let driver = tokio::spawn(connection);
        for data in [None, Some(b'A')] {
            let request = Request::post("http://localhost/Gun/Tun")
                .header(CONTENT_TYPE, "application/grpc")
                .body(())
                .unwrap();
            let (mut result, mut send) = client.send_request(request, false).unwrap();
            assert!(timeout(Duration::from_secs(1), &mut result).await.is_err());
            let body = data.map_or_else(Bytes::new, |byte| encode_frame(&[byte]));
            send.send_data(body.clone(), true).unwrap();
            let response = result.await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[CONTENT_TYPE], "application/grpc");
            assert!(response.headers().contains_key(DATE));
            if data.is_some() {
                assert!(!response.headers().contains_key(CONTENT_LENGTH));
                assert_eq!(response.into_body().data().await.unwrap().unwrap(), body);
            } else {
                assert_eq!(response.headers()[CONTENT_LENGTH], "0");
                assert!(response.body().is_end_stream());
            }
        }
        server.abort();
        driver.abort();
    }

    #[tokio::test]
    async fn a_saturated_gun_transport_opens_another_carrier_and_reuses_the_first_available() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let Ok(mut connection) = server::Builder::new()
                        .max_concurrent_streams(2)
                        .handshake::<_, Bytes>(socket)
                        .await
                    else {
                        return;
                    };
                    let mut uploads = Vec::new();
                    while let Some(Ok((request, mut respond))) = connection.accept().await {
                        let _ = respond.send_response(HttpResponse::new(()), true);
                        uploads.push(request.into_body());
                    }
                });
            }
        });
        let client = GrpcClient::new(GrpcOptions::default());
        let dials = AtomicUsize::new(0);
        let dial = || async {
            let socket = TcpStream::connect(address).await?;
            let port_id = 1 + dials.fetch_add(1, Relaxed) as u8;
            Ok((socket, Some(IpAddr::from([127, 0, 0, port_id]))))
        };
        let open = || async {
            let (mut stream, peer) = client.open("localhost", dial).await.unwrap();
            // Receiving the response guarantees the initial peer SETTINGS were applied.
            assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
            (stream, peer)
        };
        timeout(Duration::from_secs(5), async {
            let (first, primary) = open().await;
            let (second, peer) = open().await;
            assert_eq!(peer, primary);
            let (third, overflow) = open().await;
            assert_ne!(overflow, primary);
            let (fourth, peer) = open().await;
            assert_eq!(peer, overflow);
            drop((second, third, fourth));

            let (_, peer) = open().await;
            assert_eq!(peer, primary);
            assert_eq!(dials.load(Relaxed), 2);
            drop(first);
        })
        .await
        .unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn closing_a_gun_client_retires_its_active_carrier() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            serve_grpc(socket, "GunService", |mut stream| async move {
                let mut value = [0; 1];
                stream.read_exact(&mut value).await.unwrap();
                stream.write_all(&value).await.unwrap();
                assert!(!matches!(stream.read(&mut value).await, Ok(1)));
            })
            .await
        });
        let client = GrpcClient::new(GrpcOptions::default());
        let (mut stream, peer) = client
            .open("localhost", || async {
                Ok((TcpStream::connect(address).await?, Some(address.ip())))
            })
            .await
            .unwrap();
        assert_eq!(peer, Some(address.ip()));
        stream.write_all(b"a").await.unwrap();
        let mut echoed = [0; 1];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"a");
        drop(client);
        timeout(Duration::from_secs(5), async {
            assert!(!matches!(stream.read(&mut echoed).await, Ok(1)));
            let _ = server.await.unwrap();
        })
        .await
        .unwrap();
    }
}
