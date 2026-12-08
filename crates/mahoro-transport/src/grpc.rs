//! Gun transports proxy bytes in a protobuf bytes field over a streaming HTTP/2 POST.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use h2::client::{ResponseFuture, SendRequest};
use h2::{Ping, PingPong, SendStream, server};
use http::header::{CONTENT_TYPE, TE, USER_AGENT, X_CONTENT_TYPE_OPTIONS};
use http::{
    HeaderMap, HeaderValue, Method, Request, Response as HttpResponse, StatusCode, Uri, Version,
};
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout};

use crate::h2stream::{ReceiveBody, WRITE_CHUNK, poll_send_capacity};

#[derive(Debug, Default)]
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
    connections: Mutex<Vec<Arc<Connection>>>,
}

#[derive(Debug)]
struct Connection {
    client: SendRequest<Bytes>,
    active: AtomicUsize,
    closed: Arc<AtomicBool>,
    peer: Option<IpAddr>,
    _driver: JoinSet<()>,
}

struct Lease(Arc<Connection>);

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Relaxed);
    }
}

impl GrpcClient {
    pub fn new(mut options: GrpcOptions) -> Self {
        if options.max_connections == 0 && options.min_streams == 0 && options.max_streams == 0 {
            options.max_connections = 1;
        }
        Self {
            options,
            connections: Mutex::new(Vec::new()),
        }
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
        for retry in [true, false] {
            let lease = self.reserve(&dial).await?;
            let peer = lease.0.peer;
            let result = match lease.0.client.clone().ready().await {
                Ok(mut client) => client.send_request(request.clone(), false),
                Err(error) => Err(error),
            };
            match result {
                Ok((response, send)) => {
                    return Ok((
                        GrpcStream::new(send, Response::Waiting(response), Some(lease)),
                        peer,
                    ));
                }
                Err(error) => {
                    lease.0.closed.store(true, Relaxed);
                    if !retry {
                        return Err(io::Error::other(error));
                    }
                }
            }
        }
        unreachable!()
    }

    async fn reserve<IO, Dial, Connect>(&self, dial: &Dial) -> io::Result<Lease>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        Dial: Fn() -> Connect,
        Connect: Future<Output = io::Result<(IO, Option<IpAddr>)>>,
    {
        let mut connections = self.connections.lock().await;
        connections.retain(|connection| !connection.closed.load(Relaxed));
        let existing = connections
            .iter()
            .map(|connection| (connection.active.load(Relaxed), connection))
            .min_by_key(|(active, _)| *active);
        let reuse = existing.filter(|&(active, _)| {
            let active = active as i64;
            active == 0
                || if self.options.max_connections <= 0 {
                    active < self.options.max_streams
                } else {
                    active < self.options.min_streams
                        || connections.len() as i64 >= self.options.max_connections
                }
        });
        let connection = if let Some((_, connection)) = reuse {
            Arc::clone(connection)
        } else {
            let (io, peer) = dial().await?;
            let connection = Arc::new(Connection::new(io, peer, self.options.ping_interval).await?);
            connections.push(Arc::clone(&connection));
            connection
        };
        connection.active.fetch_add(1, Relaxed);
        Ok(Lease(connection))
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

fn service_path(service: &str) -> String {
    if service.starts_with('/') {
        service.to_owned()
    } else {
        format!("/{service}/Tun")
    }
}

pub const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

async fn read_h2_preface(io: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let mut preface = [0; H2_PREFACE.len()];
    let mut read = 0;
    while read < preface.len() {
        let count = io.read(&mut preface[read..]).await?;
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let end = read + count;
        if preface[read..end] != H2_PREFACE[read..end] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP/2 preface",
            ));
        }
        read = end;
    }
    Ok(())
}

/// Serves independent Gun streams on one accepted HTTP/2 connection.
pub async fn serve_grpc<IO, Handle, Task>(
    mut io: IO,
    service: &str,
    handle: Handle,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Handle: Fn(GrpcStream) -> Task,
    Task: Future<Output = ()> + Send + 'static,
{
    // Verify prior knowledge before the HTTP/2 driver writes its SETTINGS.
    timeout(Duration::from_secs(30), read_h2_preface(&mut io)).await??;
    let (reader, writer) = tokio::io::split(io);
    let io = tokio::io::join(H2_PREFACE.as_slice().chain(reader), writer);
    let path = service_path(service);
    let mut connection: server::Connection<_, Bytes> = server::Builder::new()
        .max_concurrent_streams(250)
        .handshake(io)
        .await
        .map_err(io::Error::other)?;
    let mut streams = JoinSet::new();
    let result = loop {
        let accepted = tokio::select! {
            request = connection.accept() => request,
            _ = streams.join_next(), if !streams.is_empty() => continue,
            () = sleep(Duration::from_secs(30)), if streams.is_empty() => {
                connection.graceful_shutdown();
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
        if request.method() != Method::POST
            || !percent_decode_str(request.uri().path())
                .decode_utf8()
                .is_ok_and(|received| received == path)
            || !request
                .headers()
                .get(CONTENT_TYPE)
                .is_some_and(|value| value.as_bytes().starts_with(b"application/grpc"))
        {
            let mut response = HttpResponse::new(());
            *response.status_mut() = StatusCode::NOT_FOUND;
            response.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            response
                .headers_mut()
                .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
            if let Ok(mut body) = reply.send_response(response, false) {
                let _ = body.send_data(Bytes::from_static(b"404 page not found\n"), true);
            }
            continue;
        }
        let mut response = HttpResponse::new(());
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
        response
            .headers_mut()
            .insert(TE, HeaderValue::from_static("trailers"));
        if let Ok(send) = reply.send_response(response, false) {
            let receive = Response::Reading(ReceiveBody::new(request.into_body()));
            streams.spawn(handle(GrpcStream::new(send, receive, None)));
        }
    };
    // Let the proxy handlers observe the connection ending and unregister their statistics.
    streams.detach_all();
    result
}

impl Connection {
    async fn new(
        io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        peer: Option<IpAddr>,
        ping_interval: Duration,
    ) -> io::Result<Self> {
        let activity =
            (!ping_interval.is_zero()).then(|| Arc::new(std::sync::Mutex::new(Instant::now())));
        let (client, mut connection) = h2::client::handshake(TrackReads {
            io,
            activity: activity.clone(),
        })
        .await
        .map_err(io::Error::other)?;
        let closed = Arc::new(AtomicBool::new(false));
        let is_closed = Arc::clone(&closed);
        let mut driver = JoinSet::new();
        driver.spawn(async move {
            if let Some((ping, activity)) = connection.ping_pong().zip(activity) {
                tokio::select! {
                    _ = connection => {}
                    () = keepalive(ping, &activity, ping_interval) => {}
                }
            } else {
                let _ = connection.await;
            }
            is_closed.store(true, Relaxed);
        });
        Ok(Self {
            client,
            active: AtomicUsize::new(0),
            closed,
            peer,
            _driver: driver,
        })
    }
}

struct TrackReads<IO> {
    io: IO,
    activity: Option<Arc<std::sync::Mutex<Instant>>>,
}

impl<IO: AsyncRead + Unpin> AsyncRead for TrackReads<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = output.filled().len();
        ready!(Pin::new(&mut self.io).poll_read(cx, output))?;
        if output.filled().len() != start
            && let Some(activity) = &self.activity
        {
            *activity.lock().unwrap() = Instant::now();
        }
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for TrackReads<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

async fn keepalive(ping: PingPong, activity: &std::sync::Mutex<Instant>, interval: Duration) {
    let mut ping = ping;
    loop {
        let last = *activity.lock().unwrap();
        sleep_until(last + interval).await;
        if activity.lock().unwrap().elapsed() < interval {
            continue;
        }
        let pong = timeout(Duration::from_secs(15), ping.ping(Ping::opaque())).await;
        if !matches!(pong, Ok(Ok(_))) {
            return;
        }
    }
}

enum Response {
    Waiting(ResponseFuture),
    Reading(ReceiveBody),
    Ended,
}

#[derive(Default)]
struct MessageHeader {
    bytes: [u8; 11],
    used: usize,
}

impl MessageHeader {
    /// Returns None at an aligned end of stream.
    fn poll_length(
        &mut self,
        body: &mut ReceiveBody,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<usize>>> {
        while self.used < self.bytes.len() {
            let end = if self.used < 6 { 6 } else { self.used + 1 };
            let mut read = ReadBuf::new(&mut self.bytes[self.used..end]);
            ready!(body.poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                return if self.used == 0 {
                    Poll::Ready(Ok(None))
                } else {
                    Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                };
            }
            self.used += read.filled().len();
            if self.used > 6 && self.bytes[self.used - 1] < 128 {
                let length = self.length()?;
                self.used = 0;
                return Poll::Ready(Ok(Some(length)));
            }
        }
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid gRPC message length",
        )))
    }

    fn length(&self) -> io::Result<usize> {
        let message_len = u32::from_be_bytes(self.bytes[1..5].try_into().unwrap()) as usize;
        let field_len = self.bytes[6..self.used]
            .iter()
            .enumerate()
            .fold(0_u64, |len, (index, byte)| {
                len | u64::from(byte & 0x7f) << (index * 7)
            });
        let valid_len = message_len
            .checked_sub(self.used - 5)
            .filter(|&size| size as u64 == field_len);
        if self.bytes[0] == 0
            && self.bytes[5] == 0x0a
            && let Some(length) = valid_len
        {
            return Ok(length);
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid gRPC message framing",
        ))
    }
}

pub struct GrpcStream {
    send: SendStream<Bytes>,
    receive: Response,
    header: MessageHeader,
    remaining: usize,
    shutdown: bool,
    lease: Option<Lease>,
}

impl GrpcStream {
    fn new(send: SendStream<Bytes>, receive: Response, lease: Option<Lease>) -> Self {
        Self {
            send,
            receive,
            header: MessageHeader::default(),
            remaining: 0,
            shutdown: false,
            lease,
        }
    }
}

impl Drop for GrpcStream {
    fn drop(&mut self) {
        if self.lease.is_none() && !self.shutdown {
            let _ = self.send.send_data(Bytes::new(), true);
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
            match ready!(stream.header.poll_length(body, cx))? {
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
        const MAX_HEADER: usize = 8;
        let wanted = input.len().min(WRITE_CHUNK - MAX_HEADER);
        let capacity = ready!(poll_send_capacity(&mut self.send, cx, wanted + MAX_HEADER))?;
        // h2 buffers the few extra bytes when the window only fits part of the header.
        let length = wanted.min(capacity.saturating_sub(MAX_HEADER).max(1));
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
        frame.put_slice(&input[..length]);
        self.send
            .send_data(frame.freeze(), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown {
            self.send
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
            self.shutdown = true;
        }
        Poll::Ready(Ok(()))
    }
}
