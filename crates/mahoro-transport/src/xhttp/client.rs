//! XHTTP client transports and connections.

use std::error::Error as _;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf as _, Bytes, BytesMut};
use h3::client::{RequestStream, SendRequest};
use http::header::{ACCEPT_ENCODING, CONTENT_LENGTH, RANGE};
use http::{HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::{CaptureConnection, capture_connection};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use quinn_jls::{Connection as QuicConnection, Endpoint, IdleTimeout, TransportConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Sleep, sleep, timeout};
use tokio_util::sync::{CancellationToken, PollSender};
use tower_service::Service;

use super::reuse::{Lease, ReuseManager};
use super::{Config, Mode, Range, RequestTemplate, SessionIds};
use crate::http_connection::{HttpConnection, HttpExecutor, captured_peer};
use crate::hysteria2::http3::{Http3Connection, Open, Receive, Transmit};

/// Idle HTTP connections close after this long, like other proxy transports.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Chrome's HTTP/2 ping interval.
const H2_KEEP_ALIVE: Duration = Duration::from_secs(45);
/// quic-go's HTTP/3 keepalive period.
const H3_KEEP_ALIVE: Duration = Duration::from_secs(10);
const WRITE_CHUNK: usize = 32 * 1024;
const BODY_QUEUE: usize = 4;
const CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_secs(1);

/// A byte stream an XHTTP transport dials before speaking HTTP on it.
pub trait Io: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Io for T {}

/// One established carrier, after TCP and any TLS layer.
pub struct Dialed {
    pub io: Box<dyn Io>,
    pub peer: Option<IpAddr>,
}

pub type DialFn =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = io::Result<Dialed>> + Send>> + Send + Sync>;

/// One established QUIC connection for HTTP/3, after its TLS handshake.
pub struct QuicDialed {
    pub connection: QuicConnection,
    /// Kept open for as long as the connection is in use.
    pub endpoint: Endpoint,
    pub peer: Option<IpAddr>,
}

pub type DialQuicFn =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = io::Result<QuicDialed>> + Send>> + Send + Sync>;

/// The interval for a `keep_alive_secs` setting: zero for the default, negative for none.
fn keep_alive_interval(secs: i64, default: Duration) -> Option<Duration> {
    match secs {
        0 => Some(default),
        secs if secs < 0 => None,
        secs => Some(Duration::from_secs(secs.unsigned_abs())),
    }
}

/// QUIC settings of the reference HTTP/3 transport. The server may not open bidirectional
/// streams, and idle connections close after the shared idle timeout.
pub fn quic_transport_config(keep_alive_secs: i64) -> TransportConfig {
    let mut config = TransportConfig::default();
    config
        .keep_alive_interval(keep_alive_interval(keep_alive_secs, H3_KEEP_ALIVE))
        .max_idle_timeout(IdleTimeout::try_from(IDLE_TIMEOUT).ok())
        .max_concurrent_bidi_streams(0u32.into());
    config
}

/// The HTTP version a transport speaks, chosen from the proxy's `alpn`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpVersion {
    Http1,
    Http2,
    Http3,
}

impl HttpVersion {
    /// `[h3]` selects HTTP/3 and `[http/1.1]` selects HTTP/1.1. Anything else uses HTTP/2.
    pub fn from_alpn(alpn: &[String]) -> Self {
        match alpn {
            [protocol] if protocol == "h3" => Self::Http3,
            [protocol] if protocol == "http/1.1" => Self::Http1,
            _ => Self::Http2,
        }
    }
}

/// One HTTP client with its own connection pool, like a Go `http.Transport`.
#[derive(Clone)]
pub struct Transport {
    carrier: Carrier,
}

#[derive(Clone)]
enum Carrier {
    Tcp {
        client: Arc<HyperClient<Connector, RequestBody>>,
        close_h2: Option<CancellationToken>,
    },
    Quic(Arc<QuicPool>),
}

/// Connection metadata for the current request, including an idle pooled carrier.
enum RequestConnection {
    Http(CaptureConnection),
    Quic(oneshot::Receiver<Option<IpAddr>>),
}

impl RequestConnection {
    async fn wait(self) -> Option<Option<IpAddr>> {
        match self {
            Self::Http(mut capture) => {
                let metadata = capture.wait_for_connection_metadata().await;
                Some(captured_peer(metadata.as_ref()?))
            }
            Self::Quic(receiver) => receiver.await.ok(),
        }
    }
}

const DEFAULT_HYPER_H2_CONN_WINDOW: u32 = 5 * 1024 * 1024;

impl Transport {
    /// `keep_alive_secs` is zero for the default ping interval and negative to disable pings.
    pub fn new(version: HttpVersion, keep_alive_secs: i64, dial: DialFn) -> Self {
        Self::with_h2_receive_window(version, keep_alive_secs, 0, dial)
    }

    /// Creates an HTTP/1.1 or HTTP/2 transport with an optional HTTP/2 per-stream initial receive
    /// window (`0` keeps the library default).
    pub fn with_h2_receive_window(
        version: HttpVersion,
        keep_alive_secs: i64,
        h2_receive_window: u32,
        dial: DialFn,
    ) -> Self {
        let h2 = version != HttpVersion::Http1;
        let close_h2 = h2.then(CancellationToken::new);
        let mut builder = match &close_h2 {
            Some(close) => HyperClient::builder(HttpExecutor(close.clone())),
            None => HyperClient::builder(TokioExecutor::new()),
        };
        builder
            .pool_timer(TokioTimer::new())
            .timer(TokioTimer::new())
            .pool_idle_timeout(IDLE_TIMEOUT);
        if h2 {
            builder.http2_only(true);
            if h2_receive_window > 0 {
                builder.http2_initial_stream_window_size(Some(h2_receive_window));
                if h2_receive_window > DEFAULT_HYPER_H2_CONN_WINDOW {
                    builder.http2_initial_connection_window_size(Some(h2_receive_window));
                }
            }
            if let Some(interval) = keep_alive_interval(keep_alive_secs, H2_KEEP_ALIVE) {
                builder
                    .http2_keep_alive_interval(interval)
                    .http2_keep_alive_while_idle(true);
            }
        } else {
            builder.http1_title_case_headers(true);
        }
        let client = builder.build(Connector { dial, h2 });
        Self {
            carrier: Carrier::Tcp {
                client: Arc::new(client),
                close_h2,
            },
        }
    }

    /// An HTTP/3 transport that shares one QUIC connection, like quic-go's `http3.Transport`.
    /// Build the connection with [`quic_transport_config`].
    pub fn http3(dial: DialQuicFn) -> Self {
        let pool = QuicPool {
            dial,
            current: AsyncMutex::new(None),
            closed: CancellationToken::new(),
        };
        Self {
            carrier: Carrier::Quic(Arc::new(pool)),
        }
    }

    pub(super) fn close(&self) {
        match &self.carrier {
            Carrier::Tcp { close_h2, .. } => {
                if let Some(close) = close_h2 {
                    close.cancel();
                }
            }
            Carrier::Quic(pool) => pool.closed.cancel(),
        }
    }

    fn request(
        &self,
        request: Request<RequestBody>,
    ) -> impl Future<Output = io::Result<Response<ResponseBody>>> + Send + 'static {
        self.send_request(request, None)
    }

    fn monitored_request(
        &self,
        mut request: Request<RequestBody>,
    ) -> (
        impl Future<Output = io::Result<Response<ResponseBody>>> + Send + 'static,
        RequestConnection,
    ) {
        let (connected, signal) = match &self.carrier {
            Carrier::Tcp { .. } => (
                RequestConnection::Http(capture_connection(&mut request)),
                None,
            ),
            Carrier::Quic(_) => {
                let (send, receive) = oneshot::channel();
                (RequestConnection::Quic(receive), Some(send))
            }
        };
        (self.send_request(request, signal), connected)
    }

    fn send_request(
        &self,
        request: Request<RequestBody>,
        connected: Option<oneshot::Sender<Option<IpAddr>>>,
    ) -> impl Future<Output = io::Result<Response<ResponseBody>>> + Send + 'static {
        let carrier = self.carrier.clone();
        async move {
            match carrier {
                Carrier::Tcp { client, close_h2 } => {
                    let response = client.request(request);
                    let response = if let Some(close) = close_h2 {
                        tokio::select! {
                            biased;
                            () = close.cancelled() => return Err(closed_transport()),
                            response = response => response,
                        }
                    } else {
                        response.await
                    };
                    response
                        .map(|response| response.map(ResponseBody::Hyper))
                        .map_err(client_error)
                }
                Carrier::Quic(pool) => tokio::select! {
                    biased;
                    () = pool.closed.cancelled() => Err(closed_transport()),
                    response = pool.request(request, connected) => response,
                },
            }
        }
    }
}

fn closed_transport() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "xhttp: transport closed")
}

#[derive(Clone)]
struct Connector {
    dial: DialFn,
    h2: bool,
}

impl Service<Uri> for Connector {
    type Response = TokioIo<HttpConnection<Box<dyn Io>>>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        let connector = self.clone();
        Box::pin(async move {
            let dialed = (connector.dial)().await?;
            Ok(TokioIo::new(
                HttpConnection::new(dialed.io, connector.h2).with_peer(dialed.peer),
            ))
        })
    }
}

/// The QUIC connection an HTTP/3 transport sends requests on. Requests and response bodies
/// hold it, so it closes once the transport and its last request are gone.
struct QuicCarrier {
    sender: Mutex<SendRequest<Open, Bytes>>,
    connection: QuicConnection,
    _endpoint: Endpoint,
    driver: JoinHandle<()>,
    peer: Option<IpAddr>,
}

impl QuicCarrier {
    fn usable(&self) -> bool {
        self.connection.close_reason().is_none() && !self.driver.is_finished()
    }
}

impl Drop for QuicCarrier {
    fn drop(&mut self) {
        self.driver.abort();
        self.connection.close(0u32.into(), b"");
    }
}

struct QuicPool {
    dial: DialQuicFn,
    current: AsyncMutex<Option<Arc<QuicCarrier>>>,
    closed: CancellationToken,
}

impl QuicPool {
    /// Returns the live connection, dialing one when there is none.
    async fn carrier(&self) -> io::Result<Arc<QuicCarrier>> {
        let mut current = self.current.lock().await;
        if let Some(carrier) = current.as_ref().filter(|carrier| carrier.usable()) {
            return Ok(carrier.clone());
        }
        let dialed = (self.dial)().await?;
        let (mut driver, sender) = h3::client::new(Http3Connection::new(dialed.connection.clone()))
            .await
            .map_err(io::Error::other)?;
        let closed = self.closed.clone();
        let connection = dialed.connection.clone();
        let driver = tokio::spawn(async move {
            tokio::select! {
                biased;
                () = closed.cancelled() => connection.close(0u32.into(), b""),
                _ = driver.wait_idle() => {}
            }
        });
        let carrier = Arc::new(QuicCarrier {
            sender: Mutex::new(sender),
            connection: dialed.connection,
            _endpoint: dialed.endpoint,
            driver,
            peer: dialed.peer,
        });
        *current = Some(carrier.clone());
        Ok(carrier)
    }

    async fn request(
        &self,
        request: Request<RequestBody>,
        connected: Option<oneshot::Sender<Option<IpAddr>>>,
    ) -> io::Result<Response<ResponseBody>> {
        let carrier = self.carrier().await?;
        if let Some(connected) = connected {
            let _ = connected.send(carrier.peer);
        }
        let (parts, body) = request.into_parts();
        let mut head = Request::from_parts(parts, ());
        // quic-go sends a length for known bodies, and zero only for methods that carry one.
        let length = match &body {
            RequestBody::Full(Some(data)) => Some(data.len()),
            RequestBody::Empty | RequestBody::Full(None) => {
                matches!(*head.method(), Method::POST | Method::PUT | Method::PATCH).then_some(0)
            }
            RequestBody::Stream(..) => None,
        };
        if let Some(length) = length {
            head.headers_mut()
                .insert(CONTENT_LENGTH, HeaderValue::from(length));
        }
        let mut sender = carrier
            .sender
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let stream = sender.send_request(head).await.map_err(io::Error::other)?;
        let (upload, mut download) = stream.split();
        tokio::spawn(send_quic_body(upload, body, carrier.clone()));
        let response = download.recv_response().await.map_err(io::Error::other)?;
        Ok(response.map(|()| {
            ResponseBody::Quic(QuicBody {
                stream: download,
                _carrier: carrier,
            })
        }))
    }
}

/// Sends a request body on its HTTP/3 stream. A failure resets the stream, and a closed
/// stream body makes later writes fail.
async fn send_quic_body(
    mut stream: RequestStream<Transmit, Bytes>,
    body: RequestBody,
    _carrier: Arc<QuicCarrier>,
) {
    let _ = async {
        match body {
            RequestBody::Empty | RequestBody::Full(None) => {}
            RequestBody::Full(Some(data)) => stream.send_data(data).await?,
            RequestBody::Stream(mut receiver, _drained) => {
                while let Some(data) = receiver.recv().await {
                    stream.send_data(data).await?;
                }
            }
        }
        stream.finish().await
    }
    .await;
}

pub(crate) struct QuicBody {
    stream: RequestStream<Receive, Bytes>,
    _carrier: Arc<QuicCarrier>,
}

/// A response body from either carrier.
pub(crate) enum ResponseBody {
    Hyper(Incoming),
    Quic(QuicBody),
}

impl ResponseBody {
    /// Polls the next data chunk, skipping trailers.
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        match self {
            Self::Hyper(body) => loop {
                match ready!(Pin::new(&mut *body).poll_frame(cx)) {
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data() {
                            return Poll::Ready(Some(Ok(data)));
                        }
                    }
                    Some(Err(error)) => {
                        return Poll::Ready(Some(Err(io::Error::other(error.to_string()))));
                    }
                    None => return Poll::Ready(None),
                }
            },
            Self::Quic(body) => Poll::Ready(match ready!(body.stream.poll_recv_data(cx)) {
                Ok(Some(mut data)) => Some(Ok(data.copy_to_bytes(data.remaining()))),
                Ok(None) => None,
                Err(error) => Some(Err(io::Error::other(error.to_string()))),
            }),
        }
    }
}

/// Converts a pooled client error into the innermost I/O error when there is one.
fn client_error(error: hyper_util::client::legacy::Error) -> io::Error {
    let mut source: Option<&(dyn std::error::Error + 'static)> = error.source();
    while let Some(current) = source {
        if let Some(io) = current.downcast_ref::<io::Error>() {
            return io::Error::new(io.kind(), io.to_string());
        }
        source = current.source();
    }
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(current) = source {
        message.push_str(": ");
        message.push_str(&current.to_string());
        source = current.source();
    }
    io::Error::other(message)
}

/// Request bodies: none, a whole packet, or bytes streamed from the connection.
pub(crate) enum RequestBody {
    Empty,
    Full(Option<Bytes>),
    /// Streamed bytes, with a signal dropped once the stream has been read to its end.
    Stream(mpsc::Receiver<Bytes>, Option<oneshot::Sender<()>>),
}

impl Body for RequestBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        match self.get_mut() {
            Self::Empty => Poll::Ready(None),
            Self::Full(data) => Poll::Ready(data.take().map(|data| Ok(Frame::data(data)))),
            Self::Stream(receiver, drained) => {
                let data = ready!(receiver.poll_recv(cx));
                if data.is_none() {
                    drained.take();
                }
                Poll::Ready(data.map(|data| Ok(Frame::data(data))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Empty | Self::Full(None))
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Empty | Self::Full(None) => SizeHint::with_exact(0),
            Self::Full(Some(data)) => SizeHint::with_exact(data.len() as u64),
            Self::Stream(..) => SizeHint::default(),
        }
    }
}

pub(crate) fn build_request(
    template: RequestTemplate,
    body: RequestBody,
) -> io::Result<Request<RequestBody>> {
    let uri = format!("https://{}{}", template.host, template.path_and_query());
    let mut request = Request::builder()
        .method(template.method)
        .uri(uri)
        .body(body)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    *request.headers_mut() = template.headers;
    request_gzip(&mut request);
    Ok(request)
}

/// Go's HTTP transports ask for gzip unless the request chose an encoding or a range.
fn request_gzip<B>(request: &mut Request<B>) {
    let headers = request.headers();
    if request.method() != Method::HEAD
        && !headers.contains_key(ACCEPT_ENCODING)
        && !headers.contains_key(RANGE)
    {
        request
            .headers_mut()
            .insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    }
}

/// Go's `Response.Status` text, such as `404 Not Found`.
pub(crate) fn status_text(status: StatusCode) -> String {
    match status.canonical_reason() {
        Some(reason) => format!("{} {reason}", status.as_u16()),
        None => format!("{} ", status.as_u16()),
    }
}

async fn drain(mut body: ResponseBody) {
    while let Some(Ok(_)) = std::future::poll_fn(|cx| body.poll_data(cx)).await {}
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

type ErrorSlot = Arc<Mutex<Option<String>>>;

fn slot_error(slot: &ErrorSlot) -> io::Error {
    match slot
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone()
    {
        Some(message) => io::Error::other(message),
        None => io::ErrorKind::BrokenPipe.into(),
    }
}

/// Creates a transport for one dial route.
pub type MakeTransport<'a> = dyn Fn() -> Transport + Send + Sync + 'a;

/// Reuse managers for one dial route. Replace them when the route changes.
pub struct ReuseSet {
    pub(crate) upload: Option<ReuseManager>,
    pub(crate) download: Option<ReuseManager>,
}

/// An XHTTP client for one outbound proxy.
pub struct Client {
    config: Arc<Config>,
    mode: Mode,
    max_each_post: Range,
    min_post_interval: Range,
    session_ids: SessionIds,
}

impl Client {
    /// Validates the configuration the way the reference constructor does.
    pub fn new(config: Config, has_reality: bool) -> Result<Self, String> {
        let mode = match config.effective_mode(has_reality) {
            "stream-one" => Mode::StreamOne,
            "stream-up" => Mode::StreamUp,
            "packet-up" => Mode::PacketUp,
            mode => return Err(format!("xhttp mode {mode} is not implemented yet")),
        };
        let max_each_post = config.sc_max_each_post_bytes()?;
        let min_post_interval = config.sc_min_posts_interval_ms()?;
        let session_ids = config.session_ids()?;
        if let Some(reuse) = &config.reuse {
            ReuseManager::new(reuse)?;
            if let Some(reuse) = config
                .download
                .as_ref()
                .and_then(|download| download.reuse.as_ref())
            {
                ReuseManager::new(reuse)?;
            }
        }
        Ok(Self {
            config: Arc::new(config),
            mode,
            max_each_post,
            min_post_interval,
            session_ids,
        })
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Creates connection reuse managers when `reuse-settings` is configured. Download reuse
    /// applies only together with upload reuse, as in the reference client.
    pub fn reuse_set(&self) -> ReuseSet {
        let Some(reuse) = &self.config.reuse else {
            return ReuseSet {
                upload: None,
                download: None,
            };
        };
        let download = self
            .config
            .download
            .as_ref()
            .and_then(|download| download.reuse.as_ref())
            .and_then(|reuse| ReuseManager::new(reuse).ok());
        ReuseSet {
            upload: ReuseManager::new(reuse).ok(),
            download,
        }
    }

    /// Opens one proxied stream. `download` creates transports for `download-settings`.
    pub async fn dial(
        &self,
        reuse: &ReuseSet,
        upload: &MakeTransport<'_>,
        download: Option<&MakeTransport<'_>>,
    ) -> io::Result<ClientStream> {
        let upload = match &reuse.upload {
            Some(manager) => manager.get(upload),
            None => Lease::plain(upload()),
        };
        let download = download.map(|download| match &reuse.download {
            Some(manager) => manager.get(download),
            None => Lease::plain(download()),
        });
        match self.mode {
            Mode::StreamOne => self.dial_stream_one(upload).await,
            Mode::StreamUp => self.dial_stream_up(upload, download).await,
            Mode::PacketUp => self.dial_packet_up(upload, download).await,
        }
    }

    fn upload_method(&self) -> io::Result<Method> {
        Method::from_bytes(self.config.uplink_http_method().as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "net/http: invalid method {:?}",
                    self.config.uplink_http_method()
                ),
            )
        })
    }

    async fn dial_stream_one(&self, upload: Lease) -> io::Result<ClientStream> {
        let template = self
            .config
            .stream_request(self.upload_method()?, "", true)
            .map_err(io::Error::other)?;
        let (sender, receiver) = mpsc::channel(BODY_QUEUE);
        let (drained_signal, drained) = oneshot::channel();
        let request = build_request(
            template,
            RequestBody::Stream(receiver, Some(drained_signal)),
        )?;
        let (response, connected) = upload.transport.monitored_request(request);
        let (result, delivered) = oneshot::channel();
        let task = tokio::spawn(async move {
            let body = match response.await {
                Ok(response) if response.status().is_success() => Ok(response.into_body()),
                Ok(response) => Err(io::Error::other(format!(
                    "xhttp stream-one bad status: {}",
                    status_text(response.status())
                ))),
                Err(error) => Err(error),
            };
            let _ = result.send(body);
        });
        let task = AbortOnDrop(task);
        let (reader, peer) = Reader::wait(connected, delivered).await?;
        Ok(ClientStream {
            peer,
            reader,
            writer: Writer {
                sender: PollSender::new(sender),
                error: ErrorSlot::default(),
                started: None,
            },
            download: Some(task),
            drained: Some(drained),
            closing: None,
            tasks: Vec::new(),
            leases: vec![upload],
            packet_upload: None,
        })
    }

    fn download_request(&self, session: &str) -> io::Result<RequestTemplate> {
        let config = self.config.download.as_deref().unwrap_or(&self.config);
        config
            .stream_request(Method::GET, session, false)
            .map_err(io::Error::other)
    }

    /// Starts the download GET and waits until its carrier is connected.
    async fn open_download(
        &self,
        transport: &Transport,
        session: &str,
    ) -> io::Result<(Reader, AbortOnDrop, Option<IpAddr>)> {
        let template = self.download_request(session)?;
        let request = build_request(template, RequestBody::Empty)?;
        let (response, connected) = transport.monitored_request(request);
        let mode = self.mode.as_str();
        let (result, delivered) = oneshot::channel();
        let task = tokio::spawn(async move {
            let body = match response.await {
                Ok(response) if response.status() == StatusCode::OK => Ok(response.into_body()),
                Ok(response) => Err(io::Error::other(format!(
                    "xhttp {mode} download bad status: {}",
                    status_text(response.status())
                ))),
                Err(error) => Err(error),
            };
            let _ = result.send(body);
        });
        let task = AbortOnDrop(task);
        let (reader, peer) = Reader::wait(connected, delivered).await?;
        Ok((reader, task, peer))
    }

    async fn dial_stream_up(
        &self,
        upload: Lease,
        download: Option<Lease>,
    ) -> io::Result<ClientStream> {
        let session = self.session_ids.generate();
        let download_transport = download.as_ref().unwrap_or(&upload).transport.clone();
        let upload_template = self
            .config
            .stream_request(self.upload_method()?, &session, true)
            .map_err(io::Error::other)?;
        let (reader, download_task, peer) =
            self.open_download(&download_transport, &session).await?;
        let (sender, receiver) = mpsc::channel(BODY_QUEUE);
        let (drained_signal, drained) = oneshot::channel();
        let request = build_request(
            upload_template,
            RequestBody::Stream(receiver, Some(drained_signal)),
        )?;
        let (response, connected) = upload.transport.monitored_request(request);
        let (started, upload_started) = oneshot::channel();
        let error = ErrorSlot::default();
        let upload_error = error.clone();
        let upload_task = tokio::spawn(async move {
            let mut response = std::pin::pin!(response);
            let response = tokio::select! {
                biased;
                response = &mut response => {
                    let result = response.as_ref().map(|_| ()).map_err(|error| {
                        io::Error::new(error.kind(), error.to_string())
                    });
                    let _ = started.send(result);
                    response
                }
                Some(_) = connected.wait() => {
                    let _ = started.send(Ok(()));
                    response.await
                }
            };
            let failure = match response {
                Ok(response) => {
                    let status = response.status();
                    drain(response.into_body()).await;
                    (!status.is_success()).then(|| {
                        format!("xhttp stream-up upload bad status: {}", status_text(status))
                    })
                }
                Err(error) => Some(error.to_string()),
            };
            if let Some(failure) = failure {
                *upload_error
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()) = Some(failure);
            }
        });
        let mut leases = vec![upload];
        leases.extend(download);
        Ok(ClientStream {
            peer,
            reader,
            writer: Writer {
                sender: PollSender::new(sender),
                error,
                started: Some(upload_started),
            },
            download: Some(download_task),
            drained: Some(drained),
            closing: None,
            tasks: vec![AbortOnDrop(upload_task)],
            leases,
            packet_upload: None,
        })
    }

    async fn dial_packet_up(
        &self,
        upload: Lease,
        download: Option<Lease>,
    ) -> io::Result<ClientStream> {
        let session = self.session_ids.generate();
        let download_transport = download.as_ref().unwrap_or(&upload).transport.clone();
        let (reader, download_task, peer) =
            self.open_download(&download_transport, &session).await?;
        let (sender, receiver) = mpsc::channel(BODY_QUEUE);
        let (drained_signal, drained) = oneshot::channel();
        let error = ErrorSlot::default();
        let poster = PacketPoster {
            config: self.config.clone(),
            session,
            seq: 0,
            upload,
        };
        let max = usize::try_from(self.max_each_post.rand())
            .unwrap_or(1)
            .max(1);
        let packet_upload = tokio::spawn(write_packets(
            receiver,
            poster,
            max,
            self.min_post_interval,
            error.clone(),
            drained_signal,
        ));
        Ok(ClientStream {
            peer,
            reader,
            writer: Writer {
                sender: PollSender::new(sender),
                error,
                started: None,
            },
            download: Some(download_task),
            drained: Some(drained),
            closing: None,
            tasks: Vec::new(),
            leases: download.into_iter().collect(),
            packet_upload: Some(packet_upload),
        })
    }
}

struct PacketPoster {
    config: Arc<Config>,
    session: String,
    seq: u64,
    upload: Lease,
}

impl PacketPoster {
    async fn post(&mut self, data: Bytes) -> io::Result<()> {
        let seq = self.seq;
        self.seq += 1;
        let (template, body) = self
            .config
            .packet_request(&self.session, seq, &data)
            .map_err(io::Error::other)?;
        let body = match body {
            Some(body) => RequestBody::Full(Some(Bytes::from(body))),
            None => RequestBody::Empty,
        };
        let response = self
            .upload
            .transport
            .request(build_request(template, body)?)
            .await?;
        let status = response.status();
        drain(response.into_body()).await;
        if status != StatusCode::OK {
            return Err(io::Error::other(format!(
                "xhttp packet-up bad status: {}",
                status_text(status)
            )));
        }
        Ok(())
    }
}

/// Batches writes into one upload per interval, up to `max` bytes each, in sequence order.
/// Dropping `_drained` on return tells a closing stream that the last batch was posted.
async fn write_packets(
    mut receiver: mpsc::Receiver<Bytes>,
    mut poster: PacketPoster,
    max: usize,
    interval: Range,
    error: ErrorSlot,
    _drained: oneshot::Sender<()>,
) {
    let mut carry: Option<Bytes> = None;
    loop {
        let first = match carry.take() {
            Some(data) => data,
            None => match receiver.recv().await {
                Some(data) => data,
                None => return,
            },
        };
        let mut buffer = BytesMut::new();
        let mut pending = Some(first);
        let delay = Duration::from_millis(interval.rand().max(0) as u64);
        let timer = sleep(delay);
        tokio::pin!(timer);
        let mut closed = false;
        loop {
            if let Some(mut data) = pending.take() {
                let room = max - buffer.len();
                if data.len() > room {
                    buffer.extend_from_slice(&data.split_to(room));
                    carry = Some(data);
                } else {
                    buffer.extend_from_slice(&data);
                }
            }
            if buffer.len() >= max {
                timer.as_mut().await;
                break;
            }
            tokio::select! {
                () = &mut timer => break,
                data = receiver.recv() => match data {
                    Some(data) => pending = Some(data),
                    None => {
                        closed = true;
                        break;
                    }
                },
            }
        }
        let result = if closed {
            timeout(CLOSE_FLUSH_TIMEOUT, poster.post(buffer.freeze()))
                .await
                .unwrap_or(Ok(()))
        } else {
            poster.post(buffer.freeze()).await
        };
        if let Err(failure) = result {
            *error.lock().unwrap_or_else(|error| error.into_inner()) = Some(failure.to_string());
            return;
        }
        if closed {
            return;
        }
    }
}

enum ReadState {
    Waiting(oneshot::Receiver<io::Result<ResponseBody>>),
    Body(ResponseBody),
    Eof,
    Failed(io::ErrorKind, String),
}

struct Reader {
    state: ReadState,
    pending: Bytes,
}

impl Reader {
    /// Stops the download: later reads see end of stream.
    fn close(&mut self) {
        self.state = ReadState::Eof;
        self.pending = Bytes::new();
    }

    /// Returns once the transport has a carrier, or with the request error when it fails first.
    async fn wait(
        connected: RequestConnection,
        mut delivered: oneshot::Receiver<io::Result<ResponseBody>>,
    ) -> io::Result<(Self, Option<IpAddr>)> {
        let (state, peer) = tokio::select! {
            biased;
            Some(peer) = connected.wait() => (ReadState::Waiting(delivered), peer),
            result = &mut delivered => match result {
                Ok(Ok(body)) => (ReadState::Body(body), None),
                Ok(Err(error)) => return Err(error),
                Err(_) => return Err(io::Error::other("xhttp: request canceled")),
            },
        };
        Ok((
            Self {
                state,
                pending: Bytes::new(),
            },
            peer,
        ))
    }

    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.pending.is_empty() {
                let count = self.pending.len().min(buffer.remaining());
                buffer.put_slice(&self.pending.split_to(count));
                return Poll::Ready(Ok(()));
            }
            match &mut self.state {
                ReadState::Waiting(delivered) => {
                    self.state = match ready!(Pin::new(delivered).poll(cx)) {
                        Ok(Ok(body)) => ReadState::Body(body),
                        Ok(Err(error)) => ReadState::Failed(error.kind(), error.to_string()),
                        Err(_) => ReadState::Failed(
                            io::ErrorKind::Other,
                            "xhttp: request canceled".to_owned(),
                        ),
                    };
                }
                ReadState::Body(body) => match ready!(body.poll_data(cx)) {
                    Some(Ok(data)) => self.pending = data,
                    Some(Err(error)) => {
                        self.state = ReadState::Failed(error.kind(), error.to_string());
                    }
                    None => self.state = ReadState::Eof,
                },
                ReadState::Eof => return Poll::Ready(Ok(())),
                ReadState::Failed(kind, message) => {
                    return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
                }
            }
        }
    }
}

struct Writer {
    sender: PollSender<Bytes>,
    error: ErrorSlot,
    started: Option<oneshot::Receiver<io::Result<()>>>,
}

/// One proxied XHTTP connection.
pub struct ClientStream {
    reader: Reader,
    writer: Writer,
    peer: Option<IpAddr>,
    /// Delivers the response the reader consumes. Closing cancels it.
    download: Option<AbortOnDrop>,
    /// Resolves once the upload has handed its last bytes to the transport.
    drained: Option<oneshot::Receiver<()>>,
    closing: Option<Pin<Box<Sleep>>>,
    tasks: Vec<AbortOnDrop>,
    leases: Vec<Lease>,
    packet_upload: Option<JoinHandle<()>>,
}

impl ClientStream {
    /// The address of the server that carries the download.
    pub fn peer(&self) -> Option<IpAddr> {
        self.peer
    }
}

impl AsyncRead for ClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().reader.poll_read(cx, buffer)
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let writer = &mut self.get_mut().writer;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(started) = &mut writer.started {
            // The reference pipe cannot accept the first bytes before the upload starts.
            let result = ready!(Pin::new(started).poll(cx));
            writer.started = None;
            result.unwrap_or_else(|_| Err(slot_error(&writer.error)))?;
        }
        if ready!(writer.sender.poll_reserve(cx)).is_err() {
            return Poll::Ready(Err(slot_error(&writer.error)));
        }
        let count = data.len().min(WRITE_CHUNK);
        if writer
            .sender
            .send_item(Bytes::copy_from_slice(&data[..count]))
            .is_err()
        {
            return Poll::Ready(Err(slot_error(&writer.error)));
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// The reference connection has no `CloseWrite`, so relays close it fully instead: the
    /// upload ends and gets up to a second to drain, like the reference packet writer's final
    /// flush, and then the download is cancelled so the server drops the session.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.writer.sender.close();
        if let Some(drained) = &mut this.drained {
            let closing = this
                .closing
                .get_or_insert_with(|| Box::pin(sleep(CLOSE_FLUSH_TIMEOUT)));
            if Pin::new(drained).poll(cx).is_pending() && closing.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.drained = None;
            this.closing = None;
        }
        this.reader.close();
        this.download = None;
        this.tasks.clear();
        this.leases.clear();
        if let Some(upload) = this.packet_upload.take() {
            upload.abort();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for ClientStream {
    fn drop(&mut self) {
        let Some(mut upload) = self.packet_upload.take() else {
            return;
        };
        self.writer.sender.close();
        // Give the final POST a bounded flush even when the caller drops the stream.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                if timeout(CLOSE_FLUSH_TIMEOUT, &mut upload).await.is_err() {
                    upload.abort();
                }
            });
        } else {
            upload.abort();
        }
    }
}
