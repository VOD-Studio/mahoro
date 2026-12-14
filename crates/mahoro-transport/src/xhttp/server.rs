//! XHTTP server: per-listener sessions served over HTTP/1.1 and HTTP/2 connections.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::{Bytes, BytesMut};
use http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD,
    CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HOST, HeaderName, HeaderValue, ORIGIN,
    REFERER, SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body::Body;
use http_body_util::{BodyExt as _, combinators::UnsyncBoxBody};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tokio::time::sleep;
use tokio_util::sync::{CancellationToken, PollSender};

use crate::grpc;

use super::client::RequestBody;
use super::padding::{generate_padding, padding_is_valid};
use super::{
    Config, PLACEMENT_AUTO, PLACEMENT_BODY, PLACEMENT_COOKIE, PLACEMENT_HEADER, PLACEMENT_PATH,
    PLACEMENT_QUERY, PLACEMENT_QUERY_IN_HEADER, Range,
};

const HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const ORPHAN_SESSION_TIMEOUT: Duration = Duration::from_secs(30);
/// Go's `http.DefaultMaxHeaderBytes`, which also bounds uplink data carried in headers.
const MAX_HEADER_BYTES: usize = 1 << 20;
/// Enough HTTP/1.1 header lines for header-placed uplink data in 64-byte chunks.
const MAX_CHUNKED_HEADERS: usize = MAX_HEADER_BYTES / 64 + 128;
const BODY_QUEUE: usize = 4;
const WRITE_CHUNK: usize = 32 * 1024;
const ERR_CLOSED_PIPE: &str = "io: read/write on closed pipe";
const ERR_READER_EXISTS: &str = "uploadQueue.reader already exists";
const ERR_QUEUE_TOO_LARGE: &str = "packet queue is too large";

struct QueueState {
    packets: HashMap<u64, Bytes>,
    next_seq: u64,
    closed: bool,
    max_packets: usize,
    reader: Option<Incoming>,
    has_reader: bool,
    waker: Option<Waker>,
}

/// Reorders `packet-up` uploads by sequence number, or carries one `stream-up` upload body.
struct UploadQueue {
    state: Mutex<QueueState>,
    popped: Notify,
}

impl UploadQueue {
    fn new(max_packets: usize) -> Self {
        Self {
            state: Mutex::new(QueueState {
                packets: HashMap::new(),
                next_seq: 0,
                closed: false,
                max_packets,
                reader: None,
                has_reader: false,
                waker: None,
            }),
            popped: Notify::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, QueueState> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn push_reader(&self, reader: Incoming) -> Result<(), &'static str> {
        let mut state = self.lock();
        if state.closed {
            return Err(ERR_CLOSED_PIPE);
        }
        if state.has_reader {
            return Err(ERR_READER_EXISTS);
        }
        state.reader = Some(reader);
        state.has_reader = true;
        if let Some(waker) = state.waker.take() {
            waker.wake();
        }
        Ok(())
    }

    async fn push_packet(&self, seq: u64, payload: Bytes) -> Result<(), &'static str> {
        {
            let state = self.lock();
            if state.closed {
                return Err(ERR_CLOSED_PIPE);
            }
            if state.has_reader {
                return Err(ERR_READER_EXISTS);
            }
        }
        loop {
            let popped = self.popped.notified();
            {
                let mut state = self.lock();
                if state.closed {
                    return Err(ERR_CLOSED_PIPE);
                }
                if state.packets.len() <= state.max_packets {
                    state.packets.insert(seq, payload);
                    if let Some(waker) = state.waker.take() {
                        waker.wake();
                    }
                    return Ok(());
                }
            }
            popped.await;
        }
    }

    fn close(&self) {
        let mut state = self.lock();
        state.closed = true;
        state.reader = None;
        if let Some(waker) = state.waker.take() {
            waker.wake();
        }
        drop(state);
        self.popped.notify_waiters();
    }

    /// Fills `pending` with the next packet, or moves the upload body into `body`.
    fn poll_next(
        &self,
        cx: &mut Context<'_>,
        pending: &mut Bytes,
        body: &mut Option<Incoming>,
    ) -> Poll<io::Result<bool>> {
        let mut state = self.lock();
        let next = state.next_seq;
        if let Some(payload) = state.packets.remove(&next) {
            state.next_seq += 1;
            *pending = payload;
            drop(state);
            self.popped.notify_waiters();
            return Poll::Ready(Ok(true));
        }
        if let Some(reader) = state.reader.take() {
            *body = Some(reader);
            return Poll::Ready(Ok(true));
        }
        if state.closed {
            return Poll::Ready(Ok(false));
        }
        if state.packets.len() > state.max_packets {
            return Poll::Ready(Err(io::Error::other(ERR_QUEUE_TOO_LARGE)));
        }
        state.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

struct Session {
    queue: Arc<UploadQueue>,
    connected: CancellationToken,
    closed: CancellationToken,
}

struct Limits {
    padding: Range,
    max_each_post: Range,
    stream_up_secs: Range,
}

struct Inner {
    config: Config,
    path: String,
    /// HTTP/1.1 header line limit, raised when uplink data can arrive in headers.
    max_headers: Option<usize>,
    limits: Limits,
    max_buffered_posts: usize,
    sessions: Mutex<HashMap<String, Arc<Session>>>,
}

pub type ResponseBody = UnsyncBoxBody<Bytes, io::Error>;

/// The XHTTP handler of one listener. Sessions span the listener's connections.
#[derive(Clone)]
pub struct Server {
    inner: Arc<Inner>,
}

impl Server {
    pub fn new(config: Config) -> Result<Self, String> {
        let padding = config.x_padding_bytes()?;
        let max_each_post = config.sc_max_each_post_bytes()?;
        let stream_up_secs = config.sc_stream_up_server_secs()?;
        let max_buffered_posts = config.sc_max_buffered_posts()?;
        Ok(Self {
            inner: Arc::new(Inner {
                path: config.normalized_path(),
                max_headers: matches!(
                    config.uplink_data_placement(),
                    PLACEMENT_HEADER | PLACEMENT_AUTO
                )
                .then_some(MAX_CHUNKED_HEADERS),
                config,
                limits: Limits {
                    padding,
                    max_each_post,
                    stream_up_secs,
                },
                max_buffered_posts: usize::try_from(max_buffered_posts.max).unwrap_or(usize::MAX),
                sessions: Mutex::new(HashMap::new()),
            }),
        })
    }

    /// XHTTP owns its normalized path prefix before validating the request host or padding.
    pub fn handles_path(&self, path: &str) -> bool {
        percent_decode_str(path)
            .decode_utf8_lossy()
            .starts_with(&self.inner.path)
    }

    /// Handles one request from a listener that shares the connection with other protocols.
    pub async fn handle_request<F, Fut>(
        &self,
        request: Request<Incoming>,
        handler: &F,
    ) -> Response<ResponseBody>
    where
        F: Fn(ServerStream) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.inner
            .clone()
            .handle(request, handler)
            .await
            .map(|body| body.boxed_unsync())
    }

    pub fn http1_builder(&self) -> http1::Builder {
        let mut builder = http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .keep_alive_read_timeout(HTTP_IDLE_TIMEOUT, 4)
            .max_buf_size(MAX_HEADER_BYTES + 64 * 1024);
        if let Some(count) = self.inner.max_headers {
            builder.max_headers(count);
        }
        builder
    }

    pub fn http2_builder(&self, http2_alpn: bool) -> http2::Builder<TokioExecutor> {
        let mut builder = http2::Builder::new(TokioExecutor::new());
        builder
            .max_concurrent_streams(grpc::HTTP2_MAX_CONCURRENT_STREAMS)
            .initial_stream_window_size(grpc::HTTP2_RECEIVE_WINDOW)
            .initial_connection_window_size(grpc::HTTP2_RECEIVE_WINDOW)
            .max_frame_size(grpc::HTTP2_MAX_FRAME_SIZE)
            .max_header_list_size(grpc::HTTP2_MAX_HEADER_LIST_SIZE)
            .header_table_size(grpc::HTTP2_HEADER_TABLE_SIZE)
            .go_settings_order(true)
            .handshake_timeouts(
                http2_alpn.then_some(grpc::HTTP2_TLS_PREFACE_TIMEOUT),
                Some(grpc::HTTP2_INITIAL_SETTINGS_TIMEOUT),
            )
            .timer(TokioTimer::new())
            .idle_timeout(HTTP_IDLE_TIMEOUT);
        builder
    }

    /// Serves HTTP/1.1 and HTTP/2 (with or without TLS) on one accepted connection. Each tunnel
    /// stream goes to `handler`.
    pub async fn serve<IO, F, Fut>(&self, io: IO, handler: F) -> io::Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Fn(ServerStream) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.serve_with_alpn(io, false, handler).await
    }

    /// Serves the connection with the protocol selected by its TLS handshake.
    pub async fn serve_with_alpn<IO, F, Fut>(
        &self,
        mut io: IO,
        http2_alpn: bool,
        handler: F,
    ) -> io::Result<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Fn(ServerStream) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let inner = self.inner.clone();
        let service = service_fn(move |request| {
            let inner = inner.clone();
            let handler = handler.clone();
            async move { Ok::<_, Infallible>(inner.handle(request, &handler).await) }
        });
        let (h2, prefix) = if http2_alpn {
            (true, Vec::new())
        } else {
            grpc::peek_http2(&mut io).await?
        };
        let (reader, writer) = tokio::io::split(io);
        let io = TokioIo::new(tokio::io::join(prefix.as_slice().chain(reader), writer));
        if h2 {
            self.http2_builder(http2_alpn)
                .serve_connection(io, service)
                .await
        } else {
            self.http1_builder().serve_connection(io, service).await
        }
        .map_err(io::Error::other)
    }
}

fn plain(status: StatusCode, mut headers: HeaderMap, message: &str) -> Response<RequestBody> {
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.remove(CONTENT_LENGTH);
    let mut response = Response::new(RequestBody::Full(Some(Bytes::from(format!("{message}\n")))));
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

fn not_found() -> Response<RequestBody> {
    plain(
        StatusCode::NOT_FOUND,
        HeaderMap::new(),
        "404 page not found",
    )
}

fn respond(status: StatusCode, headers: HeaderMap, body: RequestBody) -> Response<RequestBody> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

fn header_text(headers: &HeaderMap, name: impl http::header::AsHeaderName) -> &str {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
}

fn query_value(query: &str, key: &str) -> Option<String> {
    form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

fn url_query(url: &str) -> &str {
    let url = url.split('#').next().unwrap_or_default();
    url.split_once('?').map_or("", |(_, query)| query)
}

/// Go's `Request.Cookie`: the first valid cookie named `name`, or the first cookie for `""`.
fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for line in headers.get_all(COOKIE) {
        let Ok(line) = line.to_str() else { continue };
        for part in line.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            if key.is_empty() || !key.bytes().all(is_token) || (!name.is_empty() && key != name) {
                continue;
            }
            let value = value
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .unwrap_or(value);
            if !value
                .bytes()
                .all(|byte| (0x20..0x7f).contains(&byte) && !matches!(byte, b'"' | b';' | b'\\'))
            {
                continue;
            }
            return Some(value.to_owned());
        }
    }
    None
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn split_host(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some((inner, port)) = rest.split_once(']')
            && port.starts_with(':')
        {
            return inner;
        }
        return host;
    }
    match host.split_once(':') {
        Some((name, port)) if !port.contains(':') => name,
        _ => host,
    }
}

fn equal_host(a: &str, b: &str) -> bool {
    let (a, b) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
    split_host(&a) == split_host(&b)
}

fn request_host(request: &Request<Incoming>) -> String {
    if let Some(authority) = request.uri().authority() {
        return authority.as_str().to_owned();
    }
    header_text(request.headers(), HOST).to_owned()
}

impl Inner {
    fn allows(&self, modes: &[&str]) -> bool {
        let mode = self.config.normalized_mode();
        mode == "auto" || modes.contains(&mode)
    }

    fn upsert(self: &Arc<Self>, id: &str) -> Arc<Session> {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(session) = sessions.get(id) {
            return session.clone();
        }
        let session = Arc::new(Session {
            queue: Arc::new(UploadQueue::new(self.max_buffered_posts)),
            connected: CancellationToken::new(),
            closed: CancellationToken::new(),
        });
        sessions.insert(id.to_owned(), session.clone());
        let inner = Arc::downgrade(self);
        let (id, connected) = (id.to_owned(), session.connected.clone());
        tokio::spawn(async move {
            tokio::select! {
                () = sleep(ORPHAN_SESSION_TIMEOUT) => {
                    if let Some(inner) = inner.upgrade() {
                        inner.delete(&id);
                    }
                }
                () = connected.cancelled() => {}
            }
        });
        session
    }

    fn delete(&self, id: &str) {
        let removed = self
            .sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(id);
        if let Some(session) = removed {
            session.queue.close();
            session.closed.cancel();
        }
    }

    fn cors(&self, method: &Method, request: &HeaderMap, headers: &mut HeaderMap) {
        let origin = header_text(request, ORIGIN);
        let origin = if origin.is_empty() { "*" } else { origin };
        if let Ok(origin) = HeaderValue::from_str(origin) {
            headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        }
        if self.config.uses_cookies() {
            headers.insert(
                ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
        if method == Method::OPTIONS {
            for (requested, allowed) in [
                (ACCESS_CONTROL_REQUEST_METHOD, ACCESS_CONTROL_ALLOW_METHODS),
                (ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_ALLOW_HEADERS),
            ] {
                let value = header_text(request, requested);
                let value = if value.is_empty() { "*" } else { value };
                if let Ok(value) = HeaderValue::from_str(value) {
                    headers.insert(allowed, value);
                }
            }
        }
    }

    fn response_padding(&self, headers: &mut HeaderMap) {
        let length = self.limits.padding.rand();
        let config = &self.config;
        let (placement, key, header, method) = if config.x_padding_obfs_mode {
            (
                config.x_padding_placement.as_str(),
                config.x_padding_key.as_str(),
                config.x_padding_header.as_str(),
                config.x_padding_method.as_str(),
            )
        } else {
            (PLACEMENT_HEADER, "", "X-Padding", "")
        };
        let value = generate_padding(method, length);
        let set = |headers: &mut HeaderMap, name: &str, value: &str| {
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                headers.insert(name, value);
            }
        };
        match placement {
            PLACEMENT_HEADER => set(headers, header, &value),
            PLACEMENT_QUERY_IN_HEADER => set(headers, header, &format!("?{key}={value}")),
            PLACEMENT_COOKIE if !key.is_empty() && !value.is_empty() => {
                if let Ok(cookie) = HeaderValue::from_str(&format!("{key}={value}; Path=/")) {
                    headers.append(SET_COOKIE, cookie);
                }
            }
            _ => {}
        }
    }

    fn request_padding(&self, request: &Request<Incoming>) -> String {
        let headers = request.headers();
        let query = request.uri().query().unwrap_or_default();
        let config = &self.config;
        if !config.x_padding_obfs_mode {
            let referer = header_text(headers, REFERER);
            if referer.is_empty() {
                return query_value(query, "x_padding").unwrap_or_default();
            }
            return query_value(url_query(referer), "x_padding").unwrap_or_default();
        }
        let key = config.x_padding_key.as_str();
        if let Some(value) = cookie(headers, key).filter(|value| !value.is_empty()) {
            return value;
        }
        let value = HeaderName::from_bytes(config.x_padding_header.as_bytes())
            .ok()
            .map(|name| header_text(headers, name).to_owned())
            .unwrap_or_default();
        if !value.is_empty() {
            if config.x_padding_placement == PLACEMENT_HEADER {
                return value;
            }
            return query_value(url_query(&value), key).unwrap_or_default();
        }
        query_value(query, key).unwrap_or_default()
    }

    fn meta(&self, request: &Request<Incoming>, path: &str) -> (String, String) {
        let config = &self.config;
        let (session_placement, seq_placement) =
            (config.session_placement(), config.seq_placement());
        let subpath: Vec<&str> =
            if session_placement == PLACEMENT_PATH || seq_placement == PLACEMENT_PATH {
                path.get(self.path.len()..)
                    .unwrap_or_default()
                    .split('/')
                    .collect()
            } else {
                Vec::new()
            };
        let mut part = 0;
        let query = request.uri().query().unwrap_or_default();
        let mut extract = |placement: &str, key: &str| -> String {
            match placement {
                PLACEMENT_PATH => {
                    let value = subpath.get(part).copied().unwrap_or_default().to_owned();
                    if part < subpath.len() {
                        part += 1;
                    }
                    value
                }
                PLACEMENT_QUERY => query_value(query, key).unwrap_or_default(),
                PLACEMENT_HEADER => HeaderName::from_bytes(key.as_bytes())
                    .ok()
                    .map(|name| header_text(request.headers(), name).to_owned())
                    .unwrap_or_default(),
                PLACEMENT_COOKIE => cookie(request.headers(), key).unwrap_or_default(),
                _ => String::new(),
            }
        };
        let session = extract(session_placement, config.session_key());
        let seq = extract(seq_placement, config.seq_key());
        (session, seq)
    }

    async fn handle<F, Fut>(
        self: Arc<Self>,
        request: Request<Incoming>,
        handler: &F,
    ) -> Response<RequestBody>
    where
        F: Fn(ServerStream) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let path = percent_decode_str(request.uri().path())
            .decode_utf8_lossy()
            .into_owned();
        if !self.config.host.is_empty() && !equal_host(&request_host(&request), &self.config.host) {
            return not_found();
        }
        if !path.starts_with(&self.path) {
            return not_found();
        }
        let method = request.method().clone();
        let mut headers = HeaderMap::new();
        self.cors(&method, request.headers(), &mut headers);
        self.response_padding(&mut headers);
        if method == Method::OPTIONS {
            return respond(StatusCode::OK, headers, RequestBody::Empty);
        }
        let padding = self.request_padding(&request);
        let range = self.limits.padding;
        if !padding_is_valid(
            &padding,
            range.min,
            range.max,
            &self.config.x_padding_method,
        ) {
            return plain(StatusCode::BAD_REQUEST, headers, "invalid xpadding");
        }
        let accepted_obfs_padding = self.config.x_padding_obfs_mode && !padding.is_empty();
        let (session_id, seq) = self.meta(&request, &path);
        let session = (!session_id.is_empty()).then(|| self.upsert(&session_id));
        let get = method == Method::GET;
        match (session, seq.is_empty(), get) {
            (Some(session), true, false) if self.allows(&["stream-up"]) => {
                let legacy_padding = !header_text(request.headers(), REFERER).is_empty();
                self.stream_up_upload(
                    request,
                    session,
                    headers,
                    legacy_padding || accepted_obfs_padding,
                )
            }
            (Some(session), false, false) if self.allows(&["packet-up"]) => {
                self.packet_up_upload(request, session, &seq, headers).await
            }
            (Some(session), true, true) if self.allows(&["stream-up", "packet-up"]) => {
                session.connected.cancel();
                self.sse_headers(&mut headers);
                let (sender, receiver) = mpsc::channel(BODY_QUEUE);
                let watcher = sender.clone();
                let close = CancellationToken::new();
                let stream = ServerStream {
                    reader: ServerReader::Queue {
                        queue: session.queue.clone(),
                        body: None,
                    },
                    pending: Bytes::new(),
                    sender: PollSender::new(sender),
                    close: Some(close.clone()),
                    on_close: Some(Box::new({
                        let inner = Arc::downgrade(&self);
                        move || {
                            if let Some(inner) = inner.upgrade() {
                                inner.delete(&session_id);
                            }
                        }
                    })),
                };
                let queue = session.queue.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = watcher.closed() => queue.close(),
                        () = close.cancelled() => {}
                    }
                });
                tokio::spawn(handler(stream));
                respond(StatusCode::OK, headers, RequestBody::Stream(receiver, None))
            }
            (None, true, false) if self.allows(&["stream-one", "stream-up"]) => {
                headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
                headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                let (stream, response) = ServerStream::from_body(request.into_body());
                tokio::spawn(handler(stream));
                respond(StatusCode::OK, headers, response)
            }
            _ => not_found(),
        }
    }

    fn sse_headers(&self, headers: &mut HeaderMap) {
        headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if !self.config.no_sse_header {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
        }
    }

    fn stream_up_upload(
        &self,
        request: Request<Incoming>,
        session: Arc<Session>,
        mut headers: HeaderMap,
        keep_alive_padding: bool,
    ) -> Response<RequestBody> {
        if let Err(error) = session.queue.push_reader(request.into_body()) {
            return plain(StatusCode::CONFLICT, headers, error);
        }
        self.sse_headers(&mut headers);
        let (sender, receiver) = mpsc::channel::<Bytes>(BODY_QUEUE);
        let padding = self.limits.padding;
        let interval = self.limits.stream_up_secs;
        let periodic = keep_alive_padding && interval.max > 0;
        tokio::spawn(async move {
            let closed = session.closed.clone();
            let writer = async {
                if !periodic {
                    sender.closed().await;
                    return;
                }
                loop {
                    let length = usize::try_from(padding.rand()).unwrap_or_default();
                    if sender.send(Bytes::from(vec![b'X'; length])).await.is_err() {
                        return;
                    }
                    let delay = Duration::from_secs(interval.rand().max(0) as u64);
                    tokio::select! {
                        () = sleep(delay) => {}
                        () = sender.closed() => return,
                    }
                }
            };
            tokio::select! {
                () = writer => {}
                () = closed.cancelled() => {}
            }
        });
        respond(StatusCode::OK, headers, RequestBody::Stream(receiver, None))
    }

    async fn packet_up_upload(
        &self,
        request: Request<Incoming>,
        session: Arc<Session>,
        seq: &str,
        mut headers: HeaderMap,
    ) -> Response<RequestBody> {
        let max = self.limits.max_each_post.max;
        let placement = self.config.uplink_data_placement();
        let key = &self.config.uplink_data_key;
        let mut payload = Vec::new();
        if placement == PLACEMENT_AUTO || placement == PLACEMENT_HEADER {
            let mut encoded = String::new();
            for index in 0.. {
                let chunk = HeaderName::from_bytes(format!("{key}-{index}").as_bytes())
                    .ok()
                    .map(|name| header_text(request.headers(), name).to_owned())
                    .unwrap_or_default();
                if chunk.is_empty() {
                    break;
                }
                encoded.push_str(&chunk);
            }
            match URL_SAFE_NO_PAD.decode(encoded) {
                Ok(data) => payload.extend(data),
                Err(_) => {
                    return plain(
                        StatusCode::BAD_REQUEST,
                        headers,
                        "invalid base64 in header's payload",
                    );
                }
            }
        }
        if placement == PLACEMENT_AUTO || placement == PLACEMENT_COOKIE {
            let mut encoded = String::new();
            for index in 0.. {
                match cookie(request.headers(), &format!("{key}_{index}")) {
                    Some(chunk) => encoded.push_str(&chunk),
                    None => break,
                }
            }
            match URL_SAFE_NO_PAD.decode(encoded) {
                Ok(data) => payload.extend(data),
                Err(_) => {
                    return plain(
                        StatusCode::BAD_REQUEST,
                        headers,
                        "invalid base64 in cookies' payload",
                    );
                }
            }
        }
        if placement == PLACEMENT_AUTO || placement == PLACEMENT_BODY {
            let declared = header_text(request.headers(), CONTENT_LENGTH)
                .parse::<i64>()
                .unwrap_or(-1);
            if declared > max {
                return plain(StatusCode::PAYLOAD_TOO_LARGE, headers, "body too large");
            }
            let limit = usize::try_from(max).unwrap_or(usize::MAX).saturating_add(1);
            match read_limited(request.into_body(), limit).await {
                Ok(body) => payload.extend(body),
                Err(_) => {
                    return plain(StatusCode::BAD_REQUEST, headers, "failed to read body");
                }
            }
        }
        if payload.len() as i64 > max {
            return plain(StatusCode::PAYLOAD_TOO_LARGE, headers, "body too large");
        }
        let Ok(seq) = seq.parse::<u64>() else {
            return plain(StatusCode::BAD_REQUEST, headers, "invalid xhttp seq");
        };
        let empty = payload.is_empty();
        if let Err(error) = session.queue.push_packet(seq, Bytes::from(payload)).await {
            return plain(StatusCode::INTERNAL_SERVER_ERROR, headers, error);
        }
        if empty {
            headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        respond(StatusCode::OK, headers, RequestBody::Empty)
    }
}

async fn read_limited(mut body: Incoming, limit: usize) -> Result<BytesMut, hyper::Error> {
    let mut data = BytesMut::new();
    while data.len() < limit {
        match body.frame().await {
            Some(frame) => {
                if let Ok(chunk) = frame?.into_data() {
                    let take = chunk.len().min(limit - data.len());
                    data.extend_from_slice(&chunk[..take]);
                }
            }
            None => break,
        }
    }
    Ok(data)
}

enum ServerReader {
    Body(Incoming),
    Queue {
        queue: Arc<UploadQueue>,
        body: Option<Incoming>,
    },
    Eof,
}

/// One tunnel stream accepted by an XHTTP listener.
pub struct ServerStream {
    reader: ServerReader,
    pending: Bytes,
    sender: PollSender<Bytes>,
    close: Option<CancellationToken>,
    on_close: Option<Box<dyn FnOnce() + Send + Sync>>,
}

fn poll_body(
    body: &mut Incoming,
    cx: &mut Context<'_>,
    pending: &mut Bytes,
) -> Poll<io::Result<bool>> {
    loop {
        match ready!(Pin::new(&mut *body).poll_frame(cx)) {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data()
                    && !data.is_empty()
                {
                    *pending = data;
                    return Poll::Ready(Ok(true));
                }
            }
            Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
            None => return Poll::Ready(Ok(false)),
        }
    }
}

impl ServerStream {
    pub(crate) fn from_body(body: Incoming) -> (Self, RequestBody) {
        let (sender, receiver) = mpsc::channel(BODY_QUEUE);
        let stream = Self {
            reader: ServerReader::Body(body),
            pending: Bytes::new(),
            sender: PollSender::new(sender),
            close: None,
            on_close: None,
        };
        (stream, RequestBody::Stream(receiver, None))
    }

    pub(crate) fn poll_read_limit(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
        limit: usize,
    ) -> Poll<io::Result<()>> {
        let limit = buffer.remaining().min(limit);
        if limit == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.pending.is_empty() {
                let count = self.pending.len().min(limit);
                buffer.put_slice(&self.pending.split_to(count));
                return Poll::Ready(Ok(()));
            }
            let more = match &mut self.reader {
                ServerReader::Body(body) => ready!(poll_body(body, cx, &mut self.pending))?,
                ServerReader::Queue { queue, body } => match body {
                    Some(body) => ready!(poll_body(body, cx, &mut self.pending))?,
                    None => ready!(queue.poll_next(cx, &mut self.pending, body))?,
                },
                ServerReader::Eof => false,
            };
            if !more {
                self.reader = ServerReader::Eof;
                return Poll::Ready(Ok(()));
            }
        }
    }

    pub(crate) fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        body: impl FnOnce() -> Bytes,
    ) -> Poll<io::Result<()>> {
        if ready!(self.sender.poll_reserve(cx)).is_err() || self.sender.send_item(body()).is_err() {
            return Poll::Ready(Err(io::Error::other(ERR_CLOSED_PIPE)));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for ServerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().poll_read_limit(cx, buffer, usize::MAX)
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = data.len().min(WRITE_CHUNK);
        ready!(this.poll_send(cx, || Bytes::copy_from_slice(&data[..count])))?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().sender.close();
        Poll::Ready(Ok(()))
    }
}

impl Drop for ServerStream {
    fn drop(&mut self) {
        if let Some(close) = self.close.take() {
            close.cancel();
        }
        if let Some(on_close) = self.on_close.take() {
            on_close();
        }
    }
}
