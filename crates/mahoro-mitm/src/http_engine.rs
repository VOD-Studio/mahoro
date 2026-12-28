//! Decoupled, streaming-by-default HTTP Engine supporting HTTP/1.1, HTTP/2, and
//! HTTP/1.1 WebSocket (`wss://`) upgrades (ADR-017).
//!
//! Operates on any decrypted or plaintext async stream independently of TLS termination,
//! bridging HTTP/1.1 and HTTP/2 transparently with independent client/upstream ALPN.

use std::collections::{HashMap, VecDeque};
use std::error::Error as StdError;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use bytes::{Bytes, BytesMut};
use http::header::{
    CONNECTION, CONTENT_LENGTH, COOKIE, HOST, HeaderMap, HeaderName, HeaderValue, TE,
    TRANSFER_ENCODING, UPGRADE,
};
use http::{Method, Response, StatusCode, Uri, Version};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::client::conn::{http1 as client_http1, http2 as client_http2};
use hyper::server::conn::{http1 as server_http1, http2 as server_http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::MitmError;
use crate::codec;
use crate::interceptor::{
    BoxBody, Interceptor, RequestAction, RequestAnnotations, RequestBodyAction, RequestContext,
    ResponseAction, ResponseBodyAction, WsStreamObserver, canonical_request_url, empty_body,
    full_body,
};
use crate::upstream::{
    RequestRoute, RoutingContext, UpstreamDialer, UpstreamTarget, UpstreamTlsConnector,
};

const MAX_IDLE_H1_PER_HOST: usize = 32;

fn next_nonzero_id(counter: &AtomicU64) -> u64 {
    loop {
        let id = counter.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

/// Sentinel service error used when an interceptor returns [`RequestAction::Drop`] or
/// [`RequestBodyAction::Drop`] to reset the HTTP/2 stream or close the HTTP/1.1 connection
/// cleanly without emitting an HTTP response.
#[derive(Clone, Copy, Debug)]
struct StreamDropped;

impl fmt::Display for StreamDropped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("stream dropped by interceptor")
    }
}

impl StdError for StreamDropped {}

fn is_stream_dropped(error: &hyper::Error) -> bool {
    let mut current: Option<&(dyn StdError + 'static)> = error.source();
    while let Some(source) = current {
        if source.is::<StreamDropped>() {
            return true;
        }
        current = source.source();
    }
    false
}

/// Connection-level context passed into [`HttpEngine`] and [`crate::engine::MitmEngine`].
#[derive(Clone, Debug)]
pub struct ConnectionContext {
    /// Monotonic identifier of this connection.
    pub connection_id: u64,
    /// Peer address of the downstream client, when known.
    pub client_addr: Option<SocketAddr>,
    /// Target hostname or IP literal (from sniffing, metadata, or CONNECT authority).
    pub target_host: String,
    /// Optional resolved destination IP address.
    pub dst_ip: Option<IpAddr>,
    /// Target TCP port.
    pub target_port: u16,
    /// Whether the connection uses TLS upstream (and arrived via TLS MITM Interception).
    pub is_tls: bool,
    /// Client SNI hostname, when known.
    pub sni: Option<String>,
    /// Optional opaque inbound routing metadata propagated into [`UpstreamTarget`].
    pub routing_context: Option<RoutingContext>,
}

/// Decoupled HTTP Engine that forwards HTTP/1.1 and HTTP/2 streams through
/// [`UpstreamDialer`] and [`UpstreamTlsConnector`] while invoking [`Interceptor`] hooks.
pub struct HttpEngine {
    dialer: Arc<dyn UpstreamDialer>,
    upstream_tls: Arc<UpstreamTlsConnector>,
    interceptor: Arc<dyn Interceptor>,
    next_conn_id: AtomicU64,
}

impl fmt::Debug for HttpEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpEngine")
            .field("upstream_tls", &self.upstream_tls)
            .finish_non_exhaustive()
    }
}

impl HttpEngine {
    /// Creates a new HTTP Engine wired to `dialer`, `upstream_tls`, and `interceptor`.
    #[must_use]
    pub fn new(
        dialer: Arc<dyn UpstreamDialer>,
        upstream_tls: Arc<UpstreamTlsConnector>,
        interceptor: Arc<dyn Interceptor>,
    ) -> Self {
        Self {
            dialer,
            upstream_tls,
            interceptor,
            next_conn_id: AtomicU64::new(1),
        }
    }

    /// Allocates a connection identifier shared across all TLS MITM and plaintext
    /// callers of this [`HttpEngine`]. IDs wrap to 1, skipping the unassigned ID 0.
    #[must_use]
    pub fn next_connection_id(&self) -> u64 {
        next_nonzero_id(&self.next_conn_id)
    }

    /// Returns the configured [`UpstreamDialer`].
    #[must_use]
    pub fn dialer(&self) -> &Arc<dyn UpstreamDialer> {
        &self.dialer
    }

    /// Returns the configured [`UpstreamTlsConnector`].
    #[must_use]
    pub fn upstream_tls(&self) -> &Arc<UpstreamTlsConnector> {
        &self.upstream_tls
    }

    /// Dispatches a decrypted or plaintext client stream to [`Self::serve_http2`] when
    /// `alpn` is `Some(b"h2")`, or [`Self::serve_http1`] otherwise.
    pub async fn serve_connection<IO>(
        &self,
        io: IO,
        alpn: Option<&[u8]>,
        ctx: ConnectionContext,
    ) -> Result<(), MitmError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if alpn == Some(b"h2") {
            self.serve_http2(io, ctx).await
        } else {
            self.serve_http1(io, ctx).await
        }
    }

    pub(crate) async fn serve_connection_internal<IO>(
        &self,
        io: IO,
        alpn: Option<&[u8]>,
        ctx: ConnectionContext,
        prefer_upstream_h2: bool,
    ) -> Result<(), MitmError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if alpn == Some(b"h2") {
            self.serve_http2_inner(io, ctx, true).await
        } else {
            self.serve_http1_inner(io, ctx, prefer_upstream_h2).await
        }
    }

    /// Serves a single decrypted or plaintext HTTP/1.1 client stream with keep-alive
    /// and WebSocket (`Upgrade: websocket`) support.
    ///
    /// Request and response bodies are streamed without buffering unless an interceptor
    /// explicitly requests bounded buffering via `BufferBody`.
    pub async fn serve_http1<IO>(&self, io: IO, ctx: ConnectionContext) -> Result<(), MitmError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_http1_inner(io, ctx, false).await
    }

    /// Serves a single decrypted HTTP/2 client stream with concurrent stream multiplexing.
    ///
    /// Request/response bodies and trailers are streamed without buffering unless an
    /// interceptor explicitly requests bounded buffering via `BufferBody`.
    pub async fn serve_http2<IO>(&self, io: IO, ctx: ConnectionContext) -> Result<(), MitmError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_http2_inner(io, ctx, true).await
    }

    async fn serve_http1_inner<IO>(
        &self,
        io: IO,
        ctx: ConnectionContext,
        prefer_upstream_h2: bool,
    ) -> Result<(), MitmError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let state = self.new_conn_state(ctx, false, prefer_upstream_h2);
        let notes = mahoro_common::notes::Context::capture();
        let service = service_fn(move |req: hyper::Request<Incoming>| {
            let state = Arc::clone(&state);
            mahoro_common::notes::Context::scope(notes.clone(), async move {
                let response = handle_request(state, req).await;
                if response.is_ok() {
                    mahoro_common::notes::mark("http-response", "headers");
                }
                response
            })
        });

        match server_http1::Builder::new()
            .preserve_header_case(true)
            .keep_alive(true)
            .serve_connection(TokioIo::new(io), service)
            .with_upgrades()
            .await
        {
            Ok(()) => Ok(()),
            Err(error) if is_stream_dropped(&error) => Ok(()),
            Err(error) => Err(MitmError::Http(format!("HTTP/1.1 server error: {error}"))),
        }
    }

    async fn serve_http2_inner<IO>(
        &self,
        io: IO,
        ctx: ConnectionContext,
        prefer_upstream_h2: bool,
    ) -> Result<(), MitmError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let state = self.new_conn_state(ctx, true, prefer_upstream_h2);
        let notes = mahoro_common::notes::Context::capture();
        let service = service_fn(move |req: hyper::Request<Incoming>| {
            let state = Arc::clone(&state);
            mahoro_common::notes::Context::scope(notes.clone(), async move {
                let response = handle_request(state, req).await;
                if response.is_ok() {
                    mahoro_common::notes::mark("http-response", "headers");
                }
                response
            })
        });

        match server_http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(io), service)
            .await
        {
            Ok(()) => Ok(()),
            Err(error) if is_stream_dropped(&error) => Ok(()),
            Err(error) => Err(MitmError::Http(format!("HTTP/2 server error: {error}"))),
        }
    }

    fn new_conn_state(
        &self,
        ctx: ConnectionContext,
        downstream_h2: bool,
        prefer_upstream_h2: bool,
    ) -> Arc<ConnState> {
        Arc::new(ConnState {
            ctx,
            downstream_h2,
            upstream_alpn: self.effective_upstream_alpn(prefer_upstream_h2),
            dialer: Arc::clone(&self.dialer),
            upstream_tls: Arc::clone(&self.upstream_tls),
            interceptor: Arc::clone(&self.interceptor),
            next_request_id: AtomicU64::new(1),
            pools: Mutex::new(HashMap::new()),
        })
    }

    fn effective_upstream_alpn(&self, prefer_h2: bool) -> Vec<String> {
        let configured = self.upstream_tls.alpn();
        if configured.iter().any(|proto| proto == "h2") {
            return configured.to_vec();
        }
        if prefer_h2 && (configured.is_empty() || configured == ["http/1.1"]) {
            return vec!["h2".to_owned(), "http/1.1".to_owned()];
        }
        if configured.is_empty() {
            vec!["http/1.1".to_owned()]
        } else {
            configured.to_vec()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct UpstreamKey {
    // TLS trust, ALPN and the inbound identity are immutable within ConnState.
    policy: usize,
    host: String,
    port: u16,
    is_tls: bool,
    sni: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpstreamProtocol {
    Unknown,
    Http1,
    Http2,
}

struct HostPool {
    protocol: UpstreamProtocol,
    h2: Option<(u64, client_http2::SendRequest<BoxBody>)>,
    h2_generation: u64,
    h1_idle: Vec<client_http1::SendRequest<BoxBody>>,
}

impl Default for HostPool {
    fn default() -> Self {
        Self {
            protocol: UpstreamProtocol::Unknown,
            h2: None,
            h2_generation: 0,
            h1_idle: Vec::new(),
        }
    }
}

enum UpstreamSender {
    Http1(client_http1::SendRequest<BoxBody>),
    Http2 {
        generation: u64,
        sender: client_http2::SendRequest<BoxBody>,
    },
}

enum DialedUpstream {
    Http1(client_http1::SendRequest<BoxBody>),
    Http2(client_http2::SendRequest<BoxBody>),
}

struct ConnState {
    ctx: ConnectionContext,
    downstream_h2: bool,
    upstream_alpn: Vec<String>,
    dialer: Arc<dyn UpstreamDialer>,
    upstream_tls: Arc<UpstreamTlsConnector>,
    interceptor: Arc<dyn Interceptor>,
    next_request_id: AtomicU64,
    pools: Mutex<HashMap<UpstreamKey, Arc<Mutex<HostPool>>>>,
}

impl ConnState {
    async fn host_pool(&self, key: UpstreamKey) -> Arc<Mutex<HostPool>> {
        let mut pools = self.pools.lock().await;
        Arc::clone(
            pools
                .entry(key)
                .or_insert_with(|| Arc::new(Mutex::new(HostPool::default()))),
        )
    }
}

/// Pass-through replay body emitting already-buffered frames first, then streaming any
/// remaining [`Incoming`] frames with zero extra buffering.
struct PrefixBody {
    buffered: VecDeque<Result<Frame<Bytes>, MitmError>>,
    remaining: Option<Incoming>,
    error_context: &'static str,
}

impl PrefixBody {
    fn new(
        buffered: VecDeque<Result<Frame<Bytes>, MitmError>>,
        remaining: Option<Incoming>,
        error_context: &'static str,
    ) -> Self {
        Self {
            buffered,
            remaining,
            error_context,
        }
    }
}

impl Body for PrefixBody {
    type Data = Bytes;
    type Error = MitmError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(frame) = this.buffered.pop_front() {
            return Poll::Ready(Some(frame));
        }
        if let Some(incoming) = &mut this.remaining {
            match Pin::new(incoming).poll_frame(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(error))) => {
                    this.remaining = None;
                    Poll::Ready(Some(Err(MitmError::Http(format!(
                        "{}: {error}",
                        this.error_context
                    )))))
                }
                Poll::Ready(None) => {
                    this.remaining = None;
                    Poll::Ready(None)
                }
            }
        } else {
            Poll::Ready(None)
        }
    }

    fn is_end_stream(&self) -> bool {
        self.buffered.is_empty() && self.remaining.as_ref().is_none_or(Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        let mut buffered_len: u64 = 0;
        let mut has_error = false;
        for item in &self.buffered {
            match item {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref() {
                        buffered_len = buffered_len.saturating_add(data.len() as u64);
                    }
                }
                Err(_) => {
                    has_error = true;
                }
            }
        }
        if has_error {
            let mut hint = SizeHint::new();
            hint.set_lower(buffered_len);
            return hint;
        }
        if let Some(incoming) = &self.remaining {
            let rem = incoming.size_hint();
            let mut hint = SizeHint::new();
            hint.set_lower(buffered_len.saturating_add(rem.lower()));
            if let Some(upper) = rem.upper() {
                hint.set_upper(buffered_len.saturating_add(upper));
            }
            hint
        } else {
            SizeHint::with_exact(buffered_len)
        }
    }
}

enum BoundedBody {
    Complete {
        body: Bytes,
        trailers: Option<HeaderMap>,
    },
    Overflow {
        replay: BoxBody,
    },
}

fn parsed_content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn map_incoming(incoming: Incoming, error_context: &'static str) -> BoxBody {
    incoming
        .map_err(move |error| MitmError::Http(format!("{error_context}: {error}")))
        .boxed()
}

fn bytes_with_trailers(body: Bytes, trailers: Option<HeaderMap>) -> BoxBody {
    match trailers {
        None => {
            if body.is_empty() {
                empty_body()
            } else {
                full_body(body)
            }
        }
        Some(trailers) => {
            let mut frames = VecDeque::with_capacity(2);
            if !body.is_empty() {
                frames.push_back(Ok(Frame::data(body)));
            }
            frames.push_back(Ok(Frame::trailers(trailers)));
            PrefixBody::new(frames, None, "body").boxed()
        }
    }
}

async fn read_bounded_body(
    mut incoming: Incoming,
    headers: &HeaderMap,
    max_bytes: usize,
    error_context: &'static str,
) -> BoundedBody {
    let limit_u64 = max_bytes as u64;
    if parsed_content_length(headers).is_some_and(|len| len > limit_u64)
        || incoming.size_hint().lower() > limit_u64
    {
        return BoundedBody::Overflow {
            replay: map_incoming(incoming, error_context),
        };
    }

    let mut buffered_frames: VecDeque<Result<Frame<Bytes>, MitmError>> = VecDeque::new();
    let mut total_len: usize = 0;

    while let Some(frame_res) = incoming.frame().await {
        match frame_res {
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    let next_len = total_len.saturating_add(data.len());
                    buffered_frames.push_back(Ok(frame));
                    if next_len > max_bytes {
                        return BoundedBody::Overflow {
                            replay: PrefixBody::new(buffered_frames, Some(incoming), error_context)
                                .boxed(),
                        };
                    }
                    total_len = next_len;
                } else {
                    buffered_frames.push_back(Ok(frame));
                }
            }
            Err(error) => {
                buffered_frames
                    .push_back(Err(MitmError::Http(format!("{error_context}: {error}"))));
                return BoundedBody::Overflow {
                    replay: PrefixBody::new(buffered_frames, None, error_context).boxed(),
                };
            }
        }
    }

    let mut data_chunks: Vec<Bytes> = Vec::new();
    let mut trailers: Option<HeaderMap> = None;
    for frame in buffered_frames.into_iter().flatten() {
        if frame.is_data() {
            if let Ok(chunk) = frame.into_data()
                && !chunk.is_empty()
            {
                data_chunks.push(chunk);
            }
        } else if let Ok(tr) = frame.into_trailers() {
            match &mut trailers {
                Some(existing) => existing.extend(tr),
                None => trailers = Some(tr),
            }
        }
    }

    let body = match data_chunks.len() {
        0 => Bytes::new(),
        1 => data_chunks.pop().unwrap_or_default(),
        _ => {
            let mut merged = BytesMut::with_capacity(total_len);
            for chunk in data_chunks {
                merged.extend_from_slice(&chunk);
            }
            merged.freeze()
        }
    };

    BoundedBody::Complete { body, trailers }
}

async fn handle_request(
    state: Arc<ConnState>,
    req: hyper::Request<Incoming>,
) -> Result<Response<BoxBody>, StreamDropped> {
    let started_at = Instant::now();
    let request_id = next_nonzero_id(&state.next_request_id);
    let (parts, incoming_body) = req.into_parts();
    let original_uri = parts.uri.clone();
    let original_host_header = parts.headers.get(HOST).cloned();

    let mut head_req = http::Request::from_parts(parts, ());
    let original_url = canonical_request_url(
        &state.ctx.target_host,
        state.ctx.dst_ip,
        state.ctx.target_port,
        state.ctx.is_tls,
        &head_req,
    );
    let req_ctx = RequestContext {
        connection_id: state.ctx.connection_id,
        request_id,
        client_addr: state.ctx.client_addr,
        host: state.ctx.target_host.clone(),
        dst_ip: state.ctx.dst_ip,
        port: state.ctx.target_port,
        is_tls: state.ctx.is_tls,
        sni: state.ctx.sni.clone(),
        method: head_req.method().clone(),
        original_url,
        started_at,
        annotations: RequestAnnotations::new(),
    };
    req_ctx.annotations.set_original_uri(original_uri.clone());

    let client_upgrade = (!state.downstream_h2 && is_websocket_upgrade(&head_req))
        .then(|| hyper::upgrade::on(&mut head_req));

    let body: BoxBody = match state.interceptor.on_request(&req_ctx, &mut head_req).await {
        RequestAction::ShortCircuit(mut response) => {
            normalize_response_for_downstream(&mut response, state.downstream_h2);
            return Ok(response);
        }
        RequestAction::Drop => return Err(StreamDropped),
        RequestAction::Continue => map_incoming(incoming_body, "read request body"),
        RequestAction::ReplaceBody {
            body: mut body_buf,
            run_body_hooks,
        } => {
            if run_body_hooks {
                match state
                    .interceptor
                    .on_request_body(&req_ctx, &mut head_req, &mut body_buf)
                    .await
                {
                    RequestBodyAction::ShortCircuit(mut response) => {
                        normalize_response_for_downstream(&mut response, state.downstream_h2);
                        return Ok(response);
                    }
                    RequestBodyAction::Drop => return Err(StreamDropped),
                    RequestBodyAction::Mutated | RequestBodyAction::Continue => {}
                }
            }
            codec::normalize_headers_after_body_mutation(
                head_req.headers_mut(),
                body_buf.len(),
                true,
            );
            full_body(body_buf)
        }
        RequestAction::BufferBody { max_bytes } => {
            match read_bounded_body(
                incoming_body,
                head_req.headers(),
                max_bytes,
                "read request body",
            )
            .await
            {
                BoundedBody::Overflow { replay } => replay,
                BoundedBody::Complete {
                    body: wire_bytes,
                    trailers,
                } => match codec::decode_body(&wire_bytes, head_req.headers(), max_bytes) {
                    Err(_) => bytes_with_trailers(wire_bytes, trailers),
                    Ok(decoded) => {
                        let mut body_buf = decoded.bytes;
                        match state
                            .interceptor
                            .on_request_body(&req_ctx, &mut head_req, &mut body_buf)
                            .await
                        {
                            RequestBodyAction::ShortCircuit(mut response) => {
                                normalize_response_for_downstream(
                                    &mut response,
                                    state.downstream_h2,
                                );
                                return Ok(response);
                            }
                            RequestBodyAction::Drop => return Err(StreamDropped),
                            RequestBodyAction::Mutated => {
                                codec::normalize_headers_after_body_mutation(
                                    head_req.headers_mut(),
                                    body_buf.len(),
                                    decoded.was_encoded,
                                );
                                full_body(body_buf)
                            }
                            RequestBodyAction::Continue => {
                                bytes_with_trailers(wire_bytes, trailers)
                            }
                        }
                    }
                },
            }
        }
    };

    let host_explicitly_overridden = req_ctx.annotations.host_header_overridden()
        || head_req.headers().get(HOST) != original_host_header.as_ref();
    let uri_rewritten = head_req.uri() != &original_uri;

    // Local responses and drops from all request hooks have already returned.
    // Never retry the decision (or the request body) on a stale pool or failed dial.
    let (dialer, policy) =
        match state
            .dialer
            .route_request(state.ctx.routing_context.as_ref(), &req_ctx, &head_req)
        {
            RequestRoute::Default => (state.dialer.as_ref(), Some(0)),
            RequestRoute::Forward { dialer, pool_id } => {
                (dialer, pool_id.map(std::num::NonZeroUsize::get))
            }
            RequestRoute::Reject => {
                req_ctx.annotations.mark_short_circuited("reject");
                let mut response = Response::new(empty_body());
                *response.status_mut() = StatusCode::FORBIDDEN;
                state
                    .interceptor
                    .on_short_circuit(&req_ctx, &head_req, &mut response);
                normalize_response_for_downstream(&mut response, state.downstream_h2);
                return Ok(response);
            }
            RequestRoute::Drop => {
                req_ctx.annotations.mark_short_circuited("reject-drop");
                state.interceptor.on_request_dropped(&req_ctx, &head_req);
                return Err(StreamDropped);
            }
        };

    let upgrade = client_upgrade.filter(|_| is_websocket_upgrade(&head_req));
    let alpn = if upgrade.is_some() {
        // RFC 6455 upgrades require HTTP/1.1, even when the engine supports h2.
        &[][..]
    } else {
        &state.upstream_alpn[..]
    };
    let target = resolve_upstream_target(&state.ctx, head_req.uri(), alpn, uri_rewritten);
    if let Some(client_upgrade) = upgrade {
        return Ok(handle_websocket_upgrade(
            &state,
            &req_ctx,
            head_req,
            body,
            client_upgrade,
            host_explicitly_overridden,
            (&target, dialer),
        )
        .await);
    }

    let body = state
        .interceptor
        .tap_request_body(&req_ctx, &head_req, body);
    let (mut parts, ()) = head_req.into_parts();
    let pooled = match policy {
        Some(policy) => Some(
            state
                .host_pool(UpstreamKey {
                    policy,
                    host: target.host.clone(),
                    port: target.port,
                    is_tls: target.is_tls,
                    sni: target.sni.clone(),
                })
                .await,
        ),
        None => None,
    };
    // Never insert a per-request key in the connection map for a mutable chain.
    let dedicated;
    let host_pool = match pooled.as_deref() {
        Some(pool) => pool,
        None => {
            dedicated = Mutex::new(HostPool::default());
            &dedicated
        }
    };

    let sender = match acquire_upstream(&state, &req_ctx, &target, dialer, host_pool).await {
        Ok(conn) => conn,
        Err(error) => {
            let err_req = http::Request::from_parts(parts, ());
            state
                .interceptor
                .on_upstream_error(&req_ctx, &err_req, &error);
            return Ok(bad_gateway(&error, state.downstream_h2));
        }
    };

    let upstream_resp = match sender {
        UpstreamSender::Http1(mut tx) => {
            normalize_request_for_h1(&mut parts, &target, host_explicitly_overridden);
            let err_snapshot = parts.clone();
            let upstream_req = http::Request::from_parts(parts, body);
            let resp = match tx.send_request(upstream_req).await {
                Ok(resp) => resp,
                Err(error) => {
                    let err = MitmError::Http(format!("send upstream HTTP/1.1 request: {error}"));
                    let err_req = http::Request::from_parts(err_snapshot, ());
                    state
                        .interceptor
                        .on_upstream_error(&req_ctx, &err_req, &err);
                    return Ok(bad_gateway(&err, state.downstream_h2));
                }
            };
            // Return the sender so it is not held while streaming the body; concurrent H2
            // streams skip senders whose `poll_ready` is still pending.
            if pooled.is_some() {
                return_h1_sender(host_pool, tx).await;
            }
            resp
        }
        UpstreamSender::Http2 {
            generation,
            mut sender,
        } => {
            normalize_request_for_h2(&mut parts, &target, host_explicitly_overridden);
            let err_snapshot = parts.clone();
            let upstream_req = http::Request::from_parts(parts, body);
            match sender.send_request(upstream_req).await {
                Ok(resp) => resp,
                Err(error) => {
                    if sender.is_closed() {
                        evict_h2_sender(host_pool, generation).await;
                    }
                    let err = MitmError::Http(format!("send upstream HTTP/2 request: {error}"));
                    let err_req = http::Request::from_parts(err_snapshot, ());
                    state
                        .interceptor
                        .on_upstream_error(&req_ctx, &err_req, &err);
                    return Ok(bad_gateway(&err, state.downstream_h2));
                }
            }
        }
    };

    Ok(finalize_response(&state, &req_ctx, upstream_resp).await)
}

async fn finalize_response(
    state: &ConnState,
    req_ctx: &RequestContext,
    upstream_resp: Response<Incoming>,
) -> Response<BoxBody> {
    let (resp_parts, resp_incoming) = upstream_resp.into_parts();
    let mut head_resp = Response::from_parts(resp_parts, ());
    let mut response = match state.interceptor.on_response(req_ctx, &mut head_resp).await {
        ResponseAction::Replace(replacement) => replacement,
        ResponseAction::ReplaceBody {
            body: mut body_buf,
            run_body_hooks,
        } => {
            if run_body_hooks
                && let ResponseBodyAction::Replace(replacement) = state
                    .interceptor
                    .on_response_body(req_ctx, &mut head_resp, &mut body_buf)
                    .await
            {
                let mut replacement = replacement;
                normalize_response_for_downstream(&mut replacement, state.downstream_h2);
                state
                    .interceptor
                    .tap_response_body(req_ctx, &mut replacement);
                return replacement;
            }
            codec::normalize_headers_after_body_mutation(
                head_resp.headers_mut(),
                body_buf.len(),
                true,
            );
            let (resp_parts, ()) = head_resp.into_parts();
            Response::from_parts(resp_parts, full_body(body_buf))
        }
        ResponseAction::Continue => {
            let (resp_parts, ()) = head_resp.into_parts();
            let resp_body = map_incoming(resp_incoming, "read response body");
            Response::from_parts(resp_parts, resp_body)
        }
        ResponseAction::BufferBody { max_bytes } => {
            match read_bounded_body(
                resp_incoming,
                head_resp.headers(),
                max_bytes,
                "read response body",
            )
            .await
            {
                BoundedBody::Overflow { replay } => {
                    let (resp_parts, ()) = head_resp.into_parts();
                    Response::from_parts(resp_parts, replay)
                }
                BoundedBody::Complete {
                    body: wire_bytes,
                    trailers,
                } => match codec::decode_body(&wire_bytes, head_resp.headers(), max_bytes) {
                    Err(_) => {
                        let (resp_parts, ()) = head_resp.into_parts();
                        Response::from_parts(resp_parts, bytes_with_trailers(wire_bytes, trailers))
                    }
                    Ok(decoded) => {
                        let mut body_buf = decoded.bytes;
                        match state
                            .interceptor
                            .on_response_body(req_ctx, &mut head_resp, &mut body_buf)
                            .await
                        {
                            ResponseBodyAction::Replace(replacement) => replacement,
                            ResponseBodyAction::Mutated => {
                                codec::normalize_headers_after_body_mutation(
                                    head_resp.headers_mut(),
                                    body_buf.len(),
                                    decoded.was_encoded,
                                );
                                let (resp_parts, ()) = head_resp.into_parts();
                                Response::from_parts(resp_parts, full_body(body_buf))
                            }
                            ResponseBodyAction::Continue => {
                                let (resp_parts, ()) = head_resp.into_parts();
                                Response::from_parts(
                                    resp_parts,
                                    bytes_with_trailers(wire_bytes, trailers),
                                )
                            }
                        }
                    }
                },
            }
        }
    };
    normalize_response_for_downstream(&mut response, state.downstream_h2);
    state.interceptor.tap_response_body(req_ctx, &mut response);
    response
}

async fn handle_websocket_upgrade(
    state: &ConnState,
    req_ctx: &RequestContext,
    head_req: http::Request<()>,
    body: BoxBody,
    client_upgrade: hyper::upgrade::OnUpgrade,
    host_explicitly_overridden: bool,
    (target, dialer): (&UpstreamTarget, &dyn UpstreamDialer),
) -> Response<BoxBody> {
    let ws_req_snapshot = head_req.clone();
    let (mut parts, ()) = head_req.into_parts();
    let mut sender = match dial_upstream_h1_only(state, req_ctx, target, dialer, true).await {
        Ok(sender) => sender,
        Err(error) => {
            state
                .interceptor
                .on_upstream_error(req_ctx, &ws_req_snapshot, &error);
            return bad_gateway(&error, false);
        }
    };
    if let Err(error) = sender.ready().await {
        let err = MitmError::Http(format!("upstream WebSocket sender not ready: {error}"));
        state
            .interceptor
            .on_upstream_error(req_ctx, &ws_req_snapshot, &err);
        return bad_gateway(&err, false);
    }

    normalize_request_for_h1(&mut parts, target, host_explicitly_overridden);
    let upstream_req = http::Request::from_parts(parts, body);

    let mut upstream_resp = match sender.send_request(upstream_req).await {
        Ok(resp) => resp,
        Err(error) => {
            let err = MitmError::Http(format!("send upstream WebSocket upgrade: {error}"));
            state
                .interceptor
                .on_upstream_error(req_ctx, &ws_req_snapshot, &err);
            return bad_gateway(&err, false);
        }
    };

    if upstream_resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        drop(client_upgrade);
        return finalize_response(state, req_ctx, upstream_resp).await;
    }

    let upstream_upgrade = hyper::upgrade::on(&mut upstream_resp);
    let (resp_parts, _resp_incoming) = upstream_resp.into_parts();
    let mut head_resp = Response::from_parts(resp_parts, ());
    match state.interceptor.on_response(req_ctx, &mut head_resp).await {
        ResponseAction::Replace(mut replacement) => {
            normalize_response_for_downstream(&mut replacement, false);
            state
                .interceptor
                .tap_response_body(req_ctx, &mut replacement);
            replacement
        }
        ResponseAction::Continue
        | ResponseAction::BufferBody { .. }
        | ResponseAction::ReplaceBody { .. } => {
            let ws_observer =
                state
                    .interceptor
                    .on_websocket_upgrade(req_ctx, &ws_req_snapshot, &head_resp);
            tokio::spawn(async move {
                let Ok((client_upgraded, upstream_upgraded)) =
                    tokio::try_join!(client_upgrade, upstream_upgrade)
                else {
                    if let Some(observer) = ws_observer {
                        observer.on_close();
                    }
                    return;
                };
                let mut client_io = TokioIo::new(client_upgraded);
                let mut upstream_io = TokioIo::new(upstream_upgraded);
                if let Some(observer) = ws_observer {
                    relay_websocket_observed(client_io, upstream_io, observer).await;
                } else {
                    let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await;
                }
            });
            let (mut resp_parts, ()) = head_resp.into_parts();
            resp_parts.version = Version::HTTP_11;
            Response::from_parts(resp_parts, empty_body())
        }
    }
}

async fn relay_websocket_observed<C, U>(
    client_io: C,
    upstream_io: U,
    observer: Arc<dyn WsStreamObserver>,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut c_read, mut c_write) = tokio::io::split(client_io);
    let (mut u_read, mut u_write) = tokio::io::split(upstream_io);

    let obs_c = Arc::clone(&observer);
    let c_to_u = async move {
        let mut buf = [0u8; 8192];
        while let Ok(n) = c_read.read(&mut buf).await {
            if n == 0 || u_write.write_all(&buf[..n]).await.is_err() {
                break;
            }
            obs_c.on_client_bytes(&buf[..n]);
        }
        let _ = u_write.shutdown().await;
    };

    let obs_u = Arc::clone(&observer);
    let u_to_c = async move {
        let mut buf = [0u8; 8192];
        while let Ok(n) = u_read.read(&mut buf).await {
            if n == 0 || c_write.write_all(&buf[..n]).await.is_err() {
                break;
            }
            obs_u.on_server_bytes(&buf[..n]);
        }
        let _ = c_write.shutdown().await;
    };

    let _ = tokio::join!(c_to_u, u_to_c);
    observer.on_close();
}

async fn return_h1_sender(host_pool: &Mutex<HostPool>, sender: client_http1::SendRequest<BoxBody>) {
    if sender.is_closed() {
        return;
    }
    let mut pool = host_pool.lock().await;
    pool.h1_idle.retain(|existing| !existing.is_closed());
    if pool.h1_idle.len() < MAX_IDLE_H1_PER_HOST {
        pool.h1_idle.push(sender);
    }
}

async fn evict_h2_sender(host_pool: &Mutex<HostPool>, generation: u64) {
    let mut pool = host_pool.lock().await;
    if pool
        .h2
        .as_ref()
        .is_some_and(|(current, _)| *current == generation)
    {
        pool.h2 = None;
    }
}

async fn acquire_upstream(
    state: &ConnState,
    req_ctx: &RequestContext,
    target: &UpstreamTarget,
    dialer: &dyn UpstreamDialer,
    host_pool: &Mutex<HostPool>,
) -> Result<UpstreamSender, MitmError> {
    let may_be_h2 = target.is_tls
        && target
            .alpn
            .iter()
            .any(|proto| proto.eq_ignore_ascii_case("h2"));

    for _attempt in 0..2 {
        let mut pool = host_pool.lock().await;

        // 1. Reuse an active HTTP/2 multiplexed sender if available.
        if let Some((generation, ref tx)) = pool.h2 {
            if !tx.is_closed() {
                let mut cloned = tx.clone();
                drop(pool);
                if cloned.ready().await.is_ok() {
                    return Ok(UpstreamSender::Http2 {
                        generation,
                        sender: cloned,
                    });
                }
                evict_h2_sender(host_pool, generation).await;
                continue;
            }
            pool.h2 = None;
        }

        // 2. Reuse an idle HTTP/1.1 sender.
        if !pool.h1_idle.is_empty() {
            if state.downstream_h2 {
                if let Some(sender) = take_ready_h1_nonblocking(&mut pool.h1_idle) {
                    return Ok(UpstreamSender::Http1(sender));
                }
            } else {
                let candidate = pop_open_h1(&mut pool.h1_idle);
                drop(pool);
                if let Some(mut sender) = candidate {
                    if sender.ready().await.is_ok() {
                        return Ok(UpstreamSender::Http1(sender));
                    }
                    continue;
                }
                pool = host_pool.lock().await;
            }
        }

        // 3. Dial a fresh connection. Hold the per-host lock only when the upstream
        //    may negotiate HTTP/2 so concurrent H2 streams coalesce onto one handshake.
        if may_be_h2 && pool.protocol != UpstreamProtocol::Http1 {
            let dialed = dial_upstream(state, req_ctx, target, dialer).await?;
            match dialed {
                DialedUpstream::Http2(mut sender) => {
                    let generation = pool.h2_generation.wrapping_add(1);
                    pool.h2_generation = generation;
                    pool.protocol = UpstreamProtocol::Http2;
                    pool.h2 = Some((generation, sender.clone()));
                    drop(pool);
                    if let Err(error) = sender.ready().await {
                        evict_h2_sender(host_pool, generation).await;
                        return Err(MitmError::Http(format!(
                            "upstream HTTP/2 sender not ready: {error}"
                        )));
                    }
                    return Ok(UpstreamSender::Http2 { generation, sender });
                }
                DialedUpstream::Http1(mut sender) => {
                    pool.protocol = UpstreamProtocol::Http1;
                    drop(pool);
                    sender.ready().await.map_err(|error| {
                        MitmError::Http(format!("upstream HTTP/1.1 sender not ready: {error}"))
                    })?;
                    return Ok(UpstreamSender::Http1(sender));
                }
            }
        }

        pool.protocol = UpstreamProtocol::Http1;
        drop(pool);
        let mut sender = dial_upstream_h1_only(state, req_ctx, target, dialer, false).await?;
        sender.ready().await.map_err(|error| {
            MitmError::Http(format!("upstream HTTP/1.1 sender not ready: {error}"))
        })?;
        return Ok(UpstreamSender::Http1(sender));
    }

    // Fallback after two stale-pool evictions: dial directly.
    match dial_upstream(state, req_ctx, target, dialer).await? {
        DialedUpstream::Http2(mut sender) => {
            let generation = {
                let mut pool = host_pool.lock().await;
                let generation = pool.h2_generation.wrapping_add(1);
                pool.h2_generation = generation;
                pool.protocol = UpstreamProtocol::Http2;
                pool.h2 = Some((generation, sender.clone()));
                generation
            };
            sender.ready().await.map_err(|error| {
                MitmError::Http(format!("upstream HTTP/2 sender not ready: {error}"))
            })?;
            Ok(UpstreamSender::Http2 { generation, sender })
        }
        DialedUpstream::Http1(mut sender) => {
            sender.ready().await.map_err(|error| {
                MitmError::Http(format!("upstream HTTP/1.1 sender not ready: {error}"))
            })?;
            Ok(UpstreamSender::Http1(sender))
        }
    }
}

fn pop_open_h1(
    idle: &mut Vec<client_http1::SendRequest<BoxBody>>,
) -> Option<client_http1::SendRequest<BoxBody>> {
    while let Some(sender) = idle.pop() {
        if !sender.is_closed() {
            return Some(sender);
        }
    }
    None
}

fn take_ready_h1_nonblocking(
    idle: &mut Vec<client_http1::SendRequest<BoxBody>>,
) -> Option<client_http1::SendRequest<BoxBody>> {
    let mut cx = Context::from_waker(Waker::noop());
    let mut idx = idle.len();
    while idx > 0 {
        idx -= 1;
        if idle[idx].is_closed() {
            idle.swap_remove(idx);
            continue;
        }
        match idle[idx].poll_ready(&mut cx) {
            Poll::Ready(Ok(())) => return Some(idle.swap_remove(idx)),
            Poll::Ready(Err(_)) => {
                idle.swap_remove(idx);
            }
            Poll::Pending => {}
        }
    }
    None
}

async fn dial_upstream(
    state: &ConnState,
    req_ctx: &RequestContext,
    target: &UpstreamTarget,
    dialer: &dyn UpstreamDialer,
) -> Result<DialedUpstream, MitmError> {
    let dial_start = Instant::now();
    let raw = dialer.dial(target).await?;
    let connect_ms = dial_start.elapsed().as_secs_f64() * 1000.0;
    if !target.is_tls {
        req_ctx
            .annotations
            .record_upstream_timings(Some(connect_ms), None);
        let sender = handshake_h1(raw).await?;
        return Ok(DialedUpstream::Http1(sender));
    }

    let sni = target
        .sni
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&target.host);
    let tls_start = Instant::now();
    let tls = state
        .upstream_tls
        .connect_with_alpn(raw, sni, &target.alpn)
        .await?;
    let tls_ms = tls_start.elapsed().as_secs_f64() * 1000.0;
    req_ctx
        .annotations
        .record_upstream_timings(Some(connect_ms), Some(tls_ms));
    if tls.alpn_protocol() == Some(b"h2") {
        let (sender, conn) = client_http2::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(tls))
            .await
            .map_err(|error| MitmError::Http(format!("upstream HTTP/2 handshake: {error}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(DialedUpstream::Http2(sender))
    } else {
        let sender = handshake_h1(tls).await?;
        Ok(DialedUpstream::Http1(sender))
    }
}

async fn dial_upstream_h1_only(
    state: &ConnState,
    req_ctx: &RequestContext,
    target: &UpstreamTarget,
    dialer: &dyn UpstreamDialer,
    with_upgrades: bool,
) -> Result<client_http1::SendRequest<BoxBody>, MitmError> {
    let narrowed;
    let h1_target = if target.alpn == ["http/1.1"] {
        target
    } else {
        narrowed = UpstreamTarget {
            host: target.host.clone(),
            dst_ip: target.dst_ip,
            port: target.port,
            is_tls: target.is_tls,
            sni: target.sni.clone(),
            alpn: vec!["http/1.1".to_owned()],
            routing_context: target.routing_context.clone(),
        };
        &narrowed
    };
    let dial_start = Instant::now();
    let raw = dialer.dial(h1_target).await?;
    let connect_ms = dial_start.elapsed().as_secs_f64() * 1000.0;
    if !h1_target.is_tls {
        req_ctx
            .annotations
            .record_upstream_timings(Some(connect_ms), None);
        return handshake_h1_mode(raw, with_upgrades).await;
    }

    let sni = h1_target
        .sni
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&h1_target.host);
    let tls_start = Instant::now();
    let tls = state
        .upstream_tls
        .connect_with_alpn(raw, sni, &h1_target.alpn)
        .await?;
    let tls_ms = tls_start.elapsed().as_secs_f64() * 1000.0;
    req_ctx
        .annotations
        .record_upstream_timings(Some(connect_ms), Some(tls_ms));
    if tls.alpn_protocol() == Some(b"h2") {
        return Err(MitmError::Tls(
            "upstream negotiated h2 when HTTP/1.1 was required".to_owned(),
        ));
    }
    handshake_h1_mode(tls, with_upgrades).await
}

async fn handshake_h1<IO>(io: IO) -> Result<client_http1::SendRequest<BoxBody>, MitmError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    handshake_h1_mode(io, false).await
}

async fn handshake_h1_mode<IO>(
    io: IO,
    with_upgrades: bool,
) -> Result<client_http1::SendRequest<BoxBody>, MitmError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, conn) = client_http1::Builder::new()
        .preserve_header_case(true)
        .handshake(TokioIo::new(io))
        .await
        .map_err(|error| MitmError::Http(format!("upstream HTTP/1.1 handshake: {error}")))?;
    if with_upgrades {
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
    } else {
        tokio::spawn(async move {
            let _ = conn.await;
        });
    }
    Ok(sender)
}

fn normalize_request_for_h1(
    parts: &mut http::request::Parts,
    target: &UpstreamTarget,
    host_explicitly_overridden: bool,
) {
    let was_h2 = parts.version == Version::HTTP_2;
    parts.version = Version::HTTP_11;

    let default_port = if target.is_tls { 443 } else { 80 };

    // Normalize absolute-form URI to origin-form when forwarding directly to an origin server.
    if let Some(authority) = parts.uri.authority() {
        let host_authority = authority.port_u16().map_or_else(
            || format_host_header(authority.host(), default_port, default_port),
            |port| format_host_header(authority.host(), port, default_port),
        );
        if (!host_explicitly_overridden || !parts.headers.contains_key(HOST))
            && let Ok(val) = HeaderValue::from_str(&host_authority)
        {
            parts.headers.insert(HOST, val);
        }
        let path_and_query = parts
            .uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        if let Ok(origin_uri) = path_and_query.parse::<Uri>() {
            parts.uri = origin_uri;
        }
    } else if !parts.headers.contains_key(HOST) {
        let host_value = format_host_header(&target.host, target.port, default_port);
        if let Ok(val) = HeaderValue::from_str(&host_value) {
            parts.headers.insert(HOST, val);
        }
    }

    // RFC 9113 §8.2.3: join split HTTP/2 `cookie` header fields with `"; "` for HTTP/1.1.
    if was_h2 && parts.headers.get_all(COOKIE).iter().nth(1).is_some() {
        let mut combined = Vec::new();
        for (idx, value) in parts.headers.get_all(COOKIE).iter().enumerate() {
            if idx > 0 {
                combined.extend_from_slice(b"; ");
            }
            combined.extend_from_slice(value.as_bytes());
        }
        if let Ok(joined) = HeaderValue::from_bytes(&combined) {
            parts.headers.insert(COOKIE, joined);
        }
    }
}

fn normalize_request_for_h2(
    parts: &mut http::request::Parts,
    target: &UpstreamTarget,
    host_explicitly_overridden: bool,
) {
    parts.version = Version::HTTP_2;

    let scheme = if target.is_tls { "https" } else { "http" };
    let default_port = if target.is_tls { 443 } else { 80 };

    let header_host = || {
        parts
            .headers
            .get(HOST)
            .and_then(|val| val.to_str().ok())
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .map(str::to_owned)
    };
    let uri_authority = || {
        parts.uri.authority().map(|auth| {
            auth.port_u16().map_or_else(
                || format_host_header(auth.host(), default_port, default_port),
                |port| format_host_header(auth.host(), port, default_port),
            )
        })
    };

    let authority = if host_explicitly_overridden {
        header_host()
            .or_else(uri_authority)
            .unwrap_or_else(|| format_host_header(&target.host, target.port, default_port))
    } else {
        uri_authority()
            .or_else(header_host)
            .unwrap_or_else(|| format_host_header(&target.host, target.port, default_port))
    };

    let path_and_query = if parts.method == Method::OPTIONS && parts.uri == "*" {
        "*"
    } else {
        parts
            .uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str)
    };

    if let (Ok(parsed_scheme), Ok(parsed_auth), Ok(parsed_pq)) = (
        scheme.parse::<http::uri::Scheme>(),
        authority.parse::<http::uri::Authority>(),
        path_and_query.parse::<http::uri::PathAndQuery>(),
    ) && let Ok(full_uri) = Uri::builder()
        .scheme(parsed_scheme)
        .authority(parsed_auth)
        .path_and_query(parsed_pq)
        .build()
    {
        parts.uri = full_uri;
        // RFC 9113 §8.3.1: `:authority` carries the target host; omit redundant `Host`.
        parts.headers.remove(HOST);
    }

    strip_hop_by_hop_for_h2(&mut parts.headers);
}

fn normalize_response_for_downstream(response: &mut Response<BoxBody>, downstream_h2: bool) {
    if downstream_h2 {
        *response.version_mut() = Version::HTTP_2;
        strip_hop_by_hop_for_h2(response.headers_mut());
    } else {
        *response.version_mut() = Version::HTTP_11;
    }
}

fn strip_hop_by_hop_for_h2(headers: &mut HeaderMap) {
    let mut nominated: Vec<HeaderName> = Vec::new();
    for value in headers.get_all(CONNECTION) {
        if let Ok(text) = value.to_str() {
            for token in text.split(',') {
                let trimmed = token.trim();
                if !trimmed.is_empty()
                    && let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes())
                {
                    nominated.push(name);
                }
            }
        }
    }

    for name in [
        CONNECTION,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        TRANSFER_ENCODING,
        UPGRADE,
    ] {
        headers.remove(name);
    }
    for name in nominated {
        headers.remove(name);
    }

    // RFC 9113 §8.2.2: `TE` is forbidden in HTTP/2 except with the value `"trailers"`.
    let has_trailers = headers.get_all(TE).iter().any(|val| {
        val.to_str().is_ok_and(|text| {
            text.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("trailers"))
        })
    });
    headers.remove(TE);
    if has_trailers {
        headers.insert(TE, HeaderValue::from_static("trailers"));
    }
}

fn unbracket_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host)
}

fn resolve_upstream_target(
    ctx: &ConnectionContext,
    uri: &Uri,
    alpn: &[String],
    uri_rewritten: bool,
) -> UpstreamTarget {
    let is_tls = match uri.scheme_str() {
        Some(scheme) if scheme.eq_ignore_ascii_case("http") => false,
        Some(scheme) if scheme.eq_ignore_ascii_case("https") => true,
        _ => ctx.is_tls,
    };

    let ctx_bare_host = unbracket_host(&ctx.target_host);
    let (host, port) = if let Some(authority) = uri.authority() {
        let host = unbracket_host(authority.host()).to_owned();
        let default_port = if is_tls { 443 } else { 80 };
        let port = authority.port_u16().unwrap_or_else(|| {
            // Inherit the connection's nonstandard port only when no interceptor rewrote
            // the request into a new absolute destination (e.g. `https://example.test/new`
            // from `:8443` explicitly targets default port `443`).
            if !uri_rewritten && host.eq_ignore_ascii_case(ctx_bare_host) && is_tls == ctx.is_tls {
                ctx.target_port
            } else {
                default_port
            }
        });
        (host, port)
    } else if !ctx_bare_host.is_empty() {
        (ctx_bare_host.to_owned(), ctx.target_port)
    } else {
        (
            ctx.dst_ip.map(|ip| ip.to_string()).unwrap_or_default(),
            ctx.target_port,
        )
    };

    let host_changed = !host.eq_ignore_ascii_case(ctx_bare_host);
    let dst_ip = if host_changed {
        host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
    } else {
        ctx.dst_ip
    };

    let sni = if is_tls {
        if host_changed || !ctx.is_tls {
            Some(host.clone())
        } else {
            ctx.sni.clone().or_else(|| Some(host.clone()))
        }
    } else {
        None
    };

    let target_alpn = if !is_tls || alpn.is_empty() {
        vec!["http/1.1".to_owned()]
    } else {
        alpn.to_vec()
    };

    UpstreamTarget {
        host,
        dst_ip,
        port,
        is_tls,
        sni,
        alpn: target_alpn,
        routing_context: ctx.routing_context.clone(),
    }
}

fn format_host_header(host: &str, port: u16, default_port: u16) -> String {
    let bare = unbracket_host(host);
    let needs_brackets = bare.contains(':');
    if port == default_port {
        if needs_brackets {
            format!("[{bare}]")
        } else {
            bare.to_owned()
        }
    } else if needs_brackets {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

fn is_websocket_upgrade<B>(req: &http::Request<B>) -> bool {
    req.method() == Method::GET
        && header_contains_token(req.headers(), &CONNECTION, "upgrade")
        && header_contains_token(req.headers(), &UPGRADE, "websocket")
}

fn header_contains_token(headers: &HeaderMap, name: &HeaderName, expected: &str) -> bool {
    headers.get_all(name).iter().any(|value| {
        value.to_str().is_ok_and(|text| {
            text.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case(expected))
        })
    })
}

fn bad_gateway(error: &MitmError, downstream_h2: bool) -> Response<BoxBody> {
    let mut response = Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full_body(format!("Bad Gateway: {error}")))
        .expect("static 502 response is valid");
    if downstream_h2 {
        *response.version_mut() = Version::HTTP_2;
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_ids_skip_the_unassigned_sentinel_on_wrap() {
        let counter = AtomicU64::new(u64::MAX);
        assert_eq!(next_nonzero_id(&counter), u64::MAX);
        assert_eq!(next_nonzero_id(&counter), 1);
        assert_eq!(next_nonzero_id(&counter), 2);
    }
}
