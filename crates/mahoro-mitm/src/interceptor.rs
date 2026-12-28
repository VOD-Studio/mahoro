//! Composable, streaming-by-default [`Interceptor`] seam for the HTTP Engine (ADR-017).

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::Bytes;
use http::header::HOST;
use http_body_util::{BodyExt, Empty, Full};

use crate::cert::CertIdentity;
use crate::{BoxFuture, MitmError};

/// Type-erased, streaming HTTP message body shared by the HTTP Engine and interceptors.
pub type BoxBody = http_body_util::combinators::BoxBody<Bytes, MitmError>;

/// Constructs an empty streaming [`BoxBody`].
#[must_use]
pub fn empty_body() -> BoxBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

/// Constructs a single-chunk [`BoxBody`] from `bytes`.
#[must_use]
pub fn full_body(bytes: impl Into<Bytes>) -> BoxBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

/// Lightweight rewrite/map-local execution note recorded only when connection tracing is active.
///
/// Never stores URLs, query strings, headers, or message bodies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewriteTraceNote {
    pub phase: &'static str,
    pub rule: String,
    pub short_circuited: bool,
    pub short_circuit_source: Option<String>,
    pub dropped: bool,
}

/// Lightweight HTTP script execution note recorded only when connection tracing is active.
///
/// Never stores script source code, URLs, query strings, headers, or message bodies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptTraceNote {
    pub name: String,
    pub kind: &'static str,
    pub duration_us: u64,
    pub ok: bool,
    pub short_circuited: bool,
    pub dropped: bool,
    pub error: Option<String>,
}

#[derive(Debug, Default)]
struct RequestAnnotationState {
    rule_tags: Vec<String>,
    short_circuited: bool,
    short_circuit_source: Option<String>,
    host_header_overridden: bool,
    original_uri: Option<http::Uri>,
    capture_id: Option<u64>,
    connect_ms: Option<f64>,
    tls_ms: Option<f64>,
    attributes: BTreeMap<String, String>,
    extensions: http::Extensions,
    rewrite_notes: Vec<RewriteTraceNote>,
    script_notes: Vec<ScriptTraceNote>,
}

/// Shared, thread-safe per-request annotation bag attached to [`RequestContext`].
///
/// Allows mutating interceptors (rewrites, Map Local, scripts) to attach matched rule tags,
/// short-circuit sources, and auxiliary attributes that downstream observers (such as traffic
/// capture) and the HTTP Engine can read without changing `&RequestContext` signatures.
#[derive(Clone, Default)]
pub struct RequestAnnotations {
    trace_enabled: Arc<AtomicBool>,
    inner: Arc<Mutex<RequestAnnotationState>>,
}

impl fmt::Debug for RequestAnnotations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("RequestAnnotations")
            .field("rule_tags", &guard.rule_tags)
            .field("short_circuited", &guard.short_circuited)
            .field("short_circuit_source", &guard.short_circuit_source)
            .field("host_header_overridden", &guard.host_header_overridden)
            .field("attributes", &guard.attributes)
            .finish()
    }
}

impl RequestAnnotations {
    /// Creates an empty [`RequestAnnotations`] bag.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a matched rule tag/name in execution order (ignoring empty strings).
    pub fn record_rule_tag(&self, tag: impl Into<String>) {
        let tag = tag.into();
        if tag.is_empty() {
            return;
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.rule_tags.push(tag);
    }

    /// Returns a snapshot of recorded rule tags in execution order.
    #[must_use]
    pub fn rule_tags(&self) -> Vec<String> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.rule_tags.clone()
    }

    /// Marks the request as short-circuited locally by `source`.
    pub fn mark_short_circuited(&self, source: impl Into<String>) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.short_circuited = true;
        let source = source.into();
        if !source.is_empty() {
            guard.short_circuit_source = Some(source);
        }
    }

    /// Records the incoming request's original [`http::Uri`] prior to any interceptor mutations.
    pub fn set_original_uri(&self, uri: http::Uri) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.original_uri = Some(uri);
    }

    /// Returns `true` when `current_uri` differs from the recorded original incoming URI.
    #[must_use]
    pub fn is_uri_rewritten(&self, current_uri: &http::Uri) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &guard.original_uri {
            Some(orig) => orig != current_uri,
            None => current_uri.scheme().is_some() && current_uri.authority().is_some(),
        }
    }

    /// Returns `true` if a mutating interceptor marked the request as short-circuited.
    #[must_use]
    pub fn short_circuited(&self) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.short_circuited
    }

    /// Returns the recorded short-circuit source identifier, if any.
    #[must_use]
    pub fn short_circuit_source(&self) -> Option<String> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.short_circuit_source.clone()
    }

    /// Records that an interceptor explicitly overrode the `Host` header so the HTTP Engine
    /// will preserve it even when `req.uri()` was also rewritten.
    pub fn mark_host_header_overridden(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.host_header_overridden = true;
    }

    /// Returns `true` if an interceptor marked the `Host` header as explicitly overridden.
    #[must_use]
    pub fn host_header_overridden(&self) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.host_header_overridden
    }

    /// Stores a string attribute on this request.
    pub fn set_attribute(&self, key: impl Into<String>, value: impl Into<String>) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.attributes.insert(key.into(), value.into());
    }

    /// Reads a previously stored string attribute.
    #[must_use]
    pub fn attribute(&self, key: &str) -> Option<String> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.attributes.get(key).cloned()
    }

    /// Stores interceptor state for the lifetime of this request, replacing any value of
    /// the same type. Unlike string attributes, extensions are not included in debug output.
    pub fn set_extension<T: Clone + Send + Sync + 'static>(&self, value: T) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.extensions.insert(value);
    }

    /// Returns a snapshot of the request-local state stored for `T`.
    #[must_use]
    pub fn extension<T: Clone + Send + Sync + 'static>(&self) -> Option<T> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.extensions.get::<T>().cloned()
    }

    /// Associates a capture entry ID with this request.
    pub fn set_capture_id(&self, id: u64) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.capture_id = Some(id);
    }

    /// Returns the capture entry ID associated with this request, if any.
    #[must_use]
    pub fn capture_id(&self) -> Option<u64> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.capture_id
    }

    /// Records upstream TCP connect and TLS handshake timings in milliseconds.
    pub fn record_upstream_timings(&self, connect_ms: Option<f64>, tls_ms: Option<f64>) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if connect_ms.is_some() {
            guard.connect_ms = connect_ms;
        }
        if tls_ms.is_some() {
            guard.tls_ms = tls_ms;
        }
    }

    /// Returns recorded `(connect_ms, tls_ms)` upstream timings, if measured.
    #[must_use]
    pub fn upstream_timings(&self) -> (Option<f64>, Option<f64>) {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (guard.connect_ms, guard.tls_ms)
    }

    /// Enables lightweight trace-note capture for this request (called only when tracing is active).
    pub fn enable_tracing(&self) {
        self.trace_enabled.store(true, Ordering::Release);
    }

    /// Lock-free check whether connection trace notes should be recorded for this request.
    #[inline]
    #[must_use]
    pub fn trace_enabled(&self) -> bool {
        self.trace_enabled.load(Ordering::Acquire)
    }

    /// Records a sanitized rewrite/map-local note when connection tracing is enabled.
    pub fn record_rewrite_note(&self, note: RewriteTraceNote) {
        if !self.trace_enabled() {
            return;
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.rewrite_notes.push(note);
    }

    /// Records a script execution timing/status note when connection tracing is enabled.
    pub fn record_script_note(&self, note: ScriptTraceNote) {
        if !self.trace_enabled() {
            return;
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.script_notes.push(note);
    }

    /// Drains any pending rewrite trace notes recorded since the last check.
    #[must_use]
    pub fn take_rewrite_notes(&self) -> Vec<RewriteTraceNote> {
        if !self.trace_enabled() {
            return Vec::new();
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut guard.rewrite_notes)
    }

    /// Drains any pending script trace notes recorded since the last check.
    #[must_use]
    pub fn take_script_notes(&self) -> Vec<ScriptTraceNote> {
        if !self.trace_enabled() {
            return Vec::new();
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut guard.script_notes)
    }
}

/// Non-blocking observer receiving raw WebSocket frame slices on upgraded HTTP/1.1 tunnels.
pub trait WsStreamObserver: Send + Sync {
    /// Called immediately after client -> server bytes are relayed untouched.
    fn on_client_bytes(&self, data: &[u8]);
    /// Called immediately after server -> client bytes are relayed untouched.
    fn on_server_bytes(&self, data: &[u8]);
    /// Called once when the upgraded bidirectional WebSocket tunnel finishes.
    fn on_close(&self);
}

/// Per-request metadata passed to [`Interceptor`] hooks.
#[derive(Clone, Debug)]
pub struct RequestContext {
    /// Monotonic identifier of the enclosing client connection.
    pub connection_id: u64,
    /// Monotonic identifier of this request within the connection.
    pub request_id: u64,
    /// Peer address of the downstream client, when known.
    pub client_addr: Option<SocketAddr>,
    /// Target hostname or IP literal for the connection.
    pub host: String,
    /// Optional resolved destination IP address.
    pub dst_ip: Option<IpAddr>,
    /// Target TCP port.
    pub port: u16,
    /// Whether the connection arrived over TLS MITM Interception.
    pub is_tls: bool,
    /// Client SNI hostname, when present.
    pub sni: Option<String>,
    /// HTTP method of the request.
    pub method: http::Method,
    /// Canonical full request URL (`scheme://host[:port]/path[?query]`) captured prior to
    /// any interceptor mutations.
    pub original_url: String,
    /// Monotonic timestamp recorded when the HTTP Engine began handling this request.
    pub started_at: Instant,
    /// Shared per-request annotation bag populated by interceptors.
    pub annotations: RequestAnnotations,
}

/// Builds the canonical full request URL (`scheme://host[:port]/path[?query]`) from
/// connection metadata and request headers/URI.
///
/// Scheme and host are lowercased, default ports (`80` for `http`, `443` for `https`) are
/// omitted, IPv6 literals are bracketed, and path/query case is preserved verbatim.
#[must_use]
pub fn canonical_request_url<B>(
    host: &str,
    dst_ip: Option<IpAddr>,
    port: u16,
    is_tls: bool,
    req: &http::Request<B>,
) -> String {
    canonical_request_url_with_rewrite(host, dst_ip, port, is_tls, req, false)
}

fn canonical_request_url_with_rewrite<B>(
    host: &str,
    dst_ip: Option<IpAddr>,
    port: u16,
    is_tls: bool,
    req: &http::Request<B>,
    uri_rewritten: bool,
) -> String {
    let scheme = match req.uri().scheme_str() {
        Some(s) if s.eq_ignore_ascii_case("http") => "http",
        Some(s) if s.eq_ignore_ascii_case("https") => "https",
        _ if is_tls => "https",
        _ => "http",
    };
    let default_port: u16 = if scheme == "https" { 443 } else { 80 };

    let authority_str = if let Some(auth) = req.uri().authority() {
        format_canonical_authority(
            auth.host(),
            auth.port_u16().unwrap_or_else(|| {
                if !uri_rewritten
                    && unbracket_host(auth.host()).eq_ignore_ascii_case(unbracket_host(host))
                    && (scheme == "https") == is_tls
                {
                    port
                } else {
                    default_port
                }
            }),
            default_port,
        )
    } else if let Some(host_hdr) = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        if let Ok(auth) = host_hdr.parse::<http::uri::Authority>() {
            format_canonical_authority(
                auth.host(),
                auth.port_u16().unwrap_or(default_port),
                default_port,
            )
        } else {
            host_hdr.to_ascii_lowercase()
        }
    } else {
        let fallback_host = if !host.is_empty() {
            host.to_owned()
        } else {
            dst_ip.map(|ip| ip.to_string()).unwrap_or_default()
        };
        format_canonical_authority(&fallback_host, port, default_port)
    };

    let path_and_query = if req.method() == http::Method::OPTIONS && req.uri() == "*" {
        "*"
    } else {
        req.uri()
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str)
    };

    format!("{scheme}://{authority_str}{path_and_query}")
}

/// Builds the canonical full URL for the current state of `req` given `ctx`.
///
/// When an interceptor has rewritten `req.uri()` to an absolute URL omitting an explicit port,
/// resolves the omitted port to the rewritten scheme's default (`80`/`443`) rather than
/// inheriting a nonstandard connection port.
#[must_use]
pub fn current_request_url<B>(ctx: &RequestContext, req: &http::Request<B>) -> String {
    let uri_rewritten = ctx.annotations.is_uri_rewritten(req.uri());
    canonical_request_url_with_rewrite(
        &ctx.host,
        ctx.dst_ip,
        ctx.port,
        ctx.is_tls,
        req,
        uri_rewritten,
    )
}

fn unbracket_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host)
}

fn format_canonical_authority(raw_host: &str, port: u16, default_port: u16) -> String {
    let bare = unbracket_host(raw_host.trim()).to_ascii_lowercase();
    let needs_brackets = bare.contains(':');
    if port == default_port {
        if needs_brackets {
            format!("[{bare}]")
        } else {
            bare
        }
    } else if needs_brackets {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

/// Decision returned by [`Interceptor::on_request`] before any upstream dial occurs.
#[derive(Debug)]
#[non_exhaustive]
pub enum RequestAction {
    /// Forward the request upstream without buffering its body.
    Continue,
    /// Buffer up to `max_bytes` of the request body and invoke [`Interceptor::on_request_body`].
    ///
    /// If the request body exceeds `max_bytes`, the HTTP Engine fails open and streams the
    /// original body untouched without invoking `on_request_body`.
    BufferBody { max_bytes: usize },
    /// Replace the outgoing request body immediately without buffering the incoming wire body.
    ///
    /// When `run_body_hooks` is `true`, the caller (or enclosing [`InterceptorChain`]) runs
    /// matching `on_request_body` hooks in registration order on `body` before normalizing
    /// framing headers (`Content-Length`, `Transfer-Encoding`, `Content-Encoding`, `Content-MD5`).
    ReplaceBody { body: Bytes, run_body_hooks: bool },
    /// Return a local HTTP response immediately without calling [`crate::upstream::UpstreamDialer`].
    ShortCircuit(http::Response<BoxBody>),
    /// Abort the downstream stream/connection cleanly without sending an HTTP response
    /// (for example, `reject-drop`).
    Drop,
}

/// Decision returned by [`Interceptor::on_request_body`] after inspecting or mutating the
/// buffered request body.
#[derive(Debug)]
#[non_exhaustive]
pub enum RequestBodyAction {
    /// Forward the request with no body mutation from this interceptor.
    Continue,
    /// The request body buffer was modified in-place; framing headers must be normalized.
    Mutated,
    /// Return a local HTTP response immediately with zero upstream dials.
    ShortCircuit(http::Response<BoxBody>),
    /// Abort the downstream stream/connection cleanly with zero upstream dials.
    Drop,
}

/// Decision returned by [`Interceptor::on_response`] after receiving upstream response headers.
#[derive(Debug)]
#[non_exhaustive]
pub enum ResponseAction {
    /// Stream the upstream response body to the client unchanged.
    Continue,
    /// Buffer up to `max_bytes` of the response body and invoke [`Interceptor::on_response_body`].
    ///
    /// If the response body exceeds `max_bytes`, the HTTP Engine fails open and streams the
    /// original response body untouched without invoking `on_response_body`.
    BufferBody { max_bytes: usize },
    /// Replace the outgoing response body without buffering the upstream wire body.
    ///
    /// When `run_body_hooks` is `true`, the caller (or enclosing [`InterceptorChain`]) runs
    /// matching `on_response_body` hooks in registration order on `body` before normalizing
    /// framing headers automatically.
    ReplaceBody { body: Bytes, run_body_hooks: bool },
    /// Replace the upstream response with a synthetic one.
    Replace(http::Response<BoxBody>),
}

/// Decision returned by [`Interceptor::on_response_body`] after inspecting or mutating the
/// buffered response body.
#[derive(Debug)]
#[non_exhaustive]
pub enum ResponseBodyAction {
    /// Forward the response with no body mutation from this interceptor.
    Continue,
    /// The response body buffer was modified in-place; framing headers must be normalized.
    Mutated,
    /// Replace the upstream response with a synthetic one.
    Replace(http::Response<BoxBody>),
}

/// Lifecycle events emitted by [`crate::engine::MitmEngine`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum MitmEvent {
    /// Downstream client TLS handshake completed with the issued Leaf Certificate.
    HandshakeSucceeded {
        connection_id: u64,
        client_addr: Option<SocketAddr>,
        identity: CertIdentity,
        alpn: Option<Vec<u8>>,
    },
    /// Downstream client TLS handshake failed (for example, SSL pinning alert).
    HandshakeFailed {
        connection_id: u64,
        client_addr: Option<SocketAddr>,
        identity: Option<CertIdentity>,
        alert: Option<rustls::AlertDescription>,
        error: String,
    },
}

/// Dyn-compatible hook invoked by the HTTP Engine and MITM Engine.
///
/// All methods have non-intrusive defaults so callers only implement what they need.
pub trait Interceptor: Send + Sync {
    /// Inspects or mutates request headers prior to upstream dialing.
    ///
    /// Returning [`RequestAction::ShortCircuit`] or [`RequestAction::Drop`] terminates the
    /// request locally with zero [`crate::upstream::UpstreamDialer`] invocations.
    fn on_request<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _req: &'a mut http::Request<()>,
    ) -> BoxFuture<'a, RequestAction> {
        Box::pin(std::future::ready(RequestAction::Continue))
    }

    /// Inspects or mutates a bounded, transparently decoded request body.
    ///
    /// Only invoked when [`Self::on_request`] returned [`RequestAction::BufferBody`] and the
    /// payload fit within `max_bytes` and decoded cleanly.
    fn on_request_body<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _req: &'a mut http::Request<()>,
        _body: &'a mut Bytes,
    ) -> BoxFuture<'a, RequestBodyAction> {
        Box::pin(std::future::ready(RequestBodyAction::Continue))
    }

    /// Inspects or mutates response headers before the response body is streamed.
    fn on_response<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _resp: &'a mut http::Response<()>,
    ) -> BoxFuture<'a, ResponseAction> {
        Box::pin(std::future::ready(ResponseAction::Continue))
    }

    /// Inspects or mutates a bounded, transparently decoded response body.
    ///
    /// Only invoked when [`Self::on_response`] returned [`ResponseAction::BufferBody`] and the
    /// payload fit within `max_bytes` and decoded cleanly.
    fn on_response_body<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _resp: &'a mut http::Response<()>,
        _body: &'a mut Bytes,
    ) -> BoxFuture<'a, ResponseBodyAction> {
        Box::pin(std::future::ready(ResponseBodyAction::Continue))
    }

    /// Passive observer hook invoked synchronously when an earlier interceptor short-circuits
    /// a request locally (via [`RequestAction::ShortCircuit`] or [`RequestBodyAction::ShortCircuit`]).
    fn on_short_circuit(
        &self,
        _ctx: &RequestContext,
        _req: &http::Request<()>,
        _resp: &mut http::Response<BoxBody>,
    ) {
    }

    /// Passive observer hook invoked synchronously when an earlier interceptor drops a request
    /// locally (via [`RequestAction::Drop`] or [`RequestBodyAction::Drop`]).
    fn on_request_dropped(&self, _ctx: &RequestContext, _req: &http::Request<()>) {}

    /// Non-blocking streaming hook wrapping the outbound request [`BoxBody`] before upstream send.
    ///
    /// Default implementation returns `body` untouched with zero allocation.
    fn tap_request_body(
        &self,
        _ctx: &RequestContext,
        _req: &http::Request<()>,
        body: BoxBody,
    ) -> BoxBody {
        body
    }

    /// Non-blocking streaming hook wrapping the finalized downstream response [`BoxBody`].
    ///
    /// Default implementation leaves `resp` untouched with zero allocation.
    fn tap_response_body(&self, _ctx: &RequestContext, _resp: &mut http::Response<BoxBody>) {}

    /// Passive observer hook invoked when upstream dialing, TLS, or HTTP forwarding fails.
    fn on_upstream_error(
        &self,
        _ctx: &RequestContext,
        _req: &http::Request<()>,
        _error: &MitmError,
    ) {
    }

    /// Optional non-blocking observer attached when an HTTP/1.1 connection upgrades via
    /// `101 Switching Protocols` to a bidirectional WebSocket tunnel.
    ///
    /// Returning `None` keeps the zero-overhead `copy_bidirectional` path untouched.
    fn on_websocket_upgrade(
        &self,
        _ctx: &RequestContext,
        _req: &http::Request<()>,
        _resp: &http::Response<()>,
    ) -> Option<Arc<dyn WsStreamObserver>> {
        None
    }

    /// Observes connection-level lifecycle events synchronously.
    fn on_event(&self, _event: MitmEvent) {}
}

/// Default [`Interceptor`] that forwards all requests and responses untouched.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopInterceptor;

impl Interceptor for NoopInterceptor {}

/// Deterministic, ordered chain of mutating [`Interceptor`]s plus passive observers.
///
/// Mutating interceptors run sequentially in registration order:
/// - The first [`RequestAction::ShortCircuit`] or [`RequestAction::Drop`] halts all subsequent
///   mutating request interceptors while notifying all registered passive observers.
/// - Multiple [`RequestAction::BufferBody`] / [`ResponseAction::BufferBody`] decisions merge
///   using the maximum requested byte cap so every interested interceptor can observe the body.
/// - Chained header and body mutations flow forward so each interceptor sees earlier edits.
/// - Passive observers receive read-only snapshots of requests/responses, short-circuit/drop
///   notifications, and all [`MitmEvent`]s without being able to mutate or short-circuit traffic.
#[derive(Clone, Default)]
pub struct InterceptorChain {
    interceptors: Vec<Arc<dyn Interceptor>>,
    observers: Vec<Arc<dyn Interceptor>>,
}

impl fmt::Debug for InterceptorChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InterceptorChain")
            .field("interceptors_len", &self.interceptors.len())
            .field("observers_len", &self.observers.len())
            .finish()
    }
}

impl InterceptorChain {
    /// Creates an empty [`InterceptorChain`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a chain initialized with ordered mutating `interceptors`.
    #[must_use]
    pub fn from_interceptors(interceptors: Vec<Arc<dyn Interceptor>>) -> Self {
        Self {
            interceptors,
            observers: Vec::new(),
        }
    }

    /// Appends a mutating interceptor to the end of the execution order.
    pub fn push(&mut self, interceptor: Arc<dyn Interceptor>) -> &mut Self {
        self.interceptors.push(interceptor);
        self
    }

    /// Builder variant of [`Self::push`].
    #[must_use]
    pub fn with_interceptor(mut self, interceptor: Arc<dyn Interceptor>) -> Self {
        self.interceptors.push(interceptor);
        self
    }

    /// Appends a passive observer notified even when mutating interceptors short-circuit or drop.
    pub fn push_observer(&mut self, observer: Arc<dyn Interceptor>) -> &mut Self {
        self.observers.push(observer);
        self
    }

    /// Builder variant of [`Self::push_observer`].
    #[must_use]
    pub fn with_observer(mut self, observer: Arc<dyn Interceptor>) -> Self {
        self.observers.push(observer);
        self
    }

    /// Returns the number of registered mutating interceptors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.interceptors.len()
    }

    /// Returns the number of registered passive observers.
    #[must_use]
    pub fn observers_len(&self) -> usize {
        self.observers.len()
    }

    /// Returns `true` when neither mutating interceptors nor passive observers are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.interceptors.is_empty() && self.observers.is_empty()
    }

    fn notify_short_circuit(
        &self,
        ctx: &RequestContext,
        req: &http::Request<()>,
        resp: &mut http::Response<BoxBody>,
    ) {
        for observer in &self.observers {
            observer.on_short_circuit(ctx, req, resp);
        }
    }

    fn notify_dropped(&self, ctx: &RequestContext, req: &http::Request<()>) {
        for observer in &self.observers {
            observer.on_request_dropped(ctx, req);
        }
    }
}

fn clone_response_head<B>(resp: &http::Response<B>) -> http::Response<()> {
    let mut builder = http::Response::builder()
        .status(resp.status())
        .version(resp.version());
    if let Some(headers) = builder.headers_mut() {
        *headers = resp.headers().clone();
    }
    builder
        .body(())
        .expect("cloning valid response head succeeds")
}

impl Interceptor for InterceptorChain {
    fn on_request<'a>(
        &'a self,
        ctx: &'a RequestContext,
        req: &'a mut http::Request<()>,
    ) -> BoxFuture<'a, RequestAction> {
        Box::pin(async move {
            let mut max_buffer: Option<usize> = None;
            let mut wants_body: Vec<usize> = Vec::new();
            let mut replaced_body: Option<Bytes> = None;
            for (idx, interceptor) in self.interceptors.iter().enumerate() {
                match interceptor.on_request(ctx, req).await {
                    RequestAction::Continue => {}
                    RequestAction::BufferBody { max_bytes } => {
                        max_buffer = Some(max_buffer.map_or(max_bytes, |prev| prev.max(max_bytes)));
                        wants_body.push(idx);
                    }
                    RequestAction::ReplaceBody {
                        body,
                        run_body_hooks,
                    } => {
                        replaced_body = Some(body);
                        if run_body_hooks {
                            wants_body.push(idx);
                        }
                    }
                    RequestAction::ShortCircuit(mut resp) => {
                        ctx.annotations.mark_short_circuited("");
                        self.notify_short_circuit(ctx, req, &mut resp);
                        return RequestAction::ShortCircuit(resp);
                    }
                    RequestAction::Drop => {
                        ctx.annotations.mark_short_circuited("drop");
                        self.notify_dropped(ctx, req);
                        return RequestAction::Drop;
                    }
                }
            }

            if let Some(mut body) = replaced_body {
                // Invoke `on_request_body` in exact registration order across every
                // interceptor that requested body hooks (`BufferBody` or `run_body_hooks`).
                for idx in wants_body {
                    match self.interceptors[idx]
                        .on_request_body(ctx, req, &mut body)
                        .await
                    {
                        RequestBodyAction::ShortCircuit(mut resp) => {
                            ctx.annotations.mark_short_circuited("");
                            self.notify_short_circuit(ctx, req, &mut resp);
                            return RequestAction::ShortCircuit(resp);
                        }
                        RequestBodyAction::Drop => {
                            ctx.annotations.mark_short_circuited("drop");
                            self.notify_dropped(ctx, req);
                            return RequestAction::Drop;
                        }
                        RequestBodyAction::Mutated | RequestBodyAction::Continue => {}
                    }
                }
                if !self.observers.is_empty() {
                    let mut req_snapshot = req.clone();
                    let mut body_snapshot = body.clone();
                    for observer in &self.observers {
                        let _ = observer.on_request(ctx, &mut req_snapshot).await;
                        let _ = observer
                            .on_request_body(ctx, &mut req_snapshot, &mut body_snapshot)
                            .await;
                    }
                }
                return RequestAction::ReplaceBody {
                    body,
                    run_body_hooks: false,
                };
            }

            if !self.observers.is_empty() {
                let mut snapshot = req.clone();
                for observer in &self.observers {
                    let _ = observer.on_request(ctx, &mut snapshot).await;
                }
            }

            match max_buffer {
                Some(max_bytes) => RequestAction::BufferBody { max_bytes },
                None => RequestAction::Continue,
            }
        })
    }

    fn on_request_body<'a>(
        &'a self,
        ctx: &'a RequestContext,
        req: &'a mut http::Request<()>,
        body: &'a mut Bytes,
    ) -> BoxFuture<'a, RequestBodyAction> {
        Box::pin(async move {
            let mut mutated = false;
            for interceptor in &self.interceptors {
                match interceptor.on_request_body(ctx, req, body).await {
                    RequestBodyAction::Continue => {}
                    RequestBodyAction::Mutated => {
                        mutated = true;
                    }
                    RequestBodyAction::ShortCircuit(mut resp) => {
                        ctx.annotations.mark_short_circuited("");
                        self.notify_short_circuit(ctx, req, &mut resp);
                        return RequestBodyAction::ShortCircuit(resp);
                    }
                    RequestBodyAction::Drop => {
                        ctx.annotations.mark_short_circuited("drop");
                        self.notify_dropped(ctx, req);
                        return RequestBodyAction::Drop;
                    }
                }
            }

            if !self.observers.is_empty() {
                let mut req_snapshot = req.clone();
                let mut body_snapshot = body.clone();
                for observer in &self.observers {
                    let _ = observer
                        .on_request_body(ctx, &mut req_snapshot, &mut body_snapshot)
                        .await;
                }
            }

            if mutated {
                RequestBodyAction::Mutated
            } else {
                RequestBodyAction::Continue
            }
        })
    }

    fn on_response<'a>(
        &'a self,
        ctx: &'a RequestContext,
        resp: &'a mut http::Response<()>,
    ) -> BoxFuture<'a, ResponseAction> {
        Box::pin(async move {
            let mut max_buffer: Option<usize> = None;
            let mut wants_body: Vec<usize> = Vec::new();
            let mut replaced_body: Option<Bytes> = None;
            for (idx, interceptor) in self.interceptors.iter().enumerate() {
                match interceptor.on_response(ctx, resp).await {
                    ResponseAction::Continue => {}
                    ResponseAction::BufferBody { max_bytes } => {
                        max_buffer = Some(max_buffer.map_or(max_bytes, |prev| prev.max(max_bytes)));
                        wants_body.push(idx);
                    }
                    ResponseAction::ReplaceBody {
                        body,
                        run_body_hooks,
                    } => {
                        replaced_body = Some(body);
                        if run_body_hooks {
                            wants_body.push(idx);
                        }
                    }
                    ResponseAction::Replace(replacement) => {
                        if !self.observers.is_empty() {
                            let mut head = clone_response_head(&replacement);
                            for observer in &self.observers {
                                let _ = observer.on_response(ctx, &mut head).await;
                            }
                        }
                        return ResponseAction::Replace(replacement);
                    }
                }
            }

            if let Some(mut body) = replaced_body {
                // Invoke `on_response_body` in exact registration order across every
                // interceptor that requested body hooks (`BufferBody` or `run_body_hooks`).
                for idx in wants_body {
                    match self.interceptors[idx]
                        .on_response_body(ctx, resp, &mut body)
                        .await
                    {
                        ResponseBodyAction::Replace(replacement) => {
                            if !self.observers.is_empty() {
                                let mut head = clone_response_head(&replacement);
                                for observer in &self.observers {
                                    let _ = observer.on_response(ctx, &mut head).await;
                                }
                            }
                            return ResponseAction::Replace(replacement);
                        }
                        ResponseBodyAction::Mutated | ResponseBodyAction::Continue => {}
                    }
                }
                if !self.observers.is_empty() {
                    let mut resp_snapshot = resp.clone();
                    let mut body_snapshot = body.clone();
                    for observer in &self.observers {
                        let _ = observer.on_response(ctx, &mut resp_snapshot).await;
                        let _ = observer
                            .on_response_body(ctx, &mut resp_snapshot, &mut body_snapshot)
                            .await;
                    }
                }
                return ResponseAction::ReplaceBody {
                    body,
                    run_body_hooks: false,
                };
            }

            if !self.observers.is_empty() {
                let mut snapshot = resp.clone();
                for observer in &self.observers {
                    let _ = observer.on_response(ctx, &mut snapshot).await;
                }
            }

            match max_buffer {
                Some(max_bytes) => ResponseAction::BufferBody { max_bytes },
                None => ResponseAction::Continue,
            }
        })
    }

    fn on_response_body<'a>(
        &'a self,
        ctx: &'a RequestContext,
        resp: &'a mut http::Response<()>,
        body: &'a mut Bytes,
    ) -> BoxFuture<'a, ResponseBodyAction> {
        Box::pin(async move {
            let mut mutated = false;
            for interceptor in &self.interceptors {
                match interceptor.on_response_body(ctx, resp, body).await {
                    ResponseBodyAction::Continue => {}
                    ResponseBodyAction::Mutated => {
                        mutated = true;
                    }
                    ResponseBodyAction::Replace(replacement) => {
                        if !self.observers.is_empty() {
                            let mut head = clone_response_head(&replacement);
                            for observer in &self.observers {
                                let _ = observer.on_response(ctx, &mut head).await;
                            }
                        }
                        return ResponseBodyAction::Replace(replacement);
                    }
                }
            }

            if !self.observers.is_empty() {
                let mut resp_snapshot = resp.clone();
                let mut body_snapshot = body.clone();
                for observer in &self.observers {
                    let _ = observer
                        .on_response_body(ctx, &mut resp_snapshot, &mut body_snapshot)
                        .await;
                }
            }

            if mutated {
                ResponseBodyAction::Mutated
            } else {
                ResponseBodyAction::Continue
            }
        })
    }

    fn on_short_circuit(
        &self,
        ctx: &RequestContext,
        req: &http::Request<()>,
        resp: &mut http::Response<BoxBody>,
    ) {
        self.notify_short_circuit(ctx, req, resp);
    }

    fn on_request_dropped(&self, ctx: &RequestContext, req: &http::Request<()>) {
        self.notify_dropped(ctx, req);
    }

    fn tap_request_body(
        &self,
        ctx: &RequestContext,
        req: &http::Request<()>,
        mut body: BoxBody,
    ) -> BoxBody {
        for interceptor in &self.interceptors {
            body = interceptor.tap_request_body(ctx, req, body);
        }
        for observer in &self.observers {
            body = observer.tap_request_body(ctx, req, body);
        }
        body
    }

    fn tap_response_body(&self, ctx: &RequestContext, resp: &mut http::Response<BoxBody>) {
        for interceptor in &self.interceptors {
            interceptor.tap_response_body(ctx, resp);
        }
        for observer in &self.observers {
            observer.tap_response_body(ctx, resp);
        }
    }

    fn on_upstream_error(&self, ctx: &RequestContext, req: &http::Request<()>, error: &MitmError) {
        for interceptor in &self.interceptors {
            interceptor.on_upstream_error(ctx, req, error);
        }
        for observer in &self.observers {
            observer.on_upstream_error(ctx, req, error);
        }
    }

    fn on_websocket_upgrade(
        &self,
        ctx: &RequestContext,
        req: &http::Request<()>,
        resp: &http::Response<()>,
    ) -> Option<Arc<dyn WsStreamObserver>> {
        let mut observers: Vec<Arc<dyn WsStreamObserver>> = Vec::new();
        for interceptor in &self.interceptors {
            if let Some(obs) = interceptor.on_websocket_upgrade(ctx, req, resp) {
                observers.push(obs);
            }
        }
        for observer in &self.observers {
            if let Some(obs) = observer.on_websocket_upgrade(ctx, req, resp) {
                observers.push(obs);
            }
        }
        match observers.len() {
            0 => None,
            1 => observers.pop(),
            _ => Some(Arc::new(MultiWsObserver(observers))),
        }
    }

    fn on_event(&self, event: MitmEvent) {
        for interceptor in &self.interceptors {
            interceptor.on_event(event.clone());
        }
        for observer in &self.observers {
            observer.on_event(event.clone());
        }
    }
}

struct MultiWsObserver(Vec<Arc<dyn WsStreamObserver>>);

impl WsStreamObserver for MultiWsObserver {
    fn on_client_bytes(&self, data: &[u8]) {
        for obs in &self.0 {
            obs.on_client_bytes(data);
        }
    }

    fn on_server_bytes(&self, data: &[u8]) {
        for obs in &self.0 {
            obs.on_server_bytes(data);
        }
    }

    fn on_close(&self) {
        for obs in &self.0 {
            obs.on_close();
        }
    }
}
