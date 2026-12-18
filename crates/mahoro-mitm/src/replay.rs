//! Authenticated HTTP/HTTPS request replay engine routed via [`UpstreamDialer`] and
//! [`UpstreamTlsConnector`] with strict timeout and response-size ceilings.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HOST,
    HeaderMap, HeaderName, HeaderValue, PROXY_AUTHORIZATION, TRANSFER_ENCODING,
};
use http::{Method, Request, StatusCode, Uri, Version};
use http_body_util::BodyExt;
use hyper::client::conn::{http1 as client_http1, http2 as client_http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use url::Url;

use crate::MitmError;
use crate::capture::{
    CaptureEntry, CaptureStatus, CaptureStore, CaptureTimings, CapturedBody, current_unix_ms,
};
use crate::codec;
use crate::interceptor::{
    BoxBody, Interceptor, RequestAction, RequestAnnotations, RequestBodyAction, RequestContext,
    ResponseAction, ResponseBodyAction, empty_body, full_body,
};
use crate::upstream::{UpstreamDialer, UpstreamTarget, UpstreamTlsConnector};

/// Default wall-clock timeout for a single replay operation (30 seconds).
pub const DEFAULT_REPLAY_TIMEOUT_MS: u64 = 30_000;
/// Hard upper bound for a replay timeout (120 seconds).
pub const MAX_REPLAY_TIMEOUT_MS: u64 = 120_000;
/// Default response body byte ceiling for replay (4 MiB).
pub const DEFAULT_REPLAY_MAX_BODY_SIZE: usize = 4 * 1024 * 1024;
/// Hard upper bound for replay response body capture (32 MiB).
pub const MAX_REPLAY_MAX_BODY_SIZE: usize = 32 * 1024 * 1024;
/// Default maximum redirect hops when `follow_redirects` is enabled.
pub const DEFAULT_REPLAY_MAX_REDIRECTS: usize = 5;
/// Hard upper bound on redirect hops.
pub const MAX_REPLAY_MAX_REDIRECTS: usize = 10;

/// Declarative specification of a request to replay.
#[derive(Clone, Debug)]
pub struct ReplayRequest {
    /// HTTP method (e.g. `GET`, `POST`).
    pub method: Method,
    /// Absolute `http://` or `https://` target URL.
    pub url: String,
    /// Outbound HTTP request headers.
    pub headers: Vec<(String, String)>,
    /// Optional request body bytes.
    pub body: Bytes,
    /// Overall wall-clock timeout (clamped to `1..=MAX_REPLAY_TIMEOUT_MS`).
    pub timeout: Duration,
    /// Maximum response body bytes to collect (clamped to `1..=MAX_REPLAY_MAX_BODY_SIZE`).
    pub max_response_bytes: usize,
    /// Whether to follow `301`/`302`/`303`/`307`/`308` redirects automatically.
    pub follow_redirects: bool,
    /// Maximum redirect hops when `follow_redirects` is true.
    pub max_redirects: usize,
    /// When `true` (default), bypasses M2 rewrite/Map Local interceptors and hits upstream directly.
    pub skip_rewrites: bool,
    /// Original capture ID when replaying an existing [`CaptureEntry`].
    pub replayed_from: Option<u64>,
}

impl ReplayRequest {
    /// Builds a replay request initialized from an existing captured transaction.
    pub fn from_capture(entry: &CaptureEntry) -> Result<Self, ReplayError> {
        let method = Method::from_bytes(entry.method.as_bytes()).map_err(|error| {
            ReplayError::InvalidRequest(format!(
                "invalid captured method {:?}: {error}",
                entry.method
            ))
        })?;
        let url = if !entry.effective_url.is_empty() {
            entry.effective_url.clone()
        } else {
            entry.original_url.clone()
        };
        let headers = entry
            .request_headers
            .iter()
            .filter(|(name, _)| !is_hop_or_framing_header(name))
            .cloned()
            .collect();
        Ok(Self {
            method,
            url,
            headers,
            body: entry.request_body.data.clone(),
            timeout: Duration::from_millis(DEFAULT_REPLAY_TIMEOUT_MS),
            max_response_bytes: DEFAULT_REPLAY_MAX_BODY_SIZE,
            follow_redirects: false,
            max_redirects: DEFAULT_REPLAY_MAX_REDIRECTS,
            skip_rewrites: true,
            replayed_from: Some(entry.id),
        })
    }

    /// Builds a standalone replay request for `method` and `url`.
    #[must_use]
    pub fn standalone(method: Method, url: String) -> Self {
        Self {
            method,
            url,
            headers: Vec::new(),
            body: Bytes::new(),
            timeout: Duration::from_millis(DEFAULT_REPLAY_TIMEOUT_MS),
            max_response_bytes: DEFAULT_REPLAY_MAX_BODY_SIZE,
            follow_redirects: false,
            max_redirects: DEFAULT_REPLAY_MAX_REDIRECTS,
            skip_rewrites: true,
            replayed_from: None,
        }
    }
}

/// Bounded response returned by [`ReplayEngine::execute`].
#[derive(Clone, Debug)]
pub struct ReplayResponse {
    /// Assigned capture ID when recorded into [`CaptureStore`].
    pub capture_id: Option<u64>,
    /// HTTP status code.
    pub status: u16,
    /// Canonical HTTP reason phrase, if known.
    pub reason: Option<String>,
    /// Wire HTTP version (`"HTTP/1.1"` or `"HTTP/2.0"`).
    pub http_version: String,
    /// Final effective URL after any rewrites or followed redirects.
    pub effective_url: String,
    /// Response headers.
    pub headers: Vec<(String, String)>,
    /// Timing breakdown in milliseconds.
    pub timings: CaptureTimings,
    /// Stored response body prefix (`<= max_response_bytes`).
    pub body: Bytes,
    /// Total observed wire body bytes before truncation stop.
    pub body_size: u64,
    /// `true` when the upstream response exceeded `max_response_bytes`.
    pub truncated: bool,
    /// `true` when answered locally by a rewrite/Map Local short-circuit (`skip_rewrites: false`).
    pub short_circuited: bool,
    /// Applied rewrite/Map Local rule tags when `skip_rewrites: false`.
    pub rule_tags: Vec<String>,
}

/// Errors returned by [`ReplayEngine::execute`].
#[derive(Debug)]
pub enum ReplayError {
    /// Malformed request URL, headers, method, or proxy override.
    InvalidRequest(String),
    /// Request exceeded the configured wall-clock timeout.
    Timeout(Duration),
    /// Upstream dial, TLS handshake, HTTP error, or redirect loop.
    Upstream(String),
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(msg) | Self::Upstream(msg) => f.write_str(msg),
            Self::Timeout(d) => write!(f, "replay timed out after {}ms", d.as_millis()),
        }
    }
}

impl std::error::Error for ReplayError {}

/// Request replay executor wired to [`UpstreamDialer`], [`UpstreamTlsConnector`],
/// optional [`CaptureStore`], and optional rewrite [`Interceptor`].
pub struct ReplayEngine {
    dialer: Arc<dyn UpstreamDialer>,
    upstream_tls: Arc<UpstreamTlsConnector>,
    capture_store: Option<Arc<CaptureStore>>,
    rewrites: Option<Arc<dyn Interceptor>>,
}

impl fmt::Debug for ReplayEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplayEngine")
            .field("upstream_tls", &self.upstream_tls)
            .field("has_capture", &self.capture_store.is_some())
            .field("has_rewrites", &self.rewrites.is_some())
            .finish_non_exhaustive()
    }
}

impl ReplayEngine {
    /// Creates a new [`ReplayEngine`].
    #[must_use]
    pub fn new(
        dialer: Arc<dyn UpstreamDialer>,
        upstream_tls: Arc<UpstreamTlsConnector>,
        capture_store: Option<Arc<CaptureStore>>,
        rewrites: Option<Arc<dyn Interceptor>>,
    ) -> Self {
        Self {
            dialer,
            upstream_tls,
            capture_store,
            rewrites,
        }
    }

    /// Executes `req` under strict timeout and response-size caps, recording the result
    /// into `capture_store` (when active) with `replayed_from`.
    pub async fn execute(&self, req: ReplayRequest) -> Result<ReplayResponse, ReplayError> {
        let timeout_ms = (req.timeout.as_millis() as u64).clamp(1, MAX_REPLAY_TIMEOUT_MS);
        let timeout = Duration::from_millis(timeout_ms);
        let max_response_bytes = req.max_response_bytes.clamp(1, MAX_REPLAY_MAX_BODY_SIZE);
        let max_redirects = req.max_redirects.min(MAX_REPLAY_MAX_REDIRECTS);

        // Validate URL and headers upfront before entering timeout / network I/O.
        let initial_url = parse_http_url(&req.url)?;
        let initial_headers = build_header_map(&req.headers)?;

        let started_at = Instant::now();
        let started_unix_ms = current_unix_ms();

        let fut = self.execute_inner(
            req,
            initial_url,
            initial_headers,
            max_response_bytes,
            max_redirects,
            started_at,
            started_unix_ms,
        );

        match tokio::time::timeout(timeout, fut).await {
            Ok(result) => result,
            Err(_) => Err(ReplayError::Timeout(timeout)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_inner(
        &self,
        req: ReplayRequest,
        mut current_url: Url,
        mut current_headers: HeaderMap,
        max_response_bytes: usize,
        max_redirects: usize,
        started_at: Instant,
        started_unix_ms: i64,
    ) -> Result<ReplayResponse, ReplayError> {
        let mut current_method = req.method;
        let mut current_body = req.body;
        let original_url_str = current_url.to_string();
        let mut hops = 0usize;

        loop {
            let outcome = self
                .execute_single_hop(
                    &current_method,
                    &current_url,
                    &current_headers,
                    &current_body,
                    max_response_bytes,
                    req.skip_rewrites,
                    started_at,
                )
                .await?;

            if req.follow_redirects
                && !outcome.short_circuited
                && is_redirect_status(outcome.status)
                && let Some(location) = outcome
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                    .map(|(_, v)| v.as_str())
            {
                if hops >= max_redirects {
                    return Err(ReplayError::Upstream(format!(
                        "exceeded maximum redirect hops ({max_redirects})"
                    )));
                }
                // Resolve relative Location headers and same-origin credential stripping
                // against the effective URL actually dialed on this hop (which may differ
                // from `current_url` when rewrites are enabled).
                let effective_base =
                    Url::parse(&outcome.effective_url).unwrap_or_else(|_| current_url.clone());
                let next_url = effective_base.join(location).map_err(|error| {
                    ReplayError::Upstream(format!(
                        "invalid redirect Location {location:?}: {error}"
                    ))
                })?;
                if !matches!(next_url.scheme(), "http" | "https") || next_url.host_str().is_none() {
                    return Err(ReplayError::Upstream(format!(
                        "redirect Location uses unsupported scheme: {next_url}"
                    )));
                }
                if !same_origin(&effective_base, &next_url) {
                    current_headers.remove(AUTHORIZATION);
                    current_headers.remove(PROXY_AUTHORIZATION);
                    current_headers.remove(COOKIE);
                }
                if matches!(outcome.status, 301..=303)
                    && current_method != Method::GET
                    && current_method != Method::HEAD
                {
                    current_method = Method::GET;
                    current_body = Bytes::new();
                    current_headers.remove(CONTENT_LENGTH);
                    current_headers.remove(CONTENT_TYPE);
                    current_headers.remove(CONTENT_ENCODING);
                }
                current_headers.remove(HOST);
                current_url = next_url;
                hops += 1;
                continue;
            }

            let capture_id = self.record_capture(
                &current_method,
                &original_url_str,
                &outcome,
                &current_headers,
                &current_body,
                req.replayed_from,
                started_unix_ms,
            );

            return Ok(ReplayResponse {
                capture_id,
                status: outcome.status,
                reason: outcome.reason,
                http_version: outcome.http_version,
                effective_url: outcome.effective_url,
                headers: outcome.headers,
                timings: outcome.timings,
                body: outcome.body,
                body_size: outcome.body_size,
                truncated: outcome.truncated,
                short_circuited: outcome.short_circuited,
                rule_tags: outcome.rule_tags,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_single_hop(
        &self,
        method: &Method,
        url: &Url,
        headers: &HeaderMap,
        body: &Bytes,
        max_response_bytes: usize,
        skip_rewrites: bool,
        started_at: Instant,
    ) -> Result<HopOutcome, ReplayError> {
        let is_tls = url.scheme() == "https";
        let host = url
            .host_str()
            .ok_or_else(|| ReplayError::InvalidRequest("URL missing host".to_owned()))?
            .trim_matches(['[', ']'])
            .to_owned();
        let default_port = if is_tls { 443 } else { 80 };
        let port = url.port_or_known_default().unwrap_or(default_port);

        let full_uri = url_to_uri(url)?;
        let mut head_req = Request::builder()
            .method(method.clone())
            .uri(full_uri)
            .body(())
            .map_err(|error| ReplayError::InvalidRequest(format!("build request: {error}")))?;
        *head_req.headers_mut() = headers.clone();
        let original_host_hdr = head_req.headers().get(HOST).cloned();

        let mut req_body = body.clone();
        let mut req_ctx = RequestContext {
            connection_id: 0,
            request_id: 1,
            client_addr: None,
            host: host.clone(),
            dst_ip: host.parse().ok(),
            port,
            is_tls,
            sni: is_tls.then(|| host.clone()),
            method: method.clone(),
            original_url: url.to_string(),
            started_at,
            annotations: RequestAnnotations::new(),
        };
        req_ctx.annotations.set_original_uri(head_req.uri().clone());

        // Optional M2 rewrite / Map Local execution when `skip_rewrites == false`.
        let active_interceptor = (!skip_rewrites).then_some(self.rewrites.as_ref()).flatten();
        if let Some(interceptor) = active_interceptor {
            match interceptor.on_request(&req_ctx, &mut head_req).await {
                RequestAction::ShortCircuit(resp) => {
                    return collect_box_response(
                        resp,
                        url.to_string(),
                        max_response_bytes,
                        started_at,
                        true,
                        req_ctx.annotations.rule_tags(),
                        CaptureTimings::default(),
                    )
                    .await;
                }
                RequestAction::Drop => {
                    return Err(ReplayError::Upstream(
                        "request dropped by rewrite rule (reject-drop)".to_owned(),
                    ));
                }
                RequestAction::ReplaceBody {
                    body: mut buf,
                    run_body_hooks,
                } => {
                    if run_body_hooks {
                        match interceptor
                            .on_request_body(&req_ctx, &mut head_req, &mut buf)
                            .await
                        {
                            RequestBodyAction::ShortCircuit(resp) => {
                                return collect_box_response(
                                    resp,
                                    url.to_string(),
                                    max_response_bytes,
                                    started_at,
                                    true,
                                    req_ctx.annotations.rule_tags(),
                                    CaptureTimings::default(),
                                )
                                .await;
                            }
                            RequestBodyAction::Drop => {
                                return Err(ReplayError::Upstream(
                                    "request dropped by body interceptor".to_owned(),
                                ));
                            }
                            RequestBodyAction::Mutated | RequestBodyAction::Continue => {}
                        }
                    }
                    codec::normalize_headers_after_body_mutation(
                        head_req.headers_mut(),
                        buf.len(),
                        true,
                    );
                    req_body = buf;
                }
                RequestAction::BufferBody { max_bytes } => {
                    if req_body.len() <= max_bytes
                        && let Ok(decoded) =
                            codec::decode_body(&req_body, head_req.headers(), max_bytes)
                    {
                        let mut buf = decoded.bytes;
                        match interceptor
                            .on_request_body(&req_ctx, &mut head_req, &mut buf)
                            .await
                        {
                            RequestBodyAction::ShortCircuit(resp) => {
                                return collect_box_response(
                                    resp,
                                    url.to_string(),
                                    max_response_bytes,
                                    started_at,
                                    true,
                                    req_ctx.annotations.rule_tags(),
                                    CaptureTimings::default(),
                                )
                                .await;
                            }
                            RequestBodyAction::Drop => {
                                return Err(ReplayError::Upstream(
                                    "request dropped by body interceptor".to_owned(),
                                ));
                            }
                            RequestBodyAction::Mutated => {
                                codec::normalize_headers_after_body_mutation(
                                    head_req.headers_mut(),
                                    buf.len(),
                                    decoded.was_encoded,
                                );
                                req_body = buf;
                            }
                            RequestBodyAction::Continue => {}
                        }
                    }
                }
                RequestAction::Continue => {}
            }
        }

        let host_overridden = req_ctx.annotations.host_header_overridden()
            || head_req.headers().get(HOST) != original_host_hdr.as_ref();

        // Re-resolve final target in case a `header` rewrite mutated `head_req.uri()`.
        let effective_url_str = crate::interceptor::current_request_url(&req_ctx, &head_req);
        let effective_parsed = parse_http_url(&effective_url_str)?;
        let eff_is_tls = effective_parsed.scheme() == "https";
        let eff_host = effective_parsed
            .host_str()
            .unwrap_or(&host)
            .trim_matches(['[', ']'])
            .to_owned();
        let eff_default_port = if eff_is_tls { 443 } else { 80 };
        let eff_port = effective_parsed
            .port_or_known_default()
            .unwrap_or(eff_default_port);

        req_ctx.host = eff_host.clone();
        req_ctx.port = eff_port;
        req_ctx.is_tls = eff_is_tls;
        req_ctx.sni = eff_is_tls.then(|| eff_host.clone());

        let target = UpstreamTarget {
            host: eff_host.clone(),
            dst_ip: eff_host.parse().ok(),
            port: eff_port,
            is_tls: eff_is_tls,
            sni: eff_is_tls.then(|| eff_host.clone()),
            alpn: if eff_is_tls {
                self.upstream_tls.alpn().to_vec()
            } else {
                vec!["http/1.1".to_owned()]
            },
            routing_context: None,
        };

        let dial_start = Instant::now();
        let raw_stream = self
            .dialer
            .dial(&target)
            .await
            .map_err(|error| ReplayError::Upstream(error.to_string()))?;
        let connect_ms = elapsed_ms(dial_start);

        let (mut parts, ()) = head_req.into_parts();
        if !req_body.is_empty()
            && !parts.headers.contains_key(CONTENT_LENGTH)
            && let Ok(len_val) = HeaderValue::from_str(&req_body.len().to_string())
        {
            parts.headers.insert(CONTENT_LENGTH, len_val);
        }
        let body_stream = if req_body.is_empty() {
            empty_body()
        } else {
            full_body(req_body)
        };

        let (upstream_resp, tls_ms) = if eff_is_tls {
            let tls_start = Instant::now();
            let tls = self
                .upstream_tls
                .connect_with_alpn(raw_stream, &eff_host, &target.alpn)
                .await
                .map_err(|error| ReplayError::Upstream(error.to_string()))?;
            let tls_ms = elapsed_ms(tls_start);

            if tls.alpn_protocol() == Some(b"h2") {
                prepare_h2_request(
                    &mut parts,
                    &effective_parsed,
                    &eff_host,
                    eff_port,
                    host_overridden,
                )?;
                let (mut sender, conn) = client_http2::Builder::new(TokioExecutor::new())
                    .handshake(TokioIo::new(tls))
                    .await
                    .map_err(|error| {
                        ReplayError::Upstream(format!("upstream H2 handshake: {error}"))
                    })?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                sender.ready().await.map_err(|error| {
                    ReplayError::Upstream(format!("upstream H2 not ready: {error}"))
                })?;
                let resp = sender
                    .send_request(Request::from_parts(parts, body_stream))
                    .await
                    .map_err(|error| ReplayError::Upstream(format!("send H2 replay: {error}")))?;
                (resp, Some(tls_ms))
            } else {
                prepare_h1_request(
                    &mut parts,
                    &effective_parsed,
                    &eff_host,
                    eff_port,
                    eff_default_port,
                    host_overridden,
                )?;
                let (mut sender, conn) = client_http1::Builder::new()
                    .preserve_header_case(true)
                    .handshake(TokioIo::new(tls))
                    .await
                    .map_err(|error| {
                        ReplayError::Upstream(format!("upstream H1 handshake: {error}"))
                    })?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                sender.ready().await.map_err(|error| {
                    ReplayError::Upstream(format!("upstream H1 not ready: {error}"))
                })?;
                let resp = sender
                    .send_request(Request::from_parts(parts, body_stream))
                    .await
                    .map_err(|error| ReplayError::Upstream(format!("send H1 replay: {error}")))?;
                (resp, Some(tls_ms))
            }
        } else {
            prepare_h1_request(
                &mut parts,
                &effective_parsed,
                &eff_host,
                eff_port,
                eff_default_port,
                host_overridden,
            )?;
            let (mut sender, conn) = client_http1::Builder::new()
                .preserve_header_case(true)
                .handshake(TokioIo::new(raw_stream))
                .await
                .map_err(|error| {
                    ReplayError::Upstream(format!("upstream H1 handshake: {error}"))
                })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender.ready().await.map_err(|error| {
                ReplayError::Upstream(format!("upstream H1 not ready: {error}"))
            })?;
            let resp = sender
                .send_request(Request::from_parts(parts, body_stream))
                .await
                .map_err(|error| ReplayError::Upstream(format!("send H1 replay: {error}")))?;
            (resp, None)
        };

        let ttfb_ms = elapsed_ms(started_at);
        let timings = CaptureTimings {
            connect_ms: Some(connect_ms),
            tls_ms,
            ttfb_ms: Some(ttfb_ms),
            total_ms: None,
        };

        let (resp_parts, resp_incoming) = upstream_resp.into_parts();
        let mut head_resp = http::Response::from_parts(resp_parts, ());

        if let Some(interceptor) = active_interceptor {
            match interceptor.on_response(&req_ctx, &mut head_resp).await {
                ResponseAction::Replace(replacement) => {
                    return collect_box_response(
                        replacement,
                        effective_url_str,
                        max_response_bytes,
                        started_at,
                        false,
                        req_ctx.annotations.rule_tags(),
                        timings,
                    )
                    .await;
                }
                ResponseAction::ReplaceBody {
                    body: mut buf,
                    run_body_hooks,
                } => {
                    if run_body_hooks
                        && let ResponseBodyAction::Replace(replacement) = interceptor
                            .on_response_body(&req_ctx, &mut head_resp, &mut buf)
                            .await
                    {
                        return collect_box_response(
                            replacement,
                            effective_url_str,
                            max_response_bytes,
                            started_at,
                            false,
                            req_ctx.annotations.rule_tags(),
                            timings,
                        )
                        .await;
                    }
                    codec::normalize_headers_after_body_mutation(
                        head_resp.headers_mut(),
                        buf.len(),
                        true,
                    );
                    let total_bytes = buf.len() as u64;
                    let truncated = buf.len() > max_response_bytes;
                    let body = if truncated {
                        buf.slice(..max_response_bytes)
                    } else {
                        buf
                    };
                    return Ok(finish_hop_outcome(
                        &head_resp,
                        effective_url_str,
                        body,
                        total_bytes,
                        truncated,
                        false,
                        req_ctx.annotations.rule_tags(),
                        timings,
                        started_at,
                    ));
                }
                ResponseAction::BufferBody { max_bytes } => {
                    let cap = max_bytes.min(max_response_bytes);
                    let (wire_bytes, total_bytes, truncated) =
                        collect_incoming_bounded(resp_incoming, max_response_bytes).await?;
                    if !truncated
                        && wire_bytes.len() <= cap
                        && let Ok(decoded) =
                            codec::decode_body(&wire_bytes, head_resp.headers(), cap)
                    {
                        let mut buf = decoded.bytes;
                        match interceptor
                            .on_response_body(&req_ctx, &mut head_resp, &mut buf)
                            .await
                        {
                            ResponseBodyAction::Replace(replacement) => {
                                return collect_box_response(
                                    replacement,
                                    effective_url_str,
                                    max_response_bytes,
                                    started_at,
                                    false,
                                    req_ctx.annotations.rule_tags(),
                                    timings,
                                )
                                .await;
                            }
                            ResponseBodyAction::Mutated => {
                                codec::normalize_headers_after_body_mutation(
                                    head_resp.headers_mut(),
                                    buf.len(),
                                    decoded.was_encoded,
                                );
                                let len = buf.len() as u64;
                                return Ok(finish_hop_outcome(
                                    &head_resp,
                                    effective_url_str,
                                    buf,
                                    len,
                                    false,
                                    false,
                                    req_ctx.annotations.rule_tags(),
                                    timings,
                                    started_at,
                                ));
                            }
                            ResponseBodyAction::Continue => {}
                        }
                    }
                    return Ok(finish_hop_outcome(
                        &head_resp,
                        effective_url_str,
                        wire_bytes,
                        total_bytes,
                        truncated,
                        false,
                        req_ctx.annotations.rule_tags(),
                        timings,
                        started_at,
                    ));
                }
                ResponseAction::Continue => {}
            }
        }

        let (wire_bytes, total_bytes, truncated) =
            collect_incoming_bounded(resp_incoming, max_response_bytes).await?;
        Ok(finish_hop_outcome(
            &head_resp,
            effective_url_str,
            wire_bytes,
            total_bytes,
            truncated,
            false,
            req_ctx.annotations.rule_tags(),
            timings,
            started_at,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn record_capture(
        &self,
        method: &Method,
        original_url: &str,
        outcome: &HopOutcome,
        request_headers: &HeaderMap,
        request_body: &Bytes,
        replayed_from: Option<u64>,
        started_unix_ms: i64,
    ) -> Option<u64> {
        let store = self.capture_store.as_ref()?;
        let parsed = Url::parse(&outcome.effective_url).ok();
        let is_tls = parsed.as_ref().is_some_and(|u| u.scheme() == "https");
        let host = parsed
            .as_ref()
            .and_then(|u| u.host_str())
            .unwrap_or("")
            .trim_matches(['[', ']'])
            .to_owned();
        let port = parsed
            .as_ref()
            .and_then(Url::port_or_known_default)
            .unwrap_or(if is_tls { 443 } else { 80 });

        let req_ct = request_headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let req_ce = request_headers
            .get(CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let resp_ct = outcome
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.clone());
        let resp_ce = outcome
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
            .map(|(_, v)| v.clone());

        let entry = CaptureEntry {
            id: 0,
            connection_id: 0,
            started_at_unix_ms: started_unix_ms,
            timings: outcome.timings.clone(),
            client_addr: None,
            server_ip: host.parse().ok(),
            host: host.clone(),
            port,
            is_tls,
            sni: is_tls.then_some(host),
            http_version: outcome.http_version.clone(),
            method: method.as_str().to_owned(),
            original_url: original_url.to_owned(),
            effective_url: outcome.effective_url.clone(),
            rule_tags: outcome.rule_tags.clone(),
            short_circuited: outcome.short_circuited,
            replayed_from,
            request_headers: collect_header_pairs(request_headers),
            request_body: CapturedBody {
                data: request_body.clone(),
                total_bytes: request_body.len() as u64,
                truncated: false,
                content_type: req_ct,
                content_encoding: req_ce,
            },
            response_status: Some(outcome.status),
            response_reason: outcome.reason.clone(),
            response_headers: outcome.headers.clone(),
            response_body: CapturedBody {
                data: outcome.body.clone(),
                total_bytes: outcome.body_size,
                truncated: outcome.truncated,
                content_type: resp_ct,
                content_encoding: resp_ce,
            },
            ws_frames: Vec::new(),
            ws_frames_dropped: 0,
            status: if outcome.short_circuited {
                CaptureStatus::ShortCircuited
            } else {
                CaptureStatus::Completed
            },
        };
        store.insert(entry)
    }
}

struct HopOutcome {
    status: u16,
    reason: Option<String>,
    http_version: String,
    effective_url: String,
    headers: Vec<(String, String)>,
    timings: CaptureTimings,
    body: Bytes,
    body_size: u64,
    truncated: bool,
    short_circuited: bool,
    rule_tags: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn finish_hop_outcome(
    head_resp: &http::Response<()>,
    effective_url: String,
    body: Bytes,
    body_size: u64,
    truncated: bool,
    short_circuited: bool,
    rule_tags: Vec<String>,
    mut timings: CaptureTimings,
    started_at: Instant,
) -> HopOutcome {
    timings.total_ms = Some(elapsed_ms(started_at));
    HopOutcome {
        status: head_resp.status().as_u16(),
        reason: head_resp.status().canonical_reason().map(str::to_owned),
        http_version: format_version(head_resp.version()),
        effective_url,
        headers: collect_header_pairs(head_resp.headers()),
        timings,
        body,
        body_size,
        truncated,
        short_circuited,
        rule_tags,
    }
}

async fn collect_box_response(
    resp: http::Response<BoxBody>,
    effective_url: String,
    max_bytes: usize,
    started_at: Instant,
    short_circuited: bool,
    rule_tags: Vec<String>,
    mut timings: CaptureTimings,
) -> Result<HopOutcome, ReplayError> {
    if timings.ttfb_ms.is_none() {
        timings.ttfb_ms = Some(elapsed_ms(started_at));
    }
    let (parts, mut body) = resp.into_parts();
    let head = http::Response::from_parts(parts, ());
    let mut buf = BytesMut::new();
    let mut total_bytes: u64 = 0;
    let mut truncated = false;
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|error| ReplayError::Upstream(error.to_string()))?;
        if let Some(data) = frame.data_ref() {
            total_bytes = total_bytes.saturating_add(data.len() as u64);
            if buf.len() < max_bytes {
                let take = (max_bytes - buf.len()).min(data.len());
                buf.extend_from_slice(&data[..take]);
                if take < data.len() {
                    truncated = true;
                    break;
                }
            } else if !data.is_empty() {
                truncated = true;
                break;
            }
        }
    }
    Ok(finish_hop_outcome(
        &head,
        effective_url,
        buf.freeze(),
        total_bytes,
        truncated,
        short_circuited,
        rule_tags,
        timings,
        started_at,
    ))
}

async fn collect_incoming_bounded(
    mut incoming: hyper::body::Incoming,
    max_bytes: usize,
) -> Result<(Bytes, u64, bool), ReplayError> {
    let mut buf = BytesMut::new();
    let mut total_bytes: u64 = 0;
    let mut truncated = false;
    while let Some(frame_res) = incoming.frame().await {
        let frame = frame_res.map_err(|error| {
            ReplayError::Upstream(format!("read replay response body: {error}"))
        })?;
        if let Some(data) = frame.data_ref() {
            total_bytes = total_bytes.saturating_add(data.len() as u64);
            if buf.len() < max_bytes {
                let take = (max_bytes - buf.len()).min(data.len());
                buf.extend_from_slice(&data[..take]);
                if take < data.len() {
                    truncated = true;
                    break;
                }
            } else if !data.is_empty() {
                truncated = true;
                break;
            }
        }
    }
    Ok((buf.freeze(), total_bytes, truncated))
}

fn parse_http_url(raw: &str) -> Result<Url, ReplayError> {
    let parsed = Url::parse(raw.trim())
        .map_err(|error| ReplayError::InvalidRequest(format!("invalid URL {raw:?}: {error}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ReplayError::InvalidRequest(format!(
            "unsupported URL scheme {:?}: expected http or https",
            parsed.scheme()
        )));
    }
    if parsed.host_str().is_none() {
        return Err(ReplayError::InvalidRequest(format!(
            "URL {raw:?} is missing a host"
        )));
    }
    Ok(parsed)
}

fn url_to_uri(url: &Url) -> Result<Uri, ReplayError> {
    url.as_str()
        .parse::<Uri>()
        .map_err(|error| ReplayError::InvalidRequest(format!("invalid HTTP URI: {error}")))
}

fn build_header_map(headers: &[(String, String)]) -> Result<HeaderMap, ReplayError> {
    let mut map = HeaderMap::new();
    for (raw_name, raw_val) in headers {
        let trimmed = raw_name.trim();
        if trimmed.is_empty() || trimmed.starts_with(':') {
            return Err(ReplayError::InvalidRequest(format!(
                "invalid HTTP header name {raw_name:?}"
            )));
        }
        let name =
            HeaderName::from_bytes(trimmed.to_ascii_lowercase().as_bytes()).map_err(|error| {
                ReplayError::InvalidRequest(format!("invalid header name {raw_name:?}: {error}"))
            })?;
        if raw_val.contains('\r') || raw_val.contains('\n') {
            return Err(ReplayError::InvalidRequest(format!(
                "header {raw_name:?} value contains CR/LF"
            )));
        }
        let value = HeaderValue::from_str(raw_val).map_err(|error| {
            ReplayError::InvalidRequest(format!("invalid header value for {raw_name:?}: {error}"))
        })?;
        map.append(name, value);
    }
    Ok(map)
}

fn prepare_h1_request(
    parts: &mut http::request::Parts,
    url: &Url,
    host: &str,
    port: u16,
    default_port: u16,
    host_overridden: bool,
) -> Result<(), ReplayError> {
    parts.version = Version::HTTP_11;
    let pq = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    };
    parts.uri = pq.parse::<Uri>().map_err(|error| {
        ReplayError::InvalidRequest(format!("invalid origin-form URI: {error}"))
    })?;
    if !host_overridden || !parts.headers.contains_key(HOST) {
        let host_hdr = format_host_header(host, port, default_port);
        if let Ok(val) = HeaderValue::from_str(&host_hdr) {
            parts.headers.insert(HOST, val);
        }
    }
    parts
        .headers
        .insert(CONNECTION, HeaderValue::from_static("close"));
    Ok(())
}

fn prepare_h2_request(
    parts: &mut http::request::Parts,
    url: &Url,
    host: &str,
    port: u16,
    host_overridden: bool,
) -> Result<(), ReplayError> {
    parts.version = Version::HTTP_2;
    let default_port = if url.scheme() == "https" { 443 } else { 80 };
    let authority = if host_overridden {
        parts
            .headers
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format_host_header(host, port, default_port))
    } else {
        format_host_header(host, port, default_port)
    };
    let pq = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    };
    parts.uri = Uri::builder()
        .scheme(url.scheme())
        .authority(authority.as_str())
        .path_and_query(pq.as_str())
        .build()
        .map_err(|error| ReplayError::InvalidRequest(format!("build H2 URI: {error}")))?;
    parts.headers.remove(HOST);
    parts.headers.remove(CONNECTION);
    parts.headers.remove(TRANSFER_ENCODING);
    Ok(())
}

fn format_host_header(host: &str, port: u16, default_port: u16) -> String {
    let bare = host.trim_matches(['[', ']']);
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

fn is_hop_or_framing_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "content-length"
    )
}

fn is_redirect_status(status: u16) -> bool {
    matches!(
        StatusCode::from_u16(status),
        Ok(StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT)
    )
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

fn collect_header_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_owned(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}

fn format_version(version: Version) -> String {
    match version {
        Version::HTTP_10 => "HTTP/1.0".to_owned(),
        Version::HTTP_11 => "HTTP/1.1".to_owned(),
        Version::HTTP_2 => "HTTP/2.0".to_owned(),
        Version::HTTP_3 => "HTTP/3.0".to_owned(),
        _ => format!("{version:?}"),
    }
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

#[allow(dead_code)]
fn _assert_mitm_error(_: MitmError) {}
