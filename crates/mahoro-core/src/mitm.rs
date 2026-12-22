//! Pre-dial TLS MITM Interception runtime and [`Tunnel`]-backed upstream dialer (ADR-017, ADR-018).

use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};

use dashmap::DashMap;
use mahoro_common::conn_trace::{FlowTrace, TraceStage};
use mahoro_common::constant::DnsMode;
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_mitm::ca::RootCaStore;
pub use mahoro_mitm::capture::{
    CaptureConfig, CaptureEntry, CaptureEvent, CaptureFilter, CaptureInterceptor,
    CaptureStateSnapshot, CaptureStatus, CaptureStore, CaptureSummary, CapturedBody,
    CapturedWsFrame, HarExportOptions, UrlFilter, WsDirection, export_har, export_har_string,
};
use mahoro_mitm::cert::LazyCertIssuer;
use mahoro_mitm::engine::{MitmEngine, MitmEngineConfig};
use mahoro_mitm::http_engine::HttpEngine;
use mahoro_mitm::interceptor::{
    BoxBody, Interceptor, InterceptorChain, MitmEvent, NoopInterceptor, RequestAction,
    RequestBodyAction, RequestContext, ResponseAction, ResponseBodyAction, WsStreamObserver,
    current_request_url,
};
use mahoro_mitm::map_local::MapLocalInterceptor;
use mahoro_mitm::matcher::HostPortMatcher;
use mahoro_mitm::pinning::{PinningConfig, PinningEvent, PinningInterceptor, PinningTracker};
pub use mahoro_mitm::replay::{
    DEFAULT_REPLAY_MAX_BODY_SIZE, DEFAULT_REPLAY_TIMEOUT_MS, ReplayEngine, ReplayError,
    ReplayRequest, ReplayResponse,
};
use mahoro_mitm::rewrite::RewriteInterceptor;
pub use mahoro_mitm::rewrite::{RuleSummary, StatusFilter};
use mahoro_mitm::upstream::{
    BoxedStream, RequestRoute, RoutingContext, UpstreamDialer, UpstreamTarget, UpstreamTlsConfig,
    UpstreamTlsConnector,
};
use mahoro_mitm::{BoxFuture, MitmError};
use mahoro_outbound::adapter::ProxyAdapter;
use regex::Regex;

use crate::config::RawConfig;
use crate::tunnel::{MatchOutcome, Tunnel};

/// Active correlation map linking HTTP Engine `connection_id`s to their owning [`FlowTrace`].
#[derive(Debug, Default)]
pub struct MitmTraceCorrelations {
    active_count: AtomicUsize,
    flows: DashMap<u64, FlowTrace>,
}

impl MitmTraceCorrelations {
    #[inline]
    fn has_active(&self) -> bool {
        self.active_count.load(Ordering::Acquire) > 0
    }

    fn register(self: &Arc<Self>, connection_id: u64, trace: FlowTrace) -> MitmTraceRegistration {
        if self.flows.insert(connection_id, trace).is_none() {
            self.active_count.fetch_add(1, Ordering::AcqRel);
        }
        MitmTraceRegistration {
            table: Arc::clone(self),
            connection_id,
        }
    }

    fn get(&self, connection_id: u64) -> Option<FlowTrace> {
        if !self.has_active() {
            return None;
        }
        self.flows
            .get(&connection_id)
            .map(|entry| entry.value().clone())
    }

    fn contains(&self, connection_id: u64) -> bool {
        self.has_active() && self.flows.contains_key(&connection_id)
    }
}

/// RAII registration removing an HTTP Engine connection's trace correlation when the stream closes.
pub(crate) struct MitmTraceRegistration {
    table: Arc<MitmTraceCorrelations>,
    connection_id: u64,
}

impl Drop for MitmTraceRegistration {
    fn drop(&mut self) {
        if self.table.flows.remove(&self.connection_id).is_some() {
            self.table.active_count.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Inbound routing context plus optional parent flow trace carried into [`TunnelUpstreamDialer`].
#[derive(Clone, Debug)]
pub(crate) struct MitmRoutingContext {
    pub(crate) metadata: Metadata,
    pub(crate) trace: Option<FlowTrace>,
}

/// Passive wrapper interceptor correlating MITM TLS handshakes, rewrites, Map Local, and script
/// durations back onto the owning [`FlowTrace`] without storing request URLs, headers, or bodies.
struct TraceObserverInterceptor {
    inner: Arc<dyn Interceptor>,
    correlations: Arc<MitmTraceCorrelations>,
}

impl TraceObserverInterceptor {
    fn new(inner: Arc<dyn Interceptor>, correlations: Arc<MitmTraceCorrelations>) -> Self {
        Self {
            inner,
            correlations,
        }
    }

    fn flush_notes(&self, ctx: &RequestContext) {
        if !ctx.annotations.trace_enabled() {
            return;
        }
        let Some(flow) = self.correlations.get(ctx.connection_id) else {
            return;
        };
        for note in ctx.annotations.take_rewrite_notes() {
            flow.record_stage(TraceStage::HttpRewrite {
                phase: note.phase,
                rule: note.rule,
                short_circuited: note.short_circuited,
                short_circuit_source: note.short_circuit_source,
                dropped: note.dropped,
            });
        }
        for note in ctx.annotations.take_script_notes() {
            flow.record_stage(TraceStage::HttpScript {
                name: note.name,
                kind: note.kind,
                duration_us: note.duration_us,
                ok: note.ok,
                short_circuited: note.short_circuited,
                dropped: note.dropped,
                error: note.error,
            });
        }
    }
}

impl Interceptor for TraceObserverInterceptor {
    fn on_request<'a>(
        &'a self,
        ctx: &'a RequestContext,
        req: &'a mut mahoro_mitm::http::Request<()>,
    ) -> BoxFuture<'a, RequestAction> {
        Box::pin(async move {
            let traced = self.correlations.contains(ctx.connection_id);
            if traced {
                ctx.annotations.enable_tracing();
            }
            let action = self.inner.on_request(ctx, req).await;
            if traced {
                self.flush_notes(ctx);
                if matches!(action, RequestAction::ShortCircuit(_))
                    && let Some(flow) = self.correlations.get(ctx.connection_id)
                {
                    flow.record_stage(TraceStage::FirstReply { bytes: 0 });
                }
            }
            action
        })
    }

    fn on_request_body<'a>(
        &'a self,
        ctx: &'a RequestContext,
        req: &'a mut mahoro_mitm::http::Request<()>,
        body: &'a mut hyper::body::Bytes,
    ) -> BoxFuture<'a, RequestBodyAction> {
        Box::pin(async move {
            let action = self.inner.on_request_body(ctx, req, body).await;
            if ctx.annotations.trace_enabled() {
                self.flush_notes(ctx);
                if matches!(action, RequestBodyAction::ShortCircuit(_))
                    && let Some(flow) = self.correlations.get(ctx.connection_id)
                {
                    flow.record_stage(TraceStage::FirstReply { bytes: 0 });
                }
            }
            action
        })
    }

    fn on_response<'a>(
        &'a self,
        ctx: &'a RequestContext,
        resp: &'a mut mahoro_mitm::http::Response<()>,
    ) -> BoxFuture<'a, ResponseAction> {
        Box::pin(async move {
            if ctx.annotations.trace_enabled()
                && let Some(flow) = self.correlations.get(ctx.connection_id)
            {
                flow.record_stage(TraceStage::FirstReply { bytes: 0 });
            }
            let action = self.inner.on_response(ctx, resp).await;
            if ctx.annotations.trace_enabled() {
                self.flush_notes(ctx);
            }
            action
        })
    }

    fn on_response_body<'a>(
        &'a self,
        ctx: &'a RequestContext,
        resp: &'a mut mahoro_mitm::http::Response<()>,
        body: &'a mut hyper::body::Bytes,
    ) -> BoxFuture<'a, ResponseBodyAction> {
        Box::pin(async move {
            let action = self.inner.on_response_body(ctx, resp, body).await;
            if ctx.annotations.trace_enabled() {
                self.flush_notes(ctx);
            }
            action
        })
    }

    fn on_short_circuit(
        &self,
        ctx: &RequestContext,
        req: &mahoro_mitm::http::Request<()>,
        resp: &mut mahoro_mitm::http::Response<BoxBody>,
    ) {
        self.inner.on_short_circuit(ctx, req, resp);
        self.flush_notes(ctx);
    }

    fn on_request_dropped(&self, ctx: &RequestContext, req: &mahoro_mitm::http::Request<()>) {
        self.inner.on_request_dropped(ctx, req);
        self.flush_notes(ctx);
    }

    fn tap_request_body(
        &self,
        ctx: &RequestContext,
        req: &mahoro_mitm::http::Request<()>,
        body: BoxBody,
    ) -> BoxBody {
        self.inner.tap_request_body(ctx, req, body)
    }

    fn tap_response_body(
        &self,
        ctx: &RequestContext,
        resp: &mut mahoro_mitm::http::Response<BoxBody>,
    ) {
        self.inner.tap_response_body(ctx, resp);
    }

    fn on_upstream_error(
        &self,
        ctx: &RequestContext,
        req: &mahoro_mitm::http::Request<()>,
        error: &MitmError,
    ) {
        self.inner.on_upstream_error(ctx, req, error);
        if ctx.annotations.trace_enabled()
            && let Some(flow) = self.correlations.get(ctx.connection_id)
        {
            flow.record_stage(TraceStage::MitmIntercept {
                mode: if ctx.is_tls {
                    "tls_mitm"
                } else {
                    "http_engine"
                },
                alpn: None,
                handshake_ok: None,
                pinning_alert: None,
                error: Some(error.to_string()),
            });
        }
    }

    fn on_websocket_upgrade(
        &self,
        ctx: &RequestContext,
        req: &mahoro_mitm::http::Request<()>,
        resp: &mahoro_mitm::http::Response<()>,
    ) -> Option<Arc<dyn WsStreamObserver>> {
        self.inner.on_websocket_upgrade(ctx, req, resp)
    }

    fn on_event(&self, event: MitmEvent) {
        if self.correlations.has_active() {
            match &event {
                MitmEvent::HandshakeSucceeded {
                    connection_id,
                    alpn,
                    ..
                } => {
                    if let Some(flow) = self.correlations.get(*connection_id) {
                        flow.record_stage(TraceStage::MitmIntercept {
                            mode: "tls_mitm",
                            alpn: alpn
                                .as_deref()
                                .map(|b| String::from_utf8_lossy(b).into_owned()),
                            handshake_ok: Some(true),
                            pinning_alert: None,
                            error: None,
                        });
                    }
                }
                MitmEvent::HandshakeFailed {
                    connection_id,
                    alert,
                    error,
                    ..
                } => {
                    if let Some(flow) = self.correlations.get(*connection_id) {
                        flow.record_stage(TraceStage::MitmIntercept {
                            mode: "tls_mitm",
                            alpn: None,
                            handshake_ok: Some(false),
                            pinning_alert: alert.map(|a| format!("{a:?}")),
                            error: Some(error.clone()),
                        });
                    }
                }
                _ => {}
            }
        }
        self.inner.on_event(event);
    }
}

/// Runtime state for pre-dial TLS MITM Interception attached to a [`Tunnel`].
pub struct MitmRuntime {
    /// Compiled hostname and port inclusion/exclusion matcher.
    pub matcher: Arc<HostPortMatcher>,
    /// Core TLS terminator and HTTP Engine dispatcher.
    pub engine: Arc<MitmEngine>,
    /// Reload-safe Root CA store backing the Leaf Certificate issuer.
    pub ca_store: Arc<RootCaStore>,
    /// Bounded SSL Pinning detection history and client-scoped Pinning Bypass tracker.
    pub pinning: Arc<PinningTracker>,
    /// Active HTTP Engine connection -> flow trace correlation table.
    pub trace_correlations: Arc<MitmTraceCorrelations>,
    /// Whether matched UDP 443 QUIC connections should be downgraded to TCP.
    pub quic_downgrade: bool,
    /// Whether repeated client TLS certificate alerts trigger client-scoped Pinning Bypass.
    pub auto_bypass_on_pinning: bool,
}

impl fmt::Debug for MitmRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MitmRuntime")
            .field("matcher", &self.matcher)
            .field("engine", &self.engine)
            .field("ca_generation", &self.ca_store.generation())
            .field("pinning", &self.pinning)
            .field("quic_downgrade", &self.quic_downgrade)
            .field("auto_bypass_on_pinning", &self.auto_bypass_on_pinning)
            .finish_non_exhaustive()
    }
}

impl MitmRuntime {
    /// Builds a [`MitmRuntime`] from configuration, a compiled matcher, a reload-safe Root CA
    /// store, and a weak reference to `tunnel` for upstream dialing (avoiding `Arc` cycles).
    pub fn from_config(
        raw: &RawConfig,
        matcher: Arc<HostPortMatcher>,
        ca_store: Arc<RootCaStore>,
        tunnel: &Arc<Tunnel>,
        interceptor: Arc<dyn Interceptor>,
    ) -> Result<Self, MitmError> {
        Self::from_config_with_pinning(
            raw,
            matcher,
            ca_store,
            tunnel,
            interceptor,
            PinningConfig {
                auto_bypass: raw.mitm.auto_bypass_on_pinning,
                ..PinningConfig::default()
            },
        )
    }

    /// Builds a [`MitmRuntime`] with an explicit [`PinningConfig`].
    ///
    /// Wraps `interceptor` in a [`PinningInterceptor`] for TLS handshake events and stores only a
    /// [`Weak`] reference to `tunnel` for upstream dialing and warning logs (avoiding `Arc` cycles).
    pub fn from_config_with_pinning(
        raw: &RawConfig,
        matcher: Arc<HostPortMatcher>,
        ca_store: Arc<RootCaStore>,
        tunnel: &Arc<Tunnel>,
        interceptor: Arc<dyn Interceptor>,
        pinning_config: PinningConfig,
    ) -> Result<Self, MitmError> {
        let upstream_tls = build_upstream_tls_connector(raw)?;
        let dialer = http_dialer(raw, tunnel)?;
        let trace_correlations = Arc::new(MitmTraceCorrelations::default());
        let observed_interceptor: Arc<dyn Interceptor> = Arc::new(TraceObserverInterceptor::new(
            interceptor,
            Arc::clone(&trace_correlations),
        ));
        let http_engine = Arc::new(HttpEngine::new(
            dialer,
            Arc::new(upstream_tls),
            Arc::clone(&observed_interceptor),
        ));
        let pinning = Arc::new(PinningTracker::new(pinning_config));
        let auto_bypass_on_pinning = pinning.auto_bypass_enabled();
        let log_tunnel = Arc::downgrade(tunnel);
        let engine_interceptor: Arc<dyn Interceptor> = Arc::new(
            PinningInterceptor::new(observed_interceptor, Arc::clone(&pinning)).with_callback(
                move |event| {
                    if let Some(tunnel) = log_tunnel.upgrade() {
                        tunnel.log_warning(format_pinning_warning(event));
                    }
                },
            ),
        );
        let cert_issuer = Arc::new(LazyCertIssuer::new(Arc::clone(&ca_store)));
        let engine = Arc::new(MitmEngine::new(
            cert_issuer,
            http_engine,
            engine_interceptor,
            MitmEngineConfig {
                h2_enabled: raw.mitm.h2,
            },
        ));
        Ok(Self {
            matcher,
            engine,
            ca_store,
            pinning,
            trace_correlations,
            quic_downgrade: raw.mitm.quic_downgrade,
            auto_bypass_on_pinning,
        })
    }

    /// Registers a flow trace for an intercepted MITM connection until the guard drops.
    pub(crate) fn register_trace(
        &self,
        connection_id: u64,
        trace: FlowTrace,
    ) -> MitmTraceRegistration {
        self.trace_correlations.register(connection_id, trace)
    }

    /// Returns `true` when `(client_ip, host)` (falling back to `dst_ip` when `host` is empty)
    /// currently has an active, unexpired Pinning Bypass entry.
    #[must_use]
    pub fn is_pinning_bypassed(
        &self,
        client_ip: Option<IpAddr>,
        host: &str,
        dst_ip: Option<IpAddr>,
    ) -> bool {
        let Some(client_ip) = client_ip else {
            return false;
        };
        let trimmed = host.trim();
        if !trimmed.is_empty() {
            self.pinning.is_bypassed(client_ip, trimmed)
        } else if let Some(dst_ip) = dst_ip {
            self.pinning
                .is_bypassed(client_ip, &dst_ip.to_canonical().to_string())
        } else {
            false
        }
    }

    /// Returns `true` when `(host, dst_ip, port)` matches the MITM hostname/port policy and
    /// `(client_ip, host)` is not currently in Pinning Bypass.
    ///
    /// Intended for both TCP MITM Interception dispatch and UDP QUIC Downgrade eligibility.
    #[must_use]
    pub fn should_intercept(
        &self,
        client_ip: Option<IpAddr>,
        host: &str,
        dst_ip: Option<IpAddr>,
        port: u16,
    ) -> bool {
        self.matcher.matches_target(host, dst_ip, port)
            && !self.is_pinning_bypassed(client_ip, host, dst_ip)
    }
}

/// Runtime state for opt-in plaintext HTTP Engine interception (`http-engine:`) attached to a [`Tunnel`].
///
/// Operates independently of TLS MITM Interception (requiring zero Root CA files on disk when
/// `mitm.enable` is `false`), while sharing the same [`HttpEngine`], [`Interceptor`], and
/// [`TunnelUpstreamDialer`] (`skip_mitm = true`) when both are active.
pub struct HttpEngineRuntime {
    /// Compiled hostname and port inclusion/exclusion matcher (default port `80`).
    pub matcher: Arc<HostPortMatcher>,
    /// Shared decoupled HTTP Engine serving matched plaintext HTTP/1.x streams.
    pub http_engine: Arc<HttpEngine>,
    /// Active HTTP Engine connection -> flow trace correlation table.
    pub trace_correlations: Arc<MitmTraceCorrelations>,
    /// Configured default maximum body buffering size in bytes.
    pub max_body_size: usize,
}

impl fmt::Debug for HttpEngineRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpEngineRuntime")
            .field("matcher", &self.matcher)
            .field("http_engine", &self.http_engine)
            .field("max_body_size", &self.max_body_size)
            .finish_non_exhaustive()
    }
}

impl HttpEngineRuntime {
    /// Builds a standalone [`HttpEngineRuntime`] backed by `tunnel` and `interceptor`,
    /// requiring no Root CA files on disk.
    pub fn from_config(
        raw: &RawConfig,
        matcher: Arc<HostPortMatcher>,
        tunnel: &Arc<Tunnel>,
        interceptor: Arc<dyn Interceptor>,
        max_body_size: usize,
    ) -> Result<Self, MitmError> {
        let upstream_tls = build_upstream_tls_connector(raw)?;
        let dialer = http_dialer(raw, tunnel)?;
        let trace_correlations = Arc::new(MitmTraceCorrelations::default());
        let observed_interceptor: Arc<dyn Interceptor> = Arc::new(TraceObserverInterceptor::new(
            interceptor,
            Arc::clone(&trace_correlations),
        ));
        let http_engine = Arc::new(HttpEngine::new(
            dialer,
            Arc::new(upstream_tls),
            observed_interceptor,
        ));
        Ok(Self {
            matcher,
            http_engine,
            trace_correlations,
            max_body_size,
        })
    }

    /// Builds an [`HttpEngineRuntime`] reusing an existing [`HttpEngine`] (for example,
    /// the instance owned by [`MitmRuntime`] when both TLS MITM and `http-engine` are active).
    #[must_use]
    pub fn with_shared_engine(
        matcher: Arc<HostPortMatcher>,
        http_engine: Arc<HttpEngine>,
        max_body_size: usize,
    ) -> Self {
        Self {
            matcher,
            http_engine,
            trace_correlations: Arc::new(MitmTraceCorrelations::default()),
            max_body_size,
        }
    }

    /// Builds an [`HttpEngineRuntime`] sharing both [`HttpEngine`] and [`MitmTraceCorrelations`]
    /// with an active [`MitmRuntime`].
    #[must_use]
    pub fn from_mitm_runtime(
        matcher: Arc<HostPortMatcher>,
        mitm: &MitmRuntime,
        max_body_size: usize,
    ) -> Self {
        Self {
            matcher,
            http_engine: Arc::clone(mitm.engine.http_engine()),
            trace_correlations: Arc::clone(&mitm.trace_correlations),
            max_body_size,
        }
    }

    /// Registers a flow trace for a plaintext HTTP Engine connection until the guard drops.
    pub(crate) fn register_trace(
        &self,
        connection_id: u64,
        trace: FlowTrace,
    ) -> MitmTraceRegistration {
        self.trace_correlations.register(connection_id, trace)
    }

    /// Returns `true` when `(host, dst_ip, port)` matches the plaintext `http-engine:` policy.
    #[must_use]
    pub fn should_intercept(&self, host: &str, dst_ip: Option<IpAddr>, port: u16) -> bool {
        self.matcher.matches_target(host, dst_ip, port)
    }

    /// Allocates a fresh monotonic connection identifier from the shared [`HttpEngine`],
    /// guaranteeing disjoint IDs across concurrent TLS MITM and plaintext HTTP streams.
    #[must_use]
    pub fn next_connection_id(&self) -> u64 {
        self.http_engine.next_connection_id()
    }
}

/// Compiled M2 Map Local and Rewrite interceptors shared across TLS MITM Interception,
/// the plaintext HTTP Engine, and the External Controller `/mitm/rewrites` API.
#[derive(Debug)]
pub struct MitmRules {
    /// Compiled pre-dial Map Local rules (evaluated ahead of Rewrite rules).
    pub map_local: Arc<MapLocalInterceptor>,
    /// Compiled Rewrite rules (redirects, reverse-proxy URL rewrites, rejects, headers, bodies).
    pub rewrite: Arc<RewriteInterceptor>,
}

impl MitmRules {
    /// Creates a new [`MitmRules`] bundle.
    #[must_use]
    pub fn new(map_local: Arc<MapLocalInterceptor>, rewrite: Arc<RewriteInterceptor>) -> Self {
        Self { map_local, rewrite }
    }

    /// Returns `true` when neither Map Local nor Rewrite rules are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map_local.is_empty() && self.rewrite.is_empty()
    }

    /// Builds an ordered [`Interceptor`] placing Map Local ahead of Rewrite rules,
    /// or [`NoopInterceptor`] when both lists are empty.
    #[must_use]
    pub fn build_interceptor(&self) -> Arc<dyn Interceptor> {
        self.build_interceptor_with_capture(None)
    }

    /// Builds an ordered [`Interceptor`] placing Map Local ahead of Rewrite rules and
    /// optionally attaching a passive [`CaptureInterceptor`] observer when `capture` is `Some`.
    #[must_use]
    pub fn build_interceptor_with_capture(
        &self,
        capture: Option<Arc<CaptureStore>>,
    ) -> Arc<dyn Interceptor> {
        self.build_interceptor_full(None, capture)
    }

    /// Builds an ordered [`Interceptor`] placing Map Local -> Rewrite -> optional extra
    /// mutating interceptor (e.g. `ScriptInterceptor`) and optional passive [`CaptureInterceptor`].
    #[must_use]
    pub fn build_interceptor_full(
        &self,
        extra: Option<Arc<dyn Interceptor>>,
        capture: Option<Arc<CaptureStore>>,
    ) -> Arc<dyn Interceptor> {
        if self.is_empty() && extra.is_none() && capture.is_none() {
            return Arc::new(NoopInterceptor);
        }
        let mut chain = InterceptorChain::new();
        if !self.map_local.is_empty() {
            chain.push(Arc::clone(&self.map_local) as Arc<dyn Interceptor>);
        }
        if !self.rewrite.is_empty() {
            chain.push(Arc::clone(&self.rewrite) as Arc<dyn Interceptor>);
        }
        if let Some(ext) = extra {
            chain.push(ext);
        }
        if let Some(store) = capture {
            chain.push_observer(Arc::new(CaptureInterceptor::new(store)));
        }
        Arc::new(chain)
    }

    /// Returns a snapshot of all compiled Map Local and Rewrite rules with live hit counts.
    #[must_use]
    pub fn summaries(&self) -> Vec<RuleSummary> {
        let mut out = self.map_local.summaries();
        out.extend(self.rewrite.summaries());
        out
    }

    /// Toggles the rule matching `id`, returning the updated summary if found.
    pub fn set_enabled_by_id(&self, id: &str, enabled: bool) -> Option<RuleSummary> {
        self.map_local
            .set_enabled_by_id(id, enabled)
            .or_else(|| self.rewrite.set_enabled_by_id(id, enabled))
    }

    /// Toggles all rules matching `name`, returning updated summaries.
    pub fn set_enabled_by_name(&self, name: &str, enabled: bool) -> Vec<RuleSummary> {
        let mut updated = self.map_local.set_enabled_by_name(name, enabled);
        updated.extend(self.rewrite.set_enabled_by_name(name, enabled));
        updated
    }

    /// Toggles all rules matching `tag`, returning updated summaries.
    pub fn set_enabled_by_tag(&self, tag: &str, enabled: bool) -> Vec<RuleSummary> {
        let mut updated = self.map_local.set_enabled_by_tag(tag, enabled);
        updated.extend(self.rewrite.set_enabled_by_tag(tag, enabled));
        updated
    }
}

/// Builds the shared [`UpstreamTlsConnector`] from `raw` so both TLS MITM and plaintext
/// HTTP Engine (`http://` -> `https://` rewrites) honor Mahoro's trust roots and fingerprint policy.
pub fn build_upstream_tls_connector(raw: &RawConfig) -> Result<UpstreamTlsConnector, MitmError> {
    let client_fingerprint = (!raw.mitm.client_fingerprint.trim().is_empty())
        .then(|| raw.mitm.client_fingerprint.clone());
    let global_client_fingerprint = (!raw.global_client_fingerprint.trim().is_empty())
        .then(|| raw.global_client_fingerprint.clone());
    UpstreamTlsConnector::new(
        UpstreamTlsConfig {
            skip_cert_verify: raw.mitm.skip_cert_verify,
            client_fingerprint,
            global_client_fingerprint,
            custom_ca_pems: raw.tls.custom_certificates.clone(),
            ..UpstreamTlsConfig::default()
        }
        .with_h2(raw.mitm.h2),
    )
}

fn format_pinning_warning(event: &PinningEvent) -> String {
    let client = event
        .client_ip
        .map_or_else(|| "unknown".to_owned(), |ip| ip.to_string());
    let host = if event.host.is_empty() {
        "unknown"
    } else {
        event.host.as_str()
    };
    format!(
        "[MITM] ssl pinning detected client={client} host={host} alert={} bypass_activated={}",
        event.alert, event.bypass_activated
    )
}

/// Only the first and last commas delimit fields: regex quantifiers and
/// literal commas in user agents survive without an additional escaping layer.
pub(crate) enum RequestPredicate {
    Url(Regex),
    UserAgent(Regex),
}

impl RequestPredicate {
    pub(crate) fn parse(index: usize, line: &str) -> Result<(Self, &str), String> {
        let error = |reason: &str| format!("http-engine.request-rules[{index}]: {reason}");
        let invalid = || error("expected predicate,pattern,proxy");
        let (kind, rest) = line.split_once(',').ok_or_else(invalid)?;
        let (pattern, name) = rest.rsplit_once(',').ok_or_else(invalid)?;
        let pattern = pattern.trim();
        let name = name.trim();
        if pattern.is_empty() || name.is_empty() {
            return Err(error("pattern and proxy must not be empty"));
        }
        if matches!(name, "PASS" | "PASS-RULE" | "COMPATIBLE") {
            return Err(error(
                "expected a TCP proxy, group, DIRECT, REJECT or REJECT-DROP",
            ));
        }
        let predicate = match kind.trim() {
            "URL-REGEX" => Regex::new(pattern).map(Self::Url),
            "USER-AGENT" => {
                let glob = regex::escape(pattern)
                    .replace(r"\*", ".*")
                    .replace(r"\?", ".");
                Regex::new(&format!(r"(?i)\A{glob}\z")).map(Self::UserAgent)
            }
            _ => return Err(error("expected URL-REGEX or USER-AGENT")),
        }
        .map_err(|e| error(&e.to_string()))?;
        Ok((predicate, name))
    }
}

/// Bind each route to this configuration generation's adapter, not just its
/// name. A group remains live, so its member is chosen by dial_tracked, never
/// speculatively via chain() before a pool lookup.
struct RequestProxy {
    tunnel: Weak<Tunnel>,
    adapter: Arc<dyn ProxyAdapter>,
    predicate: &'static str,
    pool_id: Option<std::num::NonZeroUsize>,
}

enum RequestExit {
    Reject,
    Drop,
    Proxy(RequestProxy),
}

struct RequestRouter {
    default: TunnelUpstreamDialer,
    rules: Vec<(RequestPredicate, RequestExit)>,
}

fn http_dialer(
    raw: &RawConfig,
    tunnel: &Arc<Tunnel>,
) -> Result<Arc<dyn UpstreamDialer>, MitmError> {
    let default = TunnelUpstreamDialer::new(Arc::downgrade(tunnel));
    if raw.http_engine.request_rules.is_empty() {
        return Ok(Arc::new(default));
    }
    let mut rules = Vec::with_capacity(raw.http_engine.request_rules.len());
    for (index, line) in raw.http_engine.request_rules.iter().enumerate() {
        let (predicate, name) =
            RequestPredicate::parse(index, line).map_err(MitmError::InvalidConfig)?;
        let exit = match name {
            "REJECT" => RequestExit::Reject,
            "REJECT-DROP" => RequestExit::Drop,
            _ => {
                let adapter = tunnel.get_proxy(name).ok_or_else(|| {
                    MitmError::InvalidConfig(format!(
                        "http-engine.request-rules[{index}]: proxy [{name}] not found"
                    ))
                })?;
                // Pool only a pinned single-hop adapter. Chained, provider and
                // group routes can change underneath a downstream connection.
                let reusable = adapter.members().is_none()
                    && adapter.dialer_proxy().is_none()
                    && adapter.provider_name().is_empty();
                RequestExit::Proxy(RequestProxy {
                    tunnel: Arc::downgrade(tunnel),
                    adapter,
                    predicate: match predicate {
                        RequestPredicate::Url(_) => "URL-REGEX",
                        RequestPredicate::UserAgent(_) => "USER-AGENT",
                    },
                    pool_id: if reusable {
                        std::num::NonZeroUsize::new(index + 1)
                    } else {
                        None
                    },
                })
            }
        };
        rules.push((predicate, exit));
    }
    Ok(Arc::new(RequestRouter { default, rules }))
}

impl UpstreamDialer for RequestRouter {
    fn route_request(
        &self,
        inbound: Option<&RoutingContext>,
        ctx: &RequestContext,
        request: &hyper::Request<()>,
    ) -> RequestRoute<'_> {
        // Forced listeners precede all request policy, even rejects. Unmatched
        // requests use ordinary inbound rules (including source/process rules).
        // Either path can resolve to a different chain on the next request.
        let fallback = RequestRoute::Forward {
            dialer: &self.default,
            pool_id: None,
        };
        let (metadata, _) = inbound_routing(inbound);
        if metadata.is_some_and(|metadata| !metadata.special_proxy.is_empty()) {
            return fallback;
        }
        let mut url = None;
        for (predicate, exit) in &self.rules {
            let matched = match predicate {
                RequestPredicate::Url(regex) => {
                    regex.is_match(url.get_or_insert_with(|| current_request_url(ctx, request)))
                }
                RequestPredicate::UserAgent(regex) => request
                    .headers()
                    .get_all(hyper::header::USER_AGENT)
                    .iter()
                    .any(|value| value.to_str().is_ok_and(|s| regex.is_match(s))),
            };
            if matched {
                return match exit {
                    RequestExit::Reject => RequestRoute::Reject,
                    RequestExit::Drop => RequestRoute::Drop,
                    RequestExit::Proxy(proxy) => RequestRoute::Forward {
                        dialer: proxy,
                        pool_id: proxy.pool_id,
                    },
                };
            }
        }
        fallback
    }

    fn dial<'a>(
        &'a self,
        target: &'a UpstreamTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, MitmError>> {
        self.default.dial(target)
    }
}

impl UpstreamDialer for RequestProxy {
    fn dial<'a>(
        &'a self,
        target: &'a UpstreamTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, MitmError>> {
        Box::pin(async move {
            let matched = MatchOutcome {
                adapter: Arc::clone(&self.adapter),
                rule_name: self.predicate.to_owned(),
                // Do not copy the URL, agent or regex into connection diagnostics.
                rule_payload: self.adapter.name().to_owned(),
            };
            dial_tunnel(active_tunnel(&self.tunnel)?, target, Some(matched)).await
        })
    }
}

/// [`UpstreamDialer`] that routes and dials MITM upstream TCP connections through a [`Tunnel`].
///
/// Stores a [`Weak`] reference to the owning [`Tunnel`] to avoid reference cycles, and tags
/// outbound [`Metadata`] with `skip_mitm = true` so upstream sub-connections never recursively
/// trigger MITM Interception.
#[derive(Clone, Debug)]
pub struct TunnelUpstreamDialer {
    tunnel: Weak<Tunnel>,
    proxy_override: Option<String>,
}

impl TunnelUpstreamDialer {
    /// Creates a dialer backed by a weak handle to `tunnel` using normal routing rules.
    #[must_use]
    pub fn new(tunnel: Weak<Tunnel>) -> Self {
        Self {
            tunnel,
            proxy_override: None,
        }
    }

    /// Creates a dialer targeting an optional named outbound adapter/group (always with `skip_mitm = true`).
    #[must_use]
    pub fn with_proxy(tunnel: Weak<Tunnel>, proxy_override: Option<String>) -> Self {
        Self {
            tunnel,
            proxy_override: proxy_override
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
        }
    }
}

impl UpstreamDialer for TunnelUpstreamDialer {
    fn dial<'a>(
        &'a self,
        target: &'a UpstreamTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, MitmError>> {
        Box::pin(async move {
            let tunnel = active_tunnel(&self.tunnel)?;
            let matched = if let Some(name) = &self.proxy_override {
                let adapter = tunnel
                    .get_proxy(name)
                    .ok_or_else(|| MitmError::Upstream(format!("unknown proxy adapter: {name}")))?;
                Some(MatchOutcome {
                    adapter,
                    rule_name: "ReplayProxy".to_owned(),
                    rule_payload: name.clone(),
                })
            } else {
                None
            };
            dial_tunnel(tunnel, target, matched).await
        })
    }
}

fn active_tunnel(tunnel: &Weak<Tunnel>) -> Result<Arc<Tunnel>, MitmError> {
    tunnel
        .upgrade()
        .ok_or_else(|| MitmError::Upstream("MITM tunnel has retired".to_owned()))
}

async fn dial_tunnel(
    tunnel: Arc<Tunnel>,
    target: &UpstreamTarget,
    matched: Option<MatchOutcome>,
) -> Result<BoxedStream, MitmError> {
    let (metadata, trace) = target_to_metadata_and_trace(target);
    let dial_fut = tunnel.dial_mitm_upstream_via(metadata, matched);
    let stream = match trace {
        Some(flow) => mahoro_common::conn_trace::scope(flow, dial_fut).await,
        None => dial_fut.await,
    }
    .map_err(|error| MitmError::Upstream(error.to_string()))?;
    Ok(Box::new(stream) as BoxedStream)
}

/// Executes an authenticated HTTP/HTTPS request replay through `tunnel` (`skip_mitm = true`),
/// inheriting Mahoro's routing rules (or optional named `proxy` adapter), upstream TLS trust
/// roots and browser fingerprint policy, optional M2 rewrites, and active capture recording.
pub async fn execute_replay(
    raw: &RawConfig,
    tunnel: &Arc<Tunnel>,
    req: ReplayRequest,
    proxy: Option<String>,
) -> Result<ReplayResponse, ReplayError> {
    let proxy = proxy.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    if let Some(name) = &proxy
        && !tunnel.proxies_snapshot().contains_key(name)
    {
        return Err(ReplayError::InvalidRequest(format!(
            "unknown proxy adapter {name:?}"
        )));
    }

    let upstream_tls = if let Some(rt) = tunnel.mitm_runtime() {
        Arc::clone(rt.engine.http_engine().upstream_tls())
    } else if let Some(rt) = tunnel.http_engine_runtime() {
        Arc::clone(rt.http_engine.upstream_tls())
    } else {
        Arc::new(
            build_upstream_tls_connector(raw)
                .map_err(|error| ReplayError::Upstream(error.to_string()))?,
        )
    };

    let dialer = Arc::new(TunnelUpstreamDialer::with_proxy(
        Arc::downgrade(tunnel),
        proxy,
    ));
    let capture_store = tunnel.capture_store();
    let rewrites = (!req.skip_rewrites)
        .then(|| tunnel.mitm_rules().map(|rules| rules.build_interceptor()))
        .flatten();

    ReplayEngine::new(dialer, upstream_tls, capture_store, rewrites)
        .execute(req)
        .await
}

fn inbound_routing(context: Option<&RoutingContext>) -> (Option<&Metadata>, Option<&FlowTrace>) {
    let Some(ctx) = context else {
        return (None, None);
    };
    if let Some(wrapped) = ctx.downcast_ref::<MitmRoutingContext>() {
        (Some(&wrapped.metadata), wrapped.trace.as_ref())
    } else {
        (ctx.downcast_ref::<Metadata>(), None)
    }
}

fn target_to_metadata_and_trace(target: &UpstreamTarget) -> (Metadata, Option<FlowTrace>) {
    let trimmed = target.host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(trimmed);
    let literal_ip = unbracketed
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical());
    let host = if literal_ip.is_some() {
        String::new()
    } else {
        unbracketed.trim_end_matches('.').to_owned()
    };
    let dst_ip = literal_ip.or_else(|| target.dst_ip.map(|ip| ip.to_canonical()));
    let (orig, trace) = inbound_routing(target.routing_context.as_ref());
    let metadata = if let Some(orig) = orig {
        // Preserve inbound routing context (`special_proxy`, `special_rules`, `inbound_type`,
        // `inbound_name`, `src_ip`/`src_port`, process fields, etc.) while updating the
        // effective destination and marking `skip_mitm = true` to prevent recursion.
        let mut metadata = orig.clone();
        metadata.network = Network::Tcp;
        metadata.host = host;
        metadata.dst_ip = dst_ip;
        metadata.dst_port = target.port;
        metadata.sniff_host.clear();
        metadata.dns_mode = DnsMode::Normal;
        metadata.remote_dst.clear();
        metadata.skip_mitm = true;
        metadata
    } else {
        Metadata {
            network: Network::Tcp,
            inbound_type: InboundType::Inner,
            host,
            dst_ip,
            dst_port: target.port,
            skip_mitm: true,
            ..Metadata::default()
        }
    };
    (metadata, trace.cloned())
}

#[cfg(test)]
mod trace_correlation_tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use mahoro_common::conn_trace::{
        ConnectionTraceConfig, ConnectionTraceStore, FlowMetadataInit,
    };

    use super::MitmTraceCorrelations;

    #[test]
    fn concurrent_register_and_drop_keeps_active_count_exact() {
        let store = Arc::new(ConnectionTraceStore::new(ConnectionTraceConfig {
            enable: true,
            ..ConnectionTraceConfig::default()
        }));
        let table = Arc::new(MitmTraceCorrelations::default());
        assert!(!table.has_active());

        // Overlapping registrations: dropping conn 1 while conn 2 is active must keep has_active() == true.
        let g1 = store
            .begin_flow(|| FlowMetadataInit {
                id: "c1".to_owned(),
                network: "tcp".to_owned(),
                inbound_type: "HTTP".to_owned(),
                inbound_name: String::new(),
                source: None,
                host: "a.test".to_owned(),
                dst_ip: None,
                dst_port: 443,
            })
            .unwrap();
        let g2 = store
            .begin_flow(|| FlowMetadataInit {
                id: "c2".to_owned(),
                network: "tcp".to_owned(),
                inbound_type: "HTTP".to_owned(),
                inbound_name: String::new(),
                source: None,
                host: "b.test".to_owned(),
                dst_ip: None,
                dst_port: 443,
            })
            .unwrap();

        let reg1 = table.register(1, g1.trace());
        let reg2 = table.register(2, g2.trace());
        assert_eq!(table.active_count.load(Ordering::Acquire), 2);
        assert!(table.contains(1));
        assert!(table.contains(2));

        drop(reg1);
        assert_eq!(table.active_count.load(Ordering::Acquire), 1);
        assert!(table.has_active());
        assert!(!table.contains(1));
        assert!(table.contains(2));
        assert_eq!(table.get(2).unwrap().id(), "c2");

        // Concurrent multi-threaded register/drop storm while conn 2 remains registered.
        std::thread::scope(|scope| {
            for worker in 0..4u64 {
                let table = Arc::clone(&table);
                let trace = g2.trace();
                scope.spawn(move || {
                    for iter in 0..100u64 {
                        let cid = 1000 + worker * 1000 + iter;
                        let reg = table.register(cid, trace.clone());
                        assert!(table.has_active());
                        assert!(table.contains(cid));
                        drop(reg);
                        // Conn 2 is still alive throughout!
                        assert!(table.has_active());
                        assert!(table.contains(2));
                    }
                });
            }
        });

        assert_eq!(table.active_count.load(Ordering::Acquire), 1);
        assert!(table.contains(2));

        drop(reg2);
        assert_eq!(table.active_count.load(Ordering::Acquire), 0);
        assert!(!table.has_active());
        assert!(!table.contains(2));
    }
}
