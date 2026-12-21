//! Pre-dial TLS MITM Interception runtime and [`Tunnel`]-backed upstream dialer (ADR-017, ADR-018).

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Weak};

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
    Interceptor, InterceptorChain, NoopInterceptor, RequestContext, current_request_url,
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
        let http_engine = Arc::new(HttpEngine::new(
            dialer,
            Arc::new(upstream_tls),
            Arc::clone(&interceptor),
        ));
        let pinning = Arc::new(PinningTracker::new(pinning_config));
        let auto_bypass_on_pinning = pinning.auto_bypass_enabled();
        let log_tunnel = Arc::downgrade(tunnel);
        let engine_interceptor: Arc<dyn Interceptor> = Arc::new(
            PinningInterceptor::new(interceptor, Arc::clone(&pinning)).with_callback(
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
            quic_downgrade: raw.mitm.quic_downgrade,
            auto_bypass_on_pinning,
        })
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
        let http_engine = Arc::new(HttpEngine::new(dialer, Arc::new(upstream_tls), interceptor));
        Ok(Self::with_shared_engine(
            matcher,
            http_engine,
            max_body_size,
        ))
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
            max_body_size,
        }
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

fn http_dialer(raw: &RawConfig, tunnel: &Arc<Tunnel>) -> Result<Arc<dyn UpstreamDialer>, MitmError> {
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
        if inbound
            .and_then(RoutingContext::downcast_ref::<Metadata>)
            .is_some_and(|metadata| !metadata.special_proxy.is_empty())
        {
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
    let stream = tunnel
        .dial_mitm_upstream_via(target_to_metadata(target), matched)
        .await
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

fn target_to_metadata(target: &UpstreamTarget) -> Metadata {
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
    if let Some(orig) = target
        .routing_context
        .as_ref()
        .and_then(|ctx| ctx.downcast_ref::<Metadata>())
    {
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
    }
}
