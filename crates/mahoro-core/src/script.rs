//! Host bindings bridging `mahoro-script` to `CacheStore` (`$persistentStore`, ADR-009)
//! and `TunnelUpstreamDialer` (`$httpClient`, ADR-017 / ADR-018).

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

use mahoro_mitm::BoxFuture;
use mahoro_mitm::http::Method;
use mahoro_mitm::interceptor::Interceptor;
use mahoro_mitm::replay::{DEFAULT_REPLAY_MAX_BODY_SIZE, ReplayEngine, ReplayRequest};
use mahoro_mitm::upstream::{UpstreamTlsConfig, UpstreamTlsConnector};
pub use mahoro_script::interceptor::{
    HttpScriptSpec, ScriptInterceptor, ScriptKind, ScriptMetricsSnapshot,
};
pub use mahoro_script::scheduler::{
    CronSchedule, LifecycleEvent, ManualRunResult, ScheduledScriptSpec, ScriptScheduler,
};
pub use mahoro_script::{
    QuickJsRuntime, ScriptCompat, ScriptHostServices, ScriptHttpClient, ScriptHttpRequest,
    ScriptHttpResponse, ScriptRuntimeConfig, ScriptStore,
};

use crate::cache::{CacheStore, SCRIPT_STORE_TOTAL_SIZE_LIMIT};
use crate::config::{RawConfig, ValidatedScriptRule, ValidatedScriptSource};
use crate::mitm::{TunnelUpstreamDialer, build_upstream_tls_connector};
use crate::tunnel::Tunnel;

/// [`ScriptStore`] implementation persisted in [`CacheStore`]'s isolated `script_store` table.
#[derive(Clone, Debug)]
pub struct CacheScriptStore {
    cache: Arc<CacheStore>,
    total_limit: usize,
}

impl CacheScriptStore {
    /// Creates a store backed by `cache` using [`SCRIPT_STORE_TOTAL_SIZE_LIMIT`] (16 MiB).
    #[must_use]
    pub fn new(cache: Arc<CacheStore>) -> Self {
        Self {
            cache,
            total_limit: SCRIPT_STORE_TOTAL_SIZE_LIMIT,
        }
    }

    /// Creates a store with an explicit total table byte budget (useful for tests/custom caps).
    #[must_use]
    pub fn with_total_limit(cache: Arc<CacheStore>, total_limit: usize) -> Self {
        Self { cache, total_limit }
    }
}

impl ScriptStore for CacheScriptStore {
    fn read(&self, key: &str) -> Option<String> {
        self.cache.get_script_store(key).ok().flatten()
    }

    fn write(&self, key: &str, value: &str) -> bool {
        self.cache
            .set_script_store_with_limit(key, value, self.total_limit)
            .is_ok()
    }

    fn remove(&self, key: &str) -> bool {
        self.cache.delete_script_store(key).is_ok()
    }

    fn list(&self) -> Vec<(String, String)> {
        self.cache.list_script_store().unwrap_or_default()
    }
}

/// [`ScriptHttpClient`] routed through [`Tunnel`] with `skip_mitm = true` (preventing
/// recursive script → MITM → script loops), strict upstream TLS verification by default,
/// browser ClientHello fingerprinting (ADR-018), and optional named `policy` override.
#[derive(Clone, Debug)]
pub struct TunnelScriptHttpClient {
    tunnel: Weak<Tunnel>,
    strict_tls: Arc<UpstreamTlsConnector>,
    insecure_tls: Arc<UpstreamTlsConnector>,
    max_response_bytes: usize,
}

impl TunnelScriptHttpClient {
    /// Builds a [`TunnelScriptHttpClient`] inheriting `raw`'s trust roots and fingerprint policy.
    pub fn from_config(raw: &RawConfig, tunnel: &Arc<Tunnel>) -> Result<Self, String> {
        let strict_tls =
            Arc::new(build_upstream_tls_connector(raw).map_err(|error| error.to_string())?);
        let client_fingerprint = (!raw.mitm.client_fingerprint.trim().is_empty())
            .then(|| raw.mitm.client_fingerprint.clone());
        let global_client_fingerprint = (!raw.global_client_fingerprint.trim().is_empty())
            .then(|| raw.global_client_fingerprint.clone());
        let insecure_tls = Arc::new(
            UpstreamTlsConnector::new(
                UpstreamTlsConfig {
                    skip_cert_verify: true,
                    client_fingerprint,
                    global_client_fingerprint,
                    custom_ca_pems: raw.tls.custom_certificates.clone(),
                    ..UpstreamTlsConfig::default()
                }
                .with_h2(raw.mitm.h2),
            )
            .map_err(|error| error.to_string())?,
        );
        Ok(Self {
            tunnel: Arc::downgrade(tunnel),
            strict_tls,
            insecure_tls,
            max_response_bytes: DEFAULT_REPLAY_MAX_BODY_SIZE,
        })
    }

    /// Overrides the maximum response body size buffered for `$httpClient` calls.
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes.max(1);
        self
    }
}

impl ScriptHttpClient for TunnelScriptHttpClient {
    fn fetch<'a>(
        &'a self,
        req: ScriptHttpRequest,
    ) -> BoxFuture<'a, Result<ScriptHttpResponse, String>> {
        let tunnel_weak = self.tunnel.clone();
        let tls = if req.insecure {
            Arc::clone(&self.insecure_tls)
        } else {
            Arc::clone(&self.strict_tls)
        };
        let max_response_bytes = self.max_response_bytes;

        Box::pin(async move {
            let tunnel = tunnel_weak
                .upgrade()
                .ok_or_else(|| "tunnel has retired".to_owned())?;
            if let Some(policy) = req
                .policy
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !tunnel.proxies_snapshot().contains_key(policy)
            {
                return Err(format!("unknown proxy policy {policy:?}"));
            }

            let method = Method::from_bytes(req.method.trim().to_ascii_uppercase().as_bytes())
                .map_err(|error| format!("invalid HTTP method {:?}: {error}", req.method))?;

            let mut replay_req = ReplayRequest::standalone(method, req.url);
            replay_req.headers = req.headers;
            replay_req.body = req.body;
            replay_req.timeout = req.timeout;
            replay_req.max_response_bytes = max_response_bytes;
            replay_req.follow_redirects = true;
            replay_req.skip_rewrites = true;

            let dialer = Arc::new(TunnelUpstreamDialer::with_proxy(
                Arc::downgrade(&tunnel),
                req.policy,
            ));
            let resp = ReplayEngine::new(dialer, tls, None, None)
                .execute(replay_req)
                .await
                .map_err(|error| error.to_string())?;

            let mut headers = BTreeMap::new();
            for (k, v) in resp.headers {
                headers
                    .entry(k)
                    .and_modify(|existing: &mut String| {
                        existing.push_str(", ");
                        existing.push_str(&v);
                    })
                    .or_insert(v);
            }

            Ok(ScriptHttpResponse {
                status: resp.status,
                headers,
                body: resp.body,
            })
        })
    }
}

/// Resolved script ready for compilation into [`ScriptManager`].
#[derive(Clone, Debug)]
pub struct ResolvedScript {
    pub rule: ValidatedScriptRule,
    pub source_label: String,
    pub module: Option<String>,
    pub code: String,
}

impl ResolvedScript {
    /// Converts locally-ready [`ValidatedScriptRule`] entries into [`ResolvedScript`]s.
    ///
    /// Remote rules without fetched source are skipped with a warning callback so
    /// M4.5's remote loader can supply fetched bodies via [`ResolvedScript`] directly.
    #[must_use]
    pub fn from_local_validated(rules: &[ValidatedScriptRule]) -> Vec<Self> {
        rules
            .iter()
            .filter_map(|rule| match &rule.source {
                ValidatedScriptSource::Ready { source_label, code } => Some(Self {
                    rule: rule.clone(),
                    source_label: source_label.clone(),
                    module: None,
                    code: code.clone(),
                }),
                ValidatedScriptSource::Remote { .. } => None,
            })
            .collect()
    }
}

/// Unified runtime owner for HTTP [`ScriptInterceptor`], cron/event [`ScriptScheduler`],
/// and persistent [`CacheScriptStore`] attached to a live [`Tunnel`].
#[derive(Debug)]
pub struct ScriptManager {
    interceptor: Option<Arc<ScriptInterceptor>>,
    scheduler: Arc<ScriptScheduler>,
    store: Option<Arc<CacheScriptStore>>,
}

impl ScriptManager {
    /// Compiles `scripts` against a sandboxed [`QuickJsRuntime`] backed by `cache`
    /// (`$persistentStore`) and `tunnel` (`$httpClient` with `skip_mitm = true`).
    pub fn new(
        raw: &RawConfig,
        tunnel: &Arc<Tunnel>,
        cache: Option<Arc<CacheStore>>,
        scripts: Vec<ResolvedScript>,
    ) -> Result<Self, String> {
        let store = cache.map(|c| Arc::new(CacheScriptStore::new(c)));
        let http_client = Arc::new(TunnelScriptHttpClient::from_config(raw, tunnel)?);
        let services = ScriptHostServices {
            store: store
                .as_ref()
                .map(|s| Arc::clone(s) as Arc<dyn ScriptStore>),
            http_client: Some(http_client),
            on_notification: None,
            on_console: None,
        };
        let runtime = Arc::new(QuickJsRuntime::new(
            ScriptRuntimeConfig::default(),
            services,
        ));

        let mut http_specs = Vec::new();
        let mut sched_specs = Vec::new();
        for item in scripts {
            match item.rule.kind {
                ScriptKind::HttpRequest | ScriptKind::HttpResponse => {
                    http_specs.push(HttpScriptSpec {
                        name: item.rule.name,
                        kind: item.rule.kind,
                        source_label: item.source_label,
                        module: item.module,
                        enabled: item.rule.enabled,
                        url_pattern: item.rule.url_pattern,
                        code: item.code,
                        compat: item.rule.compat,
                        argument: item.rule.argument,
                        timeout: item.rule.timeout,
                        requires_body: item.rule.requires_body,
                        max_size: item.rule.max_size,
                        binary_body_mode: item.rule.binary_body_mode,
                    });
                }
                ScriptKind::Cron => {
                    sched_specs.push(ScheduledScriptSpec {
                        name: item.rule.name,
                        kind: ScriptKind::Cron,
                        source_label: item.source_label,
                        module: item.module,
                        enabled: item.rule.enabled,
                        cron: item.rule.cron_expr,
                        event: None,
                        code: item.code,
                        compat: item.rule.compat,
                        argument: item.rule.argument,
                        timeout: item.rule.timeout,
                    });
                }
                ScriptKind::Event => {
                    let event = item
                        .rule
                        .event_name
                        .as_deref()
                        .map(LifecycleEvent::parse)
                        .transpose()?;
                    sched_specs.push(ScheduledScriptSpec {
                        name: item.rule.name,
                        kind: ScriptKind::Event,
                        source_label: item.source_label,
                        module: item.module,
                        enabled: item.rule.enabled,
                        cron: None,
                        event,
                        code: item.code,
                        compat: item.rule.compat,
                        argument: item.rule.argument,
                        timeout: item.rule.timeout,
                    });
                }
            }
        }

        let interceptor = if http_specs.is_empty() {
            None
        } else {
            Some(Arc::new(
                ScriptInterceptor::new(
                    Arc::clone(&runtime) as Arc<dyn mahoro_script::ScriptRuntime>,
                    http_specs,
                )
                .map_err(|e| format!("scripts: {e}"))?,
            ))
        };
        let scheduler = Arc::new(
            ScriptScheduler::new(
                runtime as Arc<dyn mahoro_script::ScriptRuntime>,
                sched_specs,
            )
            .map_err(|e| format!("scripts: {e}"))?,
        );

        Ok(Self {
            interceptor,
            scheduler,
            store,
        })
    }

    /// Returns the HTTP [`ScriptInterceptor`] as a trait object when any HTTP scripts exist.
    #[must_use]
    pub fn interceptor(&self) -> Option<Arc<dyn Interceptor>> {
        self.interceptor
            .as_ref()
            .map(|i| Arc::clone(i) as Arc<dyn Interceptor>)
    }

    /// Returns the persistent `$persistentStore` handle if `CacheStore` was supplied.
    #[must_use]
    pub fn store(&self) -> Option<Arc<CacheScriptStore>> {
        self.store.clone()
    }

    /// Starts background cron tasks on the active Tokio runtime.
    pub fn start(&self) {
        self.scheduler.start();
    }

    /// Cancels all background cron tasks immediately.
    pub fn shutdown(&self) {
        self.scheduler.shutdown();
    }

    /// Dispatches all enabled lifecycle `event` scripts matching `event`.
    pub async fn trigger_event(&self, event: LifecycleEvent) -> usize {
        self.scheduler.trigger_event(event).await
    }

    /// Runs a named `cron` or `event` script immediately on demand.
    pub async fn run_script_now(&self, name: &str) -> Option<ManualRunResult> {
        self.scheduler.run_script_now(name).await
    }

    /// Returns telemetry snapshots for all HTTP, cron, and event scripts.
    #[must_use]
    pub fn summaries(&self) -> Vec<ScriptMetricsSnapshot> {
        let mut out = self
            .interceptor
            .as_ref()
            .map_or_else(Vec::new, |i| i.summaries());
        out.extend(self.scheduler.summaries());
        out
    }

    /// Toggles enabled state for any HTTP, cron, or event script matching `name`.
    pub fn set_enabled(&self, name: &str, enabled: bool) -> Option<ScriptMetricsSnapshot> {
        if let Some(ref http) = self.interceptor
            && let Some(snap) = http.set_enabled(name, enabled)
        {
            return Some(snap);
        }
        self.scheduler.set_enabled(name, enabled)
    }
}
