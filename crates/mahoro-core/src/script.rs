//! Host bindings bridging `mahoro-script` to `CacheStore` (`$persistentStore`, ADR-009)
//! and `TunnelUpstreamDialer` (`$httpClient`, ADR-017 / ADR-018).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, RwLock, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use mahoro_mitm::BoxFuture;
use mahoro_mitm::http::Method;
use mahoro_mitm::interceptor::Interceptor;
use mahoro_mitm::replay::{DEFAULT_REPLAY_MAX_BODY_SIZE, ReplayEngine, ReplayRequest};
use mahoro_mitm::upstream::{UpstreamTlsConfig, UpstreamTlsConnector, checked_client_fingerprint};
pub use mahoro_script::interceptor::{
    HttpScriptSpec, ScriptInterceptor, ScriptKind, ScriptMetricsSnapshot,
};
pub use mahoro_script::module::{CompiledModule, ModuleFormat, ModuleWarning, compile_module};
pub use mahoro_script::scheduler::{
    CronSchedule, LifecycleEvent, ManualRunResult, ScheduledScriptSpec, ScriptScheduler,
};
pub use mahoro_script::{
    QuickJsRuntime, ScriptCompat, ScriptHostServices, ScriptHttpClient, ScriptHttpRequest,
    ScriptHttpResponse, ScriptRuntimeConfig, ScriptStore,
};
use serde::Serialize;

use crate::cache::{CacheStore, SCRIPT_STORE_TOTAL_SIZE_LIMIT};
use crate::config::{
    RawConfig, RawMapLocalRule, RawRewriteRule, ValidatedModule, ValidatedModuleSource,
    ValidatedScriptRule, ValidatedScriptSource, compiled_module_to_raw_map_locals,
    compiled_module_to_raw_rewrites, compiled_module_to_raw_scripts, validate_scripts,
};
use crate::mitm::{TunnelUpstreamDialer, build_upstream_tls_connector};
use crate::resource::http::MitmAssetLoader;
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
    scheduler: Option<Box<ScriptScheduler>>,
    store: Option<Arc<CacheScriptStore>>,
}

struct ObservedRuntime {
    inner: QuickJsRuntime,
    stats: Arc<crate::stats::ConnectionManager>,
}

impl mahoro_script::ScriptRuntime for ObservedRuntime {
    fn execute<'a>(
        &'a self,
        invocation: mahoro_script::ScriptInvocation,
    ) -> BoxFuture<'a, Result<mahoro_script::ScriptExecutionOutput, mahoro_script::ScriptError>>
    {
        let task = self.inner.execute(invocation);
        let Some(book) = self.stats.logbook() else {
            return task;
        };
        Box::pin(async move {
            use crate::cache::logbook::Kind;
            let result = task.await;
            book.outcome(result.is_ok(), Kind::ScriptFailed, Kind::ScriptRecovered);
            result
        })
    }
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
        // The controller exposes the persistent store even without scripts.
        if scripts.is_empty() {
            checked_client_fingerprint(
                Some(&raw.mitm.client_fingerprint),
                Some(&raw.global_client_fingerprint),
            )
            .map_err(|error| error.to_string())?;
            return Ok(Self {
                store,
                interceptor: None,
                scheduler: None,
            });
        }
        let http_client = Arc::new(TunnelScriptHttpClient::from_config(raw, tunnel)?);
        let services = ScriptHostServices {
            store: store
                .as_ref()
                .map(|s| Arc::clone(s) as Arc<dyn ScriptStore>),
            http_client: Some(http_client),
            on_notification: None,
            on_console: None,
        };
        let runtime = Arc::new(ObservedRuntime {
            inner: QuickJsRuntime::new(ScriptRuntimeConfig::default(), services),
            stats: tunnel.stats().clone(),
        });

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
        let scheduler = if sched_specs.is_empty() {
            None
        } else {
            Some(Box::new(
                ScriptScheduler::new(runtime, sched_specs).map_err(|e| format!("scripts: {e}"))?,
            ))
        };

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

    /// Whether this manager has any cron or lifecycle scripts.
    #[must_use]
    pub fn has_scheduled_scripts(&self) -> bool {
        self.scheduler.is_some()
    }

    /// Starts background cron tasks on the active Tokio runtime.
    pub fn start(&self) {
        if let Some(scheduler) = &self.scheduler {
            scheduler.start();
        }
    }

    /// Cancels all background cron tasks immediately.
    pub fn shutdown(&self) {
        if let Some(scheduler) = &self.scheduler {
            scheduler.shutdown();
        }
    }

    /// Dispatches all enabled lifecycle `event` scripts matching `event`.
    pub async fn trigger_event(&self, event: LifecycleEvent) -> usize {
        match &self.scheduler {
            Some(scheduler) => scheduler.trigger_event(event).await,
            None => 0,
        }
    }

    /// Runs a named `cron` or `event` script immediately on demand.
    pub async fn run_script_now(&self, name: &str) -> Option<ManualRunResult> {
        self.scheduler.as_ref()?.run_script_now(name).await
    }

    /// Returns telemetry snapshots for all HTTP, cron, and event scripts.
    #[must_use]
    pub fn summaries(&self) -> Vec<ScriptMetricsSnapshot> {
        let mut out = self
            .interceptor
            .as_ref()
            .map_or_else(Vec::new, |i| i.summaries());
        if let Some(scheduler) = &self.scheduler {
            out.extend(scheduler.summaries());
        }
        out
    }

    /// Toggles enabled state for any HTTP, cron, or event script matching `name`.
    pub fn set_enabled(&self, name: &str, enabled: bool) -> Option<ScriptMetricsSnapshot> {
        if let Some(ref http) = self.interceptor
            && let Some(snap) = http.set_enabled(name, enabled)
        {
            return Some(snap);
        }
        self.scheduler.as_ref()?.set_enabled(name, enabled)
    }

    /// Toggles enabled state for every script contributed by `module`.
    pub fn set_enabled_by_module(&self, module: &str, enabled: bool) {
        for snap in self.summaries() {
            if snap.module.as_deref() == Some(module) {
                let _ = self.set_enabled(&snap.name, enabled);
            }
        }
    }
}

/// Maximum size for a remotely fetched module or script file (8 MiB).
const MAX_REMOTE_MITM_ASSET_BYTES: u64 = 8 * 1024 * 1024;

/// 一次装配内，配置脚本、模块和模块内的脚本共用同一下载策略。
#[derive(Clone, Copy)]
pub enum MitmAssetPolicy<'a> {
    /// 冷启动只下载缺失或校验失败的资源，所有下载共用宿主给出的截止时间。
    PreferCache { deadline: tokio::time::Instant },
    /// 联网校验；网络失败时只允许使用来源和内容可验证的缓存。
    Revalidate,
    /// 指定 URL 必须重新下载，不发送条件请求，也不把旧文件当作刷新成功。
    Refresh(&'a str),
}

/// Live status snapshot for one configured third-party module (used by `GET /mitm/modules`).
#[derive(Clone, Debug, Serialize)]
pub struct ModuleSummary {
    pub name: String,
    pub format: Option<String>,
    pub source: String,
    pub enabled: bool,
    pub sha256: Option<String>,
    pub last_updated: i64,
    pub mitm_hostnames: usize,
    pub rewrites: usize,
    pub map_locals: usize,
    pub scripts: usize,
    pub rules: usize,
    pub warnings: Vec<ModuleWarning>,
}

/// Thread-safe registry of loaded third-party modules attached to [`Tunnel`].
#[derive(Debug, Default)]
pub struct ModuleRegistry {
    entries: RwLock<Vec<ModuleSummary>>,
}

impl ModuleRegistry {
    /// Creates a registry populated with `entries`.
    #[must_use]
    pub fn new(entries: Vec<ModuleSummary>) -> Self {
        Self {
            entries: RwLock::new(entries),
        }
    }

    /// Returns a cloned snapshot of all registered modules.
    #[must_use]
    pub fn summaries(&self) -> Vec<ModuleSummary> {
        self.entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Updates a module entry by name (returning `true` if found).
    pub fn replace_entry(&self, updated: ModuleSummary) -> bool {
        let mut guard = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = guard.iter_mut().find(|m| m.name == updated.name) {
            *slot = updated;
            return true;
        }
        false
    }

    /// Toggles the enabled flag of the registered module named `name`.
    pub fn set_enabled(&self, name: &str, enabled: bool) -> Option<ModuleSummary> {
        let mut guard = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = guard.iter_mut().find(|m| m.name == name)?;
        slot.enabled = enabled;
        Some(slot.clone())
    }
}

/// Deterministically merged MITM hostnames, rules, scripts, and module summaries
/// produced on live startup or `PUT /configs` hot-reload.
#[derive(Debug)]
pub struct ResolvedMitmBundle {
    pub mitm_hostnames: Vec<String>,
    pub http_engine_hostnames: Vec<String>,
    pub has_module_http_engine_hosts: bool,
    pub rewrites: Vec<RawRewriteRule>,
    pub map_locals: Vec<RawMapLocalRule>,
    pub scripts: Vec<ResolvedScript>,
    pub rules: Vec<String>,
    pub hosts: BTreeMap<String, String>,
    pub module_registry: Arc<ModuleRegistry>,
}

/// Resolves enabled local and remote modules and scripts during live startup/reload.
///
/// Remote modules and remote `script-path` URLs are fetched through Mahoro's provider
/// HTTP client into `home/modules/` and `home/scripts/` with
/// ETag caching, atomic file replacement, and mandatory `sha256` verification when pinned.
pub async fn resolve_modules_and_scripts(
    home: &Path,
    raw: &RawConfig,
    validated_modules: &[ValidatedModule],
    validated_scripts: &[ValidatedScriptRule],
    tunnel: &Arc<Tunnel>,
    cache: Option<&Arc<CacheStore>>,
    policy: MitmAssetPolicy<'_>,
) -> Result<ResolvedMitmBundle, String> {
    let assets = MitmAssetLoader {
        tunnel,
        raw,
        cache,
        policy,
    };
    let mut mitm_insert: Vec<String> = Vec::new();
    let mut mitm_append: Vec<String> = Vec::new();
    let mut http_engine_hosts: Vec<String> = raw.http_engine.hostname.clone();
    let mut has_module_http_engine_hosts = false;
    let mut rewrites: Vec<RawRewriteRule> = raw.rewrite.clone();
    let mut map_locals: Vec<RawMapLocalRule> = raw.map_local.clone();
    let mut module_rules: Vec<String> = Vec::new();
    let mut module_hosts: BTreeMap<String, String> = BTreeMap::new();
    let mut module_summaries: Vec<ModuleSummary> = Vec::with_capacity(validated_modules.len());

    // First resolve native scripts (including any remote `script-path` URLs), deduplicating
    // identical `(url, sha256)` fetches across modules that reuse one script across many URLs.
    let mut fetched_scripts: std::collections::HashMap<(String, Option<String>), String> =
        std::collections::HashMap::new();
    let mut resolved_scripts: Vec<ResolvedScript> = Vec::new();
    for rule in validated_scripts {
        let resolved =
            resolve_single_script(home, &assets, rule, None, &mut fetched_scripts).await?;
        resolved_scripts.push(resolved);
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));

    // Next resolve each configured module in deterministic config order.
    for module in validated_modules {
        if !module.enabled {
            let source_str = match &module.source {
                ValidatedModuleSource::Local { path, .. } => path.display().to_string(),
                ValidatedModuleSource::Remote { url, .. } => url.clone(),
            };
            module_summaries.push(ModuleSummary {
                name: module.name.clone(),
                format: None,
                source: source_str,
                enabled: false,
                sha256: None,
                last_updated: now_unix,
                mitm_hostnames: 0,
                rewrites: 0,
                map_locals: 0,
                scripts: 0,
                rules: 0,
                warnings: Vec::new(),
            });
            continue;
        }

        let (compiled, source_label, sha256) = match &module.source {
            ValidatedModuleSource::Local {
                path,
                compiled,
                sha256,
            } => (
                (**compiled).clone(),
                path.display().to_string(),
                sha256.clone(),
            ),
            ValidatedModuleSource::Remote {
                url,
                format,
                sha256,
            } => {
                let ext = format.map_or_else(
                    || infer_module_ext(url),
                    |f| match f {
                        ModuleFormat::Sgmodule => "sgmodule",
                        ModuleFormat::LoonPlugin => "plugin",
                        ModuleFormat::StashOverride => "stoverride",
                    },
                );
                let cache_path = home
                    .join("modules")
                    .join(format!("{}.{ext}", sanitize_cache_stem(&module.name)));
                let (bytes, actual_sha) = assets
                    .fetch(
                        url,
                        &cache_path,
                        sha256.as_deref(),
                        MAX_REMOTE_MITM_ASSET_BYTES,
                    )
                    .await
                    .map_err(|e| format!("module {:?}: {e}", module.name))?;
                let content = String::from_utf8(bytes).map_err(|e| {
                    format!(
                        "module {:?}: remote payload is not valid UTF-8: {e}",
                        module.name
                    )
                })?;
                let compiled = compile_module(
                    &module.name,
                    Some(url.as_str()),
                    &content,
                    *format,
                    &module.arguments,
                )
                .map_err(|e| format!("module {:?}: {e}", module.name))?;
                (compiled, url.clone(), actual_sha)
            }
        };

        mitm_insert.extend(compiled.mitm_hostname_insert.iter().cloned());
        mitm_append.extend(compiled.mitm_hostnames.iter().cloned());
        if !compiled.force_http_engine_hosts.is_empty() {
            has_module_http_engine_hosts = true;
            http_engine_hosts.extend(compiled.force_http_engine_hosts.iter().cloned());
        }

        let mod_rewrites = compiled_module_to_raw_rewrites(&compiled);
        let mod_map_locals = compiled_module_to_raw_map_locals(&compiled);
        let mod_raw_scripts = compiled_module_to_raw_scripts(&compiled);
        let validated_mod_scripts = validate_scripts(&mod_raw_scripts, Some(home))
            .map_err(|e| format!("module {:?}: {e}", module.name))?;

        let mut mod_script_count = 0usize;
        for rule in &validated_mod_scripts {
            let resolved = resolve_single_script(
                home,
                &assets,
                rule,
                Some(&module.name),
                &mut fetched_scripts,
            )
            .await?;
            resolved_scripts.push(resolved);
            mod_script_count += 1;
        }

        let rw_count = mod_rewrites.len();
        let ml_count = mod_map_locals.len();
        let rule_count = compiled.rules.len();
        let host_count = compiled.mitm_hostname_insert.len() + compiled.mitm_hostnames.len();

        rewrites.extend(mod_rewrites);
        map_locals.extend(mod_map_locals);
        module_rules.extend(compiled.rules.iter().cloned());
        module_hosts.extend(compiled.hosts.iter().map(|(k, v)| (k.clone(), v.clone())));

        module_summaries.push(ModuleSummary {
            name: module.name.clone(),
            format: Some(compiled.format.as_str().to_owned()),
            source: source_label,
            enabled: true,
            sha256: Some(sha256),
            last_updated: now_unix,
            mitm_hostnames: host_count,
            rewrites: rw_count,
            map_locals: ml_count,
            scripts: mod_script_count,
            rules: rule_count,
            warnings: compiled.warnings,
        });
    }

    let mut mitm_hostnames =
        Vec::with_capacity(mitm_insert.len() + raw.mitm.hostname.len() + mitm_append.len());
    mitm_hostnames.extend(mitm_insert);
    mitm_hostnames.extend(raw.mitm.hostname.iter().cloned());
    mitm_hostnames.extend(mitm_append);

    Ok(ResolvedMitmBundle {
        mitm_hostnames,
        http_engine_hostnames: http_engine_hosts,
        has_module_http_engine_hosts,
        rewrites,
        map_locals,
        scripts: resolved_scripts,
        rules: module_rules,
        hosts: module_hosts,
        module_registry: Arc::new(ModuleRegistry::new(module_summaries)),
    })
}

async fn resolve_single_script(
    home: &Path,
    assets: &MitmAssetLoader<'_>,
    rule: &ValidatedScriptRule,
    module: Option<&str>,
    fetched_scripts: &mut std::collections::HashMap<(String, Option<String>), String>,
) -> Result<ResolvedScript, String> {
    match &rule.source {
        ValidatedScriptSource::Ready { source_label, code } => Ok(ResolvedScript {
            rule: rule.clone(),
            source_label: source_label.clone(),
            module: module.map(str::to_owned),
            code: code.clone(),
        }),
        ValidatedScriptSource::Remote { url, sha256 } => {
            let dedup_key = (url.clone(), sha256.clone());
            if let Some(cached_code) = fetched_scripts.get(&dedup_key) {
                return Ok(ResolvedScript {
                    rule: rule.clone(),
                    source_label: url.clone(),
                    module: module.map(str::to_owned),
                    code: cached_code.clone(),
                });
            }
            let cache_path = home
                .join("scripts")
                .join(format!("{}.js", sanitize_cache_stem(&rule.name)));
            let (bytes, _) = assets
                .fetch(
                    url,
                    &cache_path,
                    sha256.as_deref(),
                    MAX_REMOTE_MITM_ASSET_BYTES,
                )
                .await
                .map_err(|e| format!("script {:?}: {e}", rule.name))?;
            let code = String::from_utf8(bytes).map_err(|e| {
                format!(
                    "script {:?}: remote payload is not valid UTF-8: {e}",
                    rule.name
                )
            })?;
            fetched_scripts.insert(dedup_key, code.clone());
            Ok(ResolvedScript {
                rule: rule.clone(),
                source_label: url.clone(),
                module: module.map(str::to_owned),
                code,
            })
        }
    }
}

fn fnv1a_48_hex(input: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{:012x}", hash & 0xffff_ffff_ffff)
}

fn sanitize_cache_stem(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if name.is_ascii() && !trimmed.is_empty() {
        trimmed.to_owned()
    } else {
        let suffix = fnv1a_48_hex(name);
        if trimmed.is_empty() {
            format!("item_{suffix}")
        } else {
            format!("{trimmed}_{suffix}")
        }
    }
}

fn infer_module_ext(url: &str) -> &'static str {
    let clean = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .to_ascii_lowercase();
    if clean.ends_with(".srmodule") {
        "srmodule"
    } else if clean.ends_with(".module") {
        "module"
    } else if clean.ends_with(".plugin") || clean.ends_with(".lpx") {
        "plugin"
    } else if clean.ends_with(".stoverride") || clean.ends_with(".yaml") || clean.ends_with(".yml")
    {
        "stoverride"
    } else {
        "sgmodule"
    }
}
