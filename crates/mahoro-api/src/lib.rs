//! mihomo-compatible External Controller.

mod configs;
mod diagnostics;
mod dns;
mod doh;
mod ledger;
mod logbook;
mod logging;
#[cfg(feature = "mitm")]
mod mitm;
mod observable;
mod pressure;
mod proxies;
mod proxy_providers;
mod rule_providers;
mod streams;
mod traces;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequest, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, patch, post};
use axum::{Json, Router};
use mahoro_common::constant::LogLevel;
use mahoro_core::cache::{CacheError, CacheStore, STORAGE_KEY_SIZE_LIMIT, STORAGE_SIZE_LIMIT};
use mahoro_core::config::{RawConfig, RawCors, RawTuicServer, RawTun, tun_inet4_address};
use mahoro_core::tunnel::Tunnel;
use mahoro_outbound::adapter::BoxFuture;
use serde::de::{DeserializeOwned, IgnoredAny};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore, mpsc};
use tower_http::services::ServeDir;

pub use configs::{ConfigChange, ConfigPatch, TuicServerPatch};
pub use logging::print_log;
use observable::Observable;

/// The config and tunnel currently serving new inbound connections.
#[derive(Clone)]
pub struct RunningConfig {
    pub raw: Arc<RawConfig>,
    pub tunnel: Arc<Tunnel>,
}

/// `/configs` 的入站端口；宿主可保留配置而暂不监听，未开放的端口为零。
#[derive(Clone, Copy, Debug, Default)]
pub struct ListenerPorts {
    pub http: isize,
    pub socks: isize,
    pub mixed: isize,
    pub redir: isize,
    pub tproxy: isize,
}

impl From<&RawConfig> for ListenerPorts {
    fn from(raw: &RawConfig) -> Self {
        Self {
            http: raw.port,
            socks: raw.socks_port,
            mixed: raw.mixed_port,
            redir: raw.redir_port,
            tproxy: raw.tproxy_port,
        }
    }
}

/// The configuration and addresses installed for the running TUN listener.
pub struct RunningTunConfig {
    pub raw: RawTun,
    pub device: String,
    pub inet4_address: String,
}

impl RunningTunConfig {
    fn controller_json(&self) -> Value {
        self.raw
            .controller_json(&self.inet4_address, Some(&self.device))
    }
}

/// Applies controller configuration changes to the running daemon.
pub trait ConfigRuntime: Send + Sync {
    fn current(&self) -> RunningConfig;
    fn apply(&self, change: ConfigChange) -> BoxFuture<'_, Result<(), String>>;
    /// 从同一代次读取配置和实际端口，避免热切换时拼出不存在的监听组合。
    fn listener_snapshot(&self) -> (Arc<RawConfig>, ListenerPorts) {
        let raw = self.current().raw;
        let ports = ListenerPorts::from(raw.as_ref());
        (raw, ports)
    }
    fn shadowsocks_listener_config(&self) -> BoxFuture<'_, String> {
        Box::pin(async { self.current().raw.ss_config.clone() })
    }
    fn vmess_listener_config(&self) -> BoxFuture<'_, String> {
        Box::pin(async { self.current().raw.vmess_config.clone() })
    }
    fn tuic_listener_config(&self) -> BoxFuture<'_, Option<RawTuicServer>> {
        Box::pin(async { None })
    }
    /// The interface of the running TUN listener, if one runs.
    fn tun_device(&self) -> BoxFuture<'_, Option<String>> {
        Box::pin(async { None })
    }
    /// The controller view of the configuration installed on the running TUN interface.
    fn tun_listener_config(&self) -> BoxFuture<'_, Option<RunningTunConfig>> {
        Box::pin(async {
            let device = self.tun_device().await?;
            let cfg = self.current().raw;
            Some(RunningTunConfig {
                raw: cfg.tun.clone(),
                device,
                inet4_address: tun_inet4_address(&cfg.dns.fake_ip_range),
            })
        })
    }
    fn update_ui(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err("External UI updating is unavailable".to_owned()) })
    }
    fn update_geodata(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err("Geo database updating is unavailable".to_owned()) })
    }
    fn upgrade_core(
        &self,
        _executable: PathBuf,
        _channel: String,
        _force: bool,
    ) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err("Core updating is unavailable".to_owned()) })
    }

    /// Toggles or refreshes a named third-party MITM module (`PATCH`/`PUT /mitm/modules/{name}`).
    #[cfg(feature = "mitm-script")]
    fn update_module(
        &self,
        name: String,
        enabled: Option<bool>,
        _refresh: bool,
    ) -> BoxFuture<'_, Result<mahoro_core::script::ModuleSummary, (u16, String)>> {
        let running = self.current();
        Box::pin(async move {
            let Some(registry) = running.tunnel.module_registry() else {
                return Err((404, format!("module {name:?} not found")));
            };
            if let Some(en) = enabled {
                let Some(summary) = registry.set_enabled(&name, en) else {
                    return Err((404, format!("module {name:?} not found")));
                };
                if let Some(mgr) = running.tunnel.script_manager() {
                    mgr.set_enabled_by_module(&name, en);
                }
                if let Some(rules) = running.tunnel.mitm_rules() {
                    let _ = rules.set_enabled_by_tag(&name, en);
                }
                return Ok(summary);
            }
            registry
                .summaries()
                .into_iter()
                .find(|m| m.name == name)
                .ok_or_else(|| (404, format!("module {name:?} not found")))
        })
    }
}

#[derive(Clone)]
pub struct Controller {
    runtime: Arc<dyn ConfigRuntime>,
    logs: Arc<Observable<LogEvent>>,
    storage: Arc<StorageLimits>,
    local_socket: bool,
    trace_auth_configured: bool,
    embed_mode: bool,
    restart: Option<Arc<Restart>>,
}

struct StorageLimits {
    requests: Semaphore,
    workers: Arc<Semaphore>,
}

struct Restart {
    sender: mpsc::Sender<PathBuf>,
    pending: Mutex<bool>,
}

impl Restart {
    fn schedule(&self, executable: PathBuf, pending: &mut bool) -> Result<(), ApiError> {
        self.sender.try_send(executable).map_err(|_| {
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "restart is unavailable")
        })?;
        *pending = true;
        Ok(())
    }
}

struct LogEvent {
    level: LogLevel,
    message: String,
}

impl Controller {
    pub fn new(runtime: Arc<dyn ConfigRuntime>) -> Self {
        mahoro_common::local_time::initialize();
        Self {
            runtime,
            logs: Arc::new(Observable::new(1024)),
            storage: Arc::new(StorageLimits {
                requests: Semaphore::new(64),
                workers: Arc::new(Semaphore::new(8)),
            }),
            local_socket: false,
            trace_auth_configured: false,
            embed_mode: cfg!(any(
                feature = "embed",
                all(target_os = "android", feature = "android-cmfa")
            )),
            restart: None,
        }
    }

    /// Enables the standalone daemon's restart route.
    pub fn with_restart(mut self, restart: mpsc::Sender<PathBuf>) -> Self {
        self.restart = Some(Arc::new(Restart {
            sender: restart,
            pending: Mutex::new(false),
        }));
        self
    }

    /// Overrides the platform default for the embedded controller route set.
    pub fn with_embed_mode(mut self, enabled: bool) -> Self {
        self.embed_mode = enabled;
        self
    }

    pub fn log(&self, level: LogLevel, message: impl Into<String>) {
        self.log_formatted(level, "{}", message.into());
    }

    fn log_formatted(&self, level: LogLevel, template: &'static str, message: String) {
        #[cfg(feature = "embed")]
        mahoro_core::logging::emit_log(level, template, &message);
        #[cfg(not(feature = "embed"))]
        let _ = template;
        self.forward_log(level, message);
    }

    /// 转发已在源头观察的出站日志，避免二次上报。嵌入式宿主自行处理私密正文。
    pub fn forward_log(&self, level: LogLevel, message: String) {
        if !self.embed_mode
            && level != LogLevel::Silent
            && level as u8 >= self.runtime.current().raw.log_level as u8
        {
            print_log(level.as_str(), &message);
        }
        self.logs.publish(LogEvent { level, message });
    }

    pub async fn serve(self, listener: TcpListener) -> std::io::Result<()> {
        axum::serve(listener, self.router()).await
    }

    #[cfg(unix)]
    pub async fn serve_unix(self, listener: tokio::net::UnixListener) -> std::io::Result<()> {
        axum::serve(listener, self.unix_router()).await
    }

    #[cfg(unix)]
    pub fn unix_router(self) -> Router {
        let raw = self.runtime.current().raw;
        self.unix_router_with_config(&raw)
    }

    #[cfg(unix)]
    pub fn unix_router_with_config(self, raw: &RawConfig) -> Router {
        self.local_router_with_config(raw)
    }

    /// Local IPC authenticates clients through the listener's filesystem or named pipe permissions.
    pub fn local_router_with_config(mut self, raw: &RawConfig) -> Router {
        self.local_socket = true;
        self.router_with_config(raw)
    }

    pub fn router(self) -> Router {
        let raw = self.runtime.current().raw;
        self.router_with_config(&raw)
    }

    /// Builds a router with the listener's authentication policy, CORS and mounts.
    pub fn router_with_config(mut self, raw: &RawConfig) -> Router {
        self.trace_auth_configured = self.local_socket || !raw.secret.is_empty();
        let (configs, rule_list) = if self.embed_mode {
            let only_get = || async { (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "GET")]) };
            let read_only = any(only_get).head(only_get);
            (read_only.clone().get(configs::get), read_only.get(rules))
        } else {
            (
                get(configs::get).patch(configs::patch).put(configs::put),
                get(rules),
            )
        };
        let proxy = get(proxies::get)
            .put(proxies::select)
            .delete(proxies::unfix)
            .head(proxies::reject_method)
            .fallback(proxies::reject_method);
        let connections = get(streams::connections).delete(streams::close_all);
        let mut router = Router::new()
            .route("/", get(|| async { Json(json!({"hello": "mihomo"})) }))
            .route("/version", get(version))
            .route("/configs", configs.clone())
            .route("/configs/", configs)
            .route("/proxies", get(proxies::list))
            .route("/proxies/", get(proxies::list))
            .route("/proxies/{name}", proxy.clone())
            .route("/proxies/{name}/", proxy)
            .route("/proxies/{name}/delay", get(proxies::delay))
            .route("/group", get(proxies::groups))
            .route("/group/", get(proxies::groups))
            .route("/group/{name}", get(proxies::group))
            .route("/group/{name}/", get(proxies::group))
            .route("/group/{name}/delay", get(proxies::group_delay))
            .route("/providers/proxies", get(proxy_providers::list))
            .route("/providers/proxies/", get(proxy_providers::list))
            .route(
                "/providers/proxies/{name}",
                get(proxy_providers::get).put(proxy_providers::update),
            )
            .route(
                "/providers/proxies/{name}/",
                get(proxy_providers::get).put(proxy_providers::update),
            )
            .route(
                "/providers/proxies/{name}/healthcheck",
                get(proxy_providers::check),
            )
            .route(
                "/providers/proxies/{name}/{node}",
                get(proxy_providers::node),
            )
            .route(
                "/providers/proxies/{name}/{node}/",
                get(proxy_providers::node),
            )
            .route(
                "/providers/proxies/{name}/{node}/healthcheck",
                get(proxy_providers::node_check),
            )
            .route("/providers/rules", get(rule_providers::list))
            .route("/providers/rules/", get(rule_providers::list))
            .route("/providers/rules/{name}", rule_providers::detail())
            .route("/providers/rules/{name}/", rule_providers::detail())
            .route("/rules", rule_list.clone())
            .route("/rules/", rule_list)
            .route("/connections", connections.clone())
            .route("/connections/", connections)
            .route("/connections/{id}", axum::routing::delete(streams::close))
            .route("/traffic", get(streams::traffic))
            .route("/memory", get(streams::memory))
            .route("/logs", get(streams::logs))
            .route("/dns/query", get(dns::query))
            .route("/cache/fakeip/flush", post(dns::flush_fakeip))
            .route("/cache/dns/flush", post(dns::flush_dns))
            .route("/upgrade/ui", post(update_ui))
            .route(
                "/storage/{key}",
                get(get_storage)
                    .put(put_storage)
                    .delete(delete_storage)
                    .layer(DefaultBodyLimit::max(STORAGE_SIZE_LIMIT))
                    .layer(middleware::from_fn_with_state(
                        self.storage.clone(),
                        admit_storage,
                    )),
            )
            .route(
                "/mahoro/traces/state",
                get(traces::state).patch(traces::patch_state),
            )
            .route(
                "/mahoro/traces",
                get(traces::list).delete(traces::clear_all),
            )
            .route(
                "/mahoro/traces/{id}",
                get(traces::detail).delete(traces::delete_one),
            );
        if !self.embed_mode {
            router = router.route("/rules/disable", patch(disable_rules));
        }
        if !self.embed_mode && self.restart.is_some() {
            router = router
                .route("/upgrade", post(upgrade_core))
                .route("/upgrade/", post(upgrade_core))
                .route("/configs/geo", post(update_geodata))
                .route("/upgrade/geo", post(update_geodata))
                .route("/restart", post(restart))
                .route("/restart/", post(restart));
        }
        #[cfg(feature = "mitm")]
        {
            router = router
                .route("/mitm/status", get(mitm::status))
                .route("/mitm/ca", get(mitm::ca))
                .route(
                    "/mitm/rewrites",
                    get(mitm::rewrites).patch(mitm::patch_rewrites),
                )
                .route(
                    "/mitm/capture/state",
                    get(mitm::capture_state).patch(mitm::patch_capture_state),
                )
                .route(
                    "/mitm/captures",
                    get(mitm::captures).delete(mitm::clear_captures),
                )
                .route("/mitm/captures/stream", get(mitm::captures_stream))
                .route(
                    "/mitm/captures/har",
                    get(mitm::export_har_get).post(mitm::export_har_post),
                )
                .route(
                    "/mitm/captures/{id}",
                    get(mitm::capture_detail).delete(mitm::delete_capture),
                )
                .route(
                    "/mitm/captures/{id}/request-body",
                    get(mitm::capture_request_body),
                )
                .route(
                    "/mitm/captures/{id}/response-body",
                    get(mitm::capture_response_body),
                )
                .route("/mitm/captures/{id}/replay", post(mitm::replay_capture))
                .route("/mitm/replay", post(mitm::replay_standalone));
        }
        #[cfg(feature = "mitm-script")]
        {
            router = router
                .route("/mitm/scripts", get(mitm::scripts))
                .route("/mitm/scripts/store", get(mitm::script_store_list))
                .route(
                    "/mitm/scripts/store/{key}",
                    get(mitm::script_store_get)
                        .put(mitm::script_store_put)
                        .delete(mitm::script_store_delete),
                )
                .route(
                    "/mitm/scripts/{name}",
                    axum::routing::patch(mitm::patch_script),
                )
                .route("/mitm/scripts/{name}/run", post(mitm::run_script))
                .route("/mitm/modules", get(mitm::modules))
                .route(
                    "/mitm/modules/{name}",
                    axum::routing::patch(mitm::patch_module).put(mitm::put_module),
                );
        }
        let secret = Arc::<str>::from(if self.local_socket { "" } else { &raw.secret });
        router = router.route_layer(middleware::from_fn_with_state(
            Arc::clone(&secret),
            authenticate,
        ));
        // Never inherit the reference Controller's open TCP mode for diagnostics.
        // IPC uses OS permissions; remote endpoints require a nonempty bearer.
        if self.local_socket || !secret.is_empty() {
            router = router.merge(diagnostics::routes().route_layer(
                middleware::from_fn_with_state(Arc::clone(&secret), diagnostics::authorize),
            ));
        }
        let ui = &raw.external_ui;
        if !ui.is_empty() {
            router = router
                .route(
                    "/ui",
                    get(|| async { axum::response::Redirect::temporary("/ui/") }),
                )
                .nest_service("/ui/", ServeDir::new(ui));
        }
        let mount = doh::Mount::new(&raw.external_doh_server);
        router
            .fallback(move |State(state), request| {
                controller_fallback(state, mount.clone(), Arc::clone(&secret), request)
            })
            .layer(middleware::from_fn_with_state(
                Arc::new(raw.external_controller_cors.clone()),
                cors,
            ))
            .with_state(self)
    }

    fn tunnel(&self) -> Arc<Tunnel> {
        self.runtime.current().tunnel
    }
}

async fn controller_fallback(
    state: Controller,
    doh: doh::Mount,
    secret: Arc<str>,
    request: Request,
) -> Response {
    let path = request.uri().path();
    // The embedded reference still authenticates misses inside these mounts.
    // A public DoH mount may occupy an otherwise unregistered path.
    if state.embed_mode
        && matches!(
            path.split('/').nth(1),
            Some("configs" | "rules" | "upgrade")
        )
        && !doh.matches(path)
        && !authorized(&secret, &request)
    {
        return ApiError::new(StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    doh.handle(state, request).await
}

fn plain_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::X_CONTENT_TYPE_OPTIONS, "nosniff")],
        "404 page not found\n",
    )
        .into_response()
}

async fn version() -> Json<Value> {
    Json(json!({"meta": true, "version": format!("mahoro-{}", mahoro_common::constant::VERSION)}))
}

fn executable_path() -> Result<PathBuf, ApiError> {
    std::env::current_exe().map_err(|error| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("getting path: {error}"),
        )
    })
}

async fn restart(State(state): State<Controller>) -> Result<Json<Value>, ApiError> {
    let restart = state.restart.ok_or_else(ApiError::not_found)?;
    let mut pending = restart.pending.lock().await;
    if !*pending {
        restart.schedule(executable_path()?, &mut pending)?;
    }
    Ok(Json(json!({"status": "ok"})))
}

async fn upgrade_core(
    State(state): State<Controller>,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Json<Value>, ApiError> {
    let value = |name| {
        query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    let channel = value("channel").unwrap_or_default().to_owned();
    let force = value("force") == Some("true");
    // Finish installation and schedule the restart even if the initiating client disconnects.
    tokio::spawn(async move {
        let restart = state.restart.as_ref().ok_or_else(ApiError::not_found)?;
        let mut pending = restart.pending.lock().await;
        if *pending {
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "restart is already scheduled",
            ));
        }
        let path = executable_path()?;
        state.log_formatted(LogLevel::Info, "start update", "start update".into());
        state
            .runtime
            .upgrade_core(path.clone(), channel, force)
            .await
            .map_err(|error| {
                state.log(LogLevel::Warning, &error);
                ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, error)
            })?;
        restart.schedule(path, &mut pending)?;
        Ok(Json(json!({"status": "ok"})))
    })
    .await
    .map_err(|error| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?
}
async fn update_ui(State(state): State<Controller>) -> Result<Json<Value>, ApiError> {
    state.runtime.update_ui().await.map_err(|error| {
        state.log(LogLevel::Warning, &error);
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, error)
    })?;
    Ok(Json(json!({"status": "ok"})))
}

async fn update_geodata(State(state): State<Controller>) -> Result<StatusCode, ApiError> {
    state.runtime.update_geodata().await.map_err(|error| {
        state.log_formatted(
            LogLevel::Error,
            "[GEO] update GEO databases failed: {error}",
            format!("[GEO] update GEO databases failed: {error}"),
        );
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, error)
    })?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug)]
enum ApiError {
    Json(StatusCode, String),
    Marshal(String),
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self::Json(status, message.into())
    }

    fn timestamp(error: impl std::fmt::Display) -> Self {
        Self::Marshal(format!(
            "json: error calling MarshalJSON for type *time.Time: {error}"
        ))
    }

    fn with_marshaler(self, type_name: &str) -> Self {
        match self {
            Self::Marshal(error) => Self::Marshal(format!(
                "json: error calling MarshalJSON for type {type_name}: {error}"
            )),
            other => other,
        }
    }

    fn bad_request() -> Self {
        Self::new(StatusCode::BAD_REQUEST, "Body invalid")
    }

    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "Resource not found")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            Self::Json(status, message) => {
                (status, Json(json!({"message": message}))).into_response()
            }
            Self::Marshal(error) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(header::X_CONTENT_TYPE_OPTIONS, "nosniff")],
                format!("{error}\n"),
            )
                .into_response(),
        }
    }
}

fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|_| ApiError::bad_request())
}

fn is_websocket(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .is_some_and(|v| v == "websocket")
}

async fn authenticate(State(secret): State<Arc<str>>, request: Request, next: Next) -> Response {
    if request.method() != Method::GET
        && matches!(
            request.uri().path(),
            "/" | "/version" | "/traffic" | "/memory" | "/logs"
        )
    {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    if authorized(&secret, &request) {
        return next.run(request).await;
    }
    ApiError::new(StatusCode::UNAUTHORIZED, "Unauthorized").into_response()
}

fn authorized(secret: &str, request: &Request) -> bool {
    if secret.is_empty() {
        return true;
    }
    let query_token = is_websocket(request.headers())
        .then(|| Query::<Vec<(String, String)>>::try_from_uri(request.uri()).ok())
        .flatten()
        .and_then(|Query(pairs)| pairs.into_iter().find(|(key, _)| key == "token"))
        .map(|(_, token)| token)
        .filter(|token| !token.is_empty());
    let header_token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    query_token
        .as_deref()
        .or(header_token)
        .is_some_and(|token| bool::from(token.as_bytes().ct_eq(secret.as_bytes())))
}

fn allowed_origin(cfg: &RawCors, origin: &HeaderValue) -> Option<HeaderValue> {
    let origin_text = origin.to_str().ok()?.to_ascii_lowercase();
    for allowed in &cfg.allow_origins {
        if allowed == "*" {
            return Some(HeaderValue::from_static("*"));
        }
        let allowed = allowed.to_ascii_lowercase();
        let matches = allowed == origin_text
            || allowed.split_once('*').is_some_and(|(prefix, suffix)| {
                origin_text.len() >= prefix.len() + suffix.len()
                    && origin_text.starts_with(prefix)
                    && origin_text.ends_with(suffix)
            });
        if matches {
            return Some(origin.clone());
        }
    }
    None
}

async fn cors(State(cfg): State<Arc<RawCors>>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|o| allowed_origin(&cfg, o));
    if request.method() == Method::OPTIONS
        && let Some(method) = headers.get(header::ACCESS_CONTROL_REQUEST_METHOD)
    {
        let mut response = StatusCode::OK.into_response();
        for vary in [
            "Origin",
            "Access-Control-Request-Method",
            "Access-Control-Request-Headers",
        ] {
            response
                .headers_mut()
                .append(header::VARY, HeaderValue::from_static(vary));
        }
        let requested = headers.get(header::ACCESS_CONTROL_REQUEST_HEADERS);
        let allowed_headers = requested.is_none_or(|h| {
            h.to_str().is_ok_and(|h| {
                h.split(',').all(|name| {
                    ["authorization", "content-type"]
                        .iter()
                        .any(|allowed| name.trim().eq_ignore_ascii_case(allowed))
                })
            })
        });
        if let Some(origin) = origin
            && allowed_headers
            && matches!(
                method.as_bytes(),
                b"GET" | b"POST" | b"PUT" | b"PATCH" | b"DELETE"
            )
        {
            let out = response.headers_mut();
            out.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
            out.insert(header::ACCESS_CONTROL_ALLOW_METHODS, method.clone());
            if let Some(requested) = requested {
                let mut names: Vec<_> = requested
                    .to_str()
                    .unwrap_or_default()
                    .split(',')
                    .map(|name| {
                        if name.trim().eq_ignore_ascii_case("authorization") {
                            "Authorization"
                        } else {
                            "Content-Type"
                        }
                    })
                    .collect();
                names.sort_unstable();
                if let Ok(value) = HeaderValue::from_str(&names.join(", ")) {
                    out.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, value);
                }
            }
            out.insert(
                header::ACCESS_CONTROL_MAX_AGE,
                HeaderValue::from_static("300"),
            );
            if cfg.allow_private_network
                && headers
                    .get("access-control-request-private-network")
                    .is_some_and(|v| v == "true")
            {
                out.insert(
                    "access-control-allow-private-network",
                    HeaderValue::from_static("true"),
                );
            }
        }
        return response;
    }
    let method_allowed = matches!(
        *request.method(),
        Method::GET | Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .append(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(origin) = origin.filter(|_| method_allowed) {
        response
            .headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    }
    response
}

async fn rules(State(state): State<Controller>) -> Result<Json<Value>, ApiError> {
    use mahoro_common::local_time::wire_timestamp;

    let rules = state
        .tunnel()
        .rules_info()
        .into_iter()
        .map(|r| {
            let hit_at = wire_timestamp(&r.hit_at).map_err(ApiError::timestamp)?;
            let miss_at = wire_timestamp(&r.miss_at).map_err(ApiError::timestamp)?;
            Ok(json!({
                "index": r.index, "type": r.rule_type, "payload": r.payload, "proxy": r.proxy, "size": r.size,
                "extra": {"disabled": r.disabled, "hitCount": r.hit_count, "missCount": r.miss_count,
                    "hitAt": hit_at, "missAt": miss_at},
            }))
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(Json(json!({"rules": rules})))
}

async fn disable_rules(
    State(state): State<Controller>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let updates: Option<HashMap<i64, bool>> = decode(&body)?;
    let updates = updates
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(key, disabled)| usize::try_from(key).ok().map(|key| (key, disabled)))
        .collect();
    state.tunnel().set_rules_disabled(&updates);
    Ok(StatusCode::NO_CONTENT)
}

fn storage_busy() -> ApiError {
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "storage busy")
}

// Bound buffered requests before extraction, separately from the smaller pool
// of disk workers. A slow upload must never hold a blocking thread.
async fn admit_storage(
    State(limits): State<Arc<StorageLimits>>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let _request = limits.requests.try_acquire().map_err(|_| storage_busy())?;
    Ok(next.run(request).await)
}

async fn storage<T: Send + 'static>(
    state: &Controller,
    operation: impl FnOnce(&CacheStore) -> Result<T, CacheError> + Send + 'static,
) -> Result<T, ApiError> {
    let cache = state
        .tunnel()
        .cache()
        .cloned()
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "storage unavailable"))?;
    let slot = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        state.storage.workers.clone().acquire_owned(),
    )
    .await
    .map_err(|_| storage_busy())?
    .map_err(|_| storage_busy())?;
    // redb can wait for its writer or disk. A cancelled request must not free
    // admission while its blocking worker still owns the transaction.
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        operation(&cache)
    })
    .await
    .map_err(|error| error.to_string())
    .and_then(|result| result.map_err(|error| error.to_string()))
    .map_err(|error| {
        state.log_formatted(
            LogLevel::Error,
            "storage operation failed: {error}",
            format!("storage operation failed: {error}"),
        );
        ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "storage operation failed")
    })
}

async fn get_storage(
    State(state): State<Controller>,
    Path(key): Path<String>,
) -> Result<Response, ApiError> {
    let data = storage(&state, move |cache| cache.get_storage(&key)).await?;
    Ok((
        [(header::CONTENT_TYPE, "application/json")],
        data.unwrap_or_else(|| b"null".to_vec()),
    )
        .into_response())
}

async fn put_storage(
    State(state): State<Controller>,
    Path(key): Path<String>,
    request: Request,
) -> Result<StatusCode, ApiError> {
    let body = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        Bytes::from_request(request, &state),
    )
    .await
    .map_err(|_| ApiError::new(StatusCode::REQUEST_TIMEOUT, "storage upload timed out"))?
    .map_err(|error| {
        if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "payload exceeds 1MB limit")
        } else {
            ApiError::bad_request()
        }
    })?;
    decode::<IgnoredAny>(&body)?;
    if key.len() > STORAGE_KEY_SIZE_LIMIT {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "storage key exceeds 64-byte limit",
        ));
    }
    storage(&state, move |cache| cache.set_storage(&key, &body)).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_storage(
    State(state): State<Controller>,
    Path(key): Path<String>,
) -> Result<StatusCode, ApiError> {
    storage(&state, move |cache| cache.delete_storage(&key)).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    struct TestRuntime(RunningConfig);

    impl ConfigRuntime for TestRuntime {
        fn current(&self) -> RunningConfig {
            self.0.clone()
        }

        fn apply(&self, _change: ConfigChange) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn unavailable_storage_never_acknowledges_writes_or_reports_missing_keys() {
        let raw = RawConfig::default();
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let router = Controller::new(Arc::new(TestRuntime(RunningConfig {
            raw: Arc::new(raw),
            tunnel,
        })))
        .router();
        for method in [Method::PUT, Method::GET, Method::DELETE] {
            let request = Request::builder()
                .method(method)
                .uri("/storage/setting")
                .body(axum::body::Body::from("true"))
                .unwrap();
            assert_eq!(
                router.clone().oneshot(request).await.unwrap().status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
    }

    #[cfg(feature = "embed")]
    #[tokio::test]
    async fn embedded_log_threshold_does_not_duplicate_forwarded_messages() {
        use mahoro_core::logging::set_log_observer;

        let raw = RawConfig::default();
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let controller = Controller::new(Arc::new(TestRuntime(RunningConfig {
            raw: Arc::new(raw),
            tunnel,
        })));
        let (tx, mut rx) = mpsc::unbounded_channel();
        set_log_observer(
            LogLevel::Warning,
            Some(Arc::new(move |event| {
                tx.send((event.level, event.template, event.message.to_owned()))
                    .unwrap();
            })),
        );
        controller.log(LogLevel::Info, "below threshold");
        controller.log(LogLevel::Silent, "disabled");
        controller.log(LogLevel::Warning, "new event");
        controller.forward_log(LogLevel::Error, "outbound event".to_owned());
        set_log_observer(LogLevel::Silent, None);
        controller.log(LogLevel::Error, "after detach");
        assert_eq!(
            rx.try_recv().unwrap(),
            (LogLevel::Warning, "{}", "new event".to_owned())
        );
        assert!(rx.try_recv().is_err());
    }

    #[cfg(feature = "embed")]
    #[tokio::test]
    async fn embedded_controller_does_not_expose_daemon_operations_by_default() {
        let raw = RawConfig::default();
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let (restart, _requests) = mpsc::channel(1);
        let router = Controller::new(Arc::new(TestRuntime(RunningConfig {
            raw: Arc::new(raw),
            tunnel,
        })))
        .with_restart(restart)
        .router();
        for (method, path, expected) in [
            (Method::PUT, "/configs", StatusCode::METHOD_NOT_ALLOWED),
            (Method::PATCH, "/configs", StatusCode::METHOD_NOT_ALLOWED),
            (Method::POST, "/restart", StatusCode::NOT_FOUND),
            (Method::POST, "/upgrade", StatusCode::NOT_FOUND),
        ] {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .body(axum::body::Body::empty())
                .unwrap();
            assert_eq!(
                router.clone().oneshot(request).await.unwrap().status(),
                expected
            );
        }
    }

    #[cfg(feature = "embed")]
    #[tokio::test]
    async fn dropping_group_delay_cancels_the_member_before_its_response() {
        use mahoro_core::config::parse_and_validate;
        use mahoro_core::stats::ConnectionManager;
        use tokio::io::AsyncReadExt;

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let config = parse_and_validate(b"proxy-groups: [{name: group1, type: select, proxies: [DIRECT]}]").unwrap();
            let tunnel = Tunnel::from_validated_config(&config, None, ConnectionManager::new()).unwrap();
            let direct = tunnel.get_proxy("DIRECT").unwrap();
            let router = Controller::new(Arc::new(TestRuntime(RunningConfig {
                raw: Arc::new(config.raw), tunnel,
            }))).router();
            let req = Request::builder()
                .uri(format!("/group/group1/delay?timeout=10000&url=http://{}/probe", listener.local_addr().unwrap()))
                .body(axum::body::Body::empty()).unwrap();
            let mut pending = Box::pin(router.oneshot(req));
            let mut socket = tokio::select! {
                response = &mut pending => panic!("premature response: {:?}", response.unwrap().status()),
                incoming = listener.accept() => incoming.unwrap().0,
            };
            let mut buf = [0; 512];
            tokio::select! {
                _ = &mut pending => panic!("premature response"),
                received = socket.read(&mut buf) => assert!(received.unwrap() > 0),
            }
            drop(pending);
            let mut tail = Vec::new();
            socket.read_to_end(&mut tail).await.unwrap();
            assert!(direct.delay_history().is_empty());
        }).await.unwrap();
    }

    #[cfg(feature = "embed")]
    #[tokio::test]
    async fn group_delay_keep_fixed_preserves_selection_and_validates_before_clearing() {
        use mahoro_core::config::parse_and_validate;
        use mahoro_core::stats::ConnectionManager;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });

        let yaml = format!(
            "proxy-groups:\n  - {{name: auto, type: url-test, proxies: [DIRECT], url: http://{addr}/probe}}\n"
        );
        let config = parse_and_validate(yaml.as_bytes()).unwrap();
        let tunnel =
            Tunnel::from_validated_config(&config, None, ConnectionManager::new()).unwrap();
        let group = tunnel.get_proxy("auto").unwrap();
        let router = Controller::new(Arc::new(TestRuntime(RunningConfig {
            raw: Arc::new(config.raw),
            tunnel: tunnel.clone(),
        })))
        .router();

        // keep-fixed=true preserves fixed selection on non-Selector group.
        tunnel.select_proxy("auto", "DIRECT").unwrap();
        assert_eq!(group.fixed().as_deref(), Some("DIRECT"));
        let req = Request::builder()
            .uri(format!(
                "/group/auto/delay?url=http://{addr}/probe&timeout=5000&keep-fixed=true"
            ))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(group.fixed().as_deref(), Some("DIRECT"));

        // Invalid timeout returns 400 without clearing fixed selection.
        let req = Request::builder()
            .uri(format!(
                "/group/auto/delay?url=http://{addr}/probe&timeout=bad"
            ))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(group.fixed().as_deref(), Some("DIRECT"));

        // Default (without keep-fixed=true) clears fixed selection.
        let req = Request::builder()
            .uri(format!(
                "/group/auto/delay?url=http://{addr}/probe&timeout=5000"
            ))
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(group.fixed().as_deref(), Some(""));

        server.abort();
    }

    #[tokio::test]
    async fn preflight_bypasses_bearer_auth_but_a_query_token_requires_websocket() {
        let raw = RawConfig {
            secret: "sample".to_owned(),
            ..Default::default()
        };
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let router = Controller::new(Arc::new(TestRuntime(RunningConfig {
            raw: Arc::new(raw),
            tunnel,
        })))
        .router();
        let request = Request::builder()
            .method(Method::OPTIONS)
            .uri("/version")
            .header(header::ORIGIN, "https://example.test")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        assert_eq!(
            response.headers()[header::ACCESS_CONTROL_ALLOW_HEADERS],
            "Authorization"
        );
        for (token, status) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some("Bearer sample"), StatusCode::OK),
        ] {
            let mut request = Request::builder().uri("/version?token=sample");
            if let Some(token) = token {
                request = request.header(header::AUTHORIZATION, token);
            }
            let response = router
                .clone()
                .oneshot(request.body(axum::body::Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), status);
        }
    }

    #[tokio::test]
    async fn configs_reports_bound_ports_without_rewriting_the_profile() {
        struct Host(RunningConfig);
        impl ConfigRuntime for Host {
            fn current(&self) -> RunningConfig {
                self.0.clone()
            }

            fn apply(&self, _: ConfigChange) -> BoxFuture<'_, Result<(), String>> {
                unreachable!()
            }

            fn listener_snapshot(&self) -> (Arc<RawConfig>, ListenerPorts) {
                let mut ports = ListenerPorts::from(self.0.raw.as_ref());
                ports.mixed = 0;
                (self.0.raw.clone(), ports)
            }
        }
        let raw = RawConfig {
            mixed_port: 7890,
            port: 7891,
            ..RawConfig::default()
        };
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let running = RunningConfig {
            raw: Arc::new(raw),
            tunnel,
        };
        let default = TestRuntime(running.clone());
        assert_eq!(default.listener_snapshot().1.mixed, 7890);
        let host = Arc::new(Host(running));
        let controller = Controller::new(host.clone());
        let Json(response) = configs::get(State(controller)).await;
        assert_eq!(response["mixed-port"], 0);
        assert_eq!(response["port"], 7891);
        assert_eq!(host.current().raw.mixed_port, 7890);
    }

    #[tokio::test]
    async fn configs_omits_mitm_key_by_default() {
        let raw = RawConfig::default();
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let router = Controller::new(Arc::new(TestRuntime(RunningConfig {
            raw: Arc::new(raw),
            tunnel,
        })))
        .router();
        let response = router
            .oneshot(
                Request::builder()
                    .uri("/configs")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        let obj = parsed.as_object().unwrap();
        for key in [
            "mitm",
            "http-engine",
            "rewrite",
            "map-local",
            "capture",
            "scripts",
            "modules",
            "connection-trace",
        ] {
            assert!(obj.get(key).is_none(), "unexpected {key} in /configs");
        }
    }

    #[cfg(not(feature = "mitm"))]
    #[tokio::test]
    async fn mitm_routes_are_unmounted_without_feature() {
        let raw = RawConfig::default();
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let router = Controller::new(Arc::new(TestRuntime(RunningConfig {
            raw: Arc::new(raw),
            tunnel,
        })))
        .router();
        for path in [
            "/mitm/status",
            "/mitm/ca",
            "/mitm/rewrites",
            "/mitm/capture/state",
            "/mitm/captures",
            "/mitm/captures/stream",
            "/mitm/captures/har",
            "/mitm/captures/1",
            "/mitm/captures/1/request-body",
            "/mitm/captures/1/response-body",
            "/mitm/captures/1/replay",
            "/mitm/replay",
            "/mitm/scripts",
            "/mitm/scripts/store",
            "/mitm/scripts/store/k",
            "/mitm/scripts/demo",
            "/mitm/scripts/demo/run",
            "/mitm/modules",
            "/mitm/modules/demo",
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        }
    }

    #[cfg(all(feature = "mitm", not(feature = "mitm-script")))]
    #[tokio::test]
    async fn mitm_script_routes_are_unmounted_without_mitm_script_feature() {
        let raw = RawConfig::default();
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let router = Controller::new(Arc::new(TestRuntime(RunningConfig {
            raw: Arc::new(raw),
            tunnel,
        })))
        .router();
        for path in [
            "/mitm/scripts",
            "/mitm/scripts/store",
            "/mitm/scripts/store/k",
            "/mitm/scripts/demo",
            "/mitm/scripts/demo/run",
            "/mitm/modules",
            "/mitm/modules/demo",
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        }
    }
}
