//! Optional sandboxed JavaScript script engine and third-party module ecosystem
//! for Mahoro MITM (M4, ADR-004, ADR-017).
//!
//! Executes user and community scripts inside an isolated QuickJS-ng runtime off Tokio's
//! network worker threads with hard wall-clock timeouts, heap memory caps, concurrency
//! bounds, and Surge/Loon/Stash/QX-compatible host primitives.

pub mod interceptor;
pub mod module;
pub mod quickjs;
pub mod scheduler;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mahoro_mitm::BoxFuture;
use serde::Serialize;

pub use quickjs::QuickJsRuntime;

/// Default wall-clock timeout for HTTP request/response scripts (5 seconds).
pub const DEFAULT_HTTP_SCRIPT_TIMEOUT_MS: u64 = 5_000;
/// Default wall-clock timeout for cron/event scripts (30 seconds).
pub const DEFAULT_CRON_SCRIPT_TIMEOUT_MS: u64 = 30_000;
/// Hard upper bound for any single script invocation timeout (120 seconds).
pub const MAX_SCRIPT_TIMEOUT_MS: u64 = 120_000;
/// Default per-context JS heap memory limit (32 MiB).
pub const DEFAULT_SCRIPT_MAX_MEMORY_BYTES: usize = 32 * 1024 * 1024;
/// Default maximum concurrent JS invocations across the worker pool.
pub const DEFAULT_SCRIPT_MAX_CONCURRENCY: usize = 4;
/// Default maximum `$httpClient` subrequests permitted in a single invocation.
pub const DEFAULT_SCRIPT_MAX_SUBREQUESTS: usize = 8;
/// Default maximum captured `console.*` log lines per invocation.
pub const DEFAULT_MAX_CONSOLE_LOGS: usize = 128;
/// Default maximum pending `setTimeout` timers per invocation.
pub const DEFAULT_MAX_TIMERS: usize = 64;

/// Optional compatibility dialect applied when running a script.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScriptCompat {
    /// Native Surge/Loon/Stash host API (`$request`, `$response`, `$done`, `$httpClient`, `$persistentStore`, `$notification`).
    #[default]
    Standard,
    /// Adds Quantumult X compatibility aliases (`$notify`, `$prefs`, `$task.fetch`, `$response.statusCode`).
    Qx,
}

/// Resource limits controlling [`QuickJsRuntime`] sandboxing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptRuntimeConfig {
    /// Hard per-invocation wall-clock timeout.
    pub default_timeout: Duration,
    /// Hard per-context JS heap ceiling in bytes (default 32 MiB).
    pub max_memory_bytes: usize,
    /// Maximum JS stack size in bytes (default 1 MiB).
    pub max_stack_bytes: usize,
    /// Maximum concurrent script invocations allowed simultaneously.
    pub max_concurrency: usize,
    /// Maximum `$httpClient` subrequests allowed per invocation.
    pub max_subrequests: usize,
    /// Maximum `console.*` lines retained per invocation.
    pub max_console_logs: usize,
    /// Maximum `setTimeout` timers allowed per invocation.
    pub max_timers: usize,
}

impl Default for ScriptRuntimeConfig {
    fn default() -> Self {
        Self {
            default_timeout: Duration::from_millis(DEFAULT_HTTP_SCRIPT_TIMEOUT_MS),
            max_memory_bytes: DEFAULT_SCRIPT_MAX_MEMORY_BYTES,
            max_stack_bytes: 1024 * 1024,
            max_concurrency: DEFAULT_SCRIPT_MAX_CONCURRENCY,
            max_subrequests: DEFAULT_SCRIPT_MAX_SUBREQUESTS,
            max_console_logs: DEFAULT_MAX_CONSOLE_LOGS,
            max_timers: DEFAULT_MAX_TIMERS,
        }
    }
}

/// Severity of a captured `console.*` message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ConsoleLevel {
    Log,
    Warn,
    Error,
}

/// Single `console.log`/`warn`/`error` line emitted during script execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConsoleEntry {
    pub level: ConsoleLevel,
    pub message: String,
    pub timestamp_unix_ms: i64,
}

/// Notification posted via `$notification.post(title, subtitle, body, opts?)` or `$notify(...)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScriptNotification {
    pub title: String,
    pub subtitle: String,
    pub body: String,
    pub url: Option<String>,
}

/// Request or response body payload passed into or returned from JS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScriptBody {
    /// UTF-8 text (`body`).
    Text(String),
    /// Raw binary bytes (`bodyBytes` / `Uint8Array`).
    Bytes(Bytes),
}

impl ScriptBody {
    /// Consumes the body into raw [`Bytes`].
    #[must_use]
    pub fn into_bytes(self) -> Bytes {
        match self {
            Self::Text(text) => Bytes::from(text),
            Self::Bytes(bytes) => bytes,
        }
    }
}

/// `$request` object injected into `http-request` and `http-response` scripts.
#[derive(Clone, Debug)]
pub struct ScriptRequestInput {
    pub url: String,
    pub method: String,
    pub headers: BTreeMap<String, String>,
    pub body: Option<ScriptBody>,
}

/// `$response` object injected into `http-response` scripts.
#[derive(Clone, Debug)]
pub struct ScriptResponseInput {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Option<ScriptBody>,
}

/// Complete invocation input passed to [`ScriptRuntime::execute`].
#[derive(Clone, Debug)]
pub struct ScriptInvocation {
    /// Logical script name (used in stack traces and logs).
    pub name: String,
    /// JavaScript source code to evaluate.
    pub source: String,
    /// Compatibility dialect (`Standard` or `Qx`).
    pub compat: ScriptCompat,
    /// Optional `$argument` string injected as a global.
    pub argument: String,
    /// Optional per-invocation timeout override (clamped to `MAX_SCRIPT_TIMEOUT_MS`).
    pub timeout: Option<Duration>,
    /// Optional `$request` global.
    pub request: Option<ScriptRequestInput>,
    /// Optional `$response` global.
    pub response: Option<ScriptResponseInput>,
    /// Whether binary `bodyBytes` (`Uint8Array`) mode is active.
    pub binary_body_mode: bool,
}

impl ScriptInvocation {
    /// Constructs a standalone script invocation (for cron, event, or unit execution).
    #[must_use]
    pub fn new(name: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            source: source.into(),
            compat: ScriptCompat::Standard,
            argument: String::new(),
            timeout: None,
            request: None,
            response: None,
            binary_body_mode: false,
        }
    }
}

/// Local short-circuit HTTP response returned via `$done({ response: { ... } })`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortCircuitResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Bytes,
}

/// Request or response mutation returned via `$done({ url, status, headers, body, bodyBytes })`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptMutation {
    pub url: Option<String>,
    pub status: Option<u16>,
    pub headers: Option<BTreeMap<String, String>>,
    pub body: Option<ScriptBody>,
}

/// Parsed decision passed to `$done(...)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScriptDone {
    /// Script finished without calling `$done` or called `$done()` / `$done({})`.
    PassThrough,
    /// Script returned `$done({ response: { ... } })` to answer locally with zero upstream dials.
    ShortCircuit(ShortCircuitResponse),
    /// Script mutated request or response fields.
    Mutate(ScriptMutation),
}

/// Result of a completed script invocation.
#[derive(Clone, Debug)]
pub struct ScriptExecutionOutput {
    pub done: ScriptDone,
    pub duration_ms: f64,
    pub logs: Vec<ConsoleEntry>,
    pub notifications: Vec<ScriptNotification>,
    pub subrequests_used: usize,
}

/// Structured error returned when script compilation, execution, or sandboxing fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScriptError {
    /// Script exceeded its wall-clock timeout and was interrupted deterministically.
    Timeout {
        timeout_ms: u64,
        logs: Vec<ConsoleEntry>,
    },
    /// Script exceeded its per-context JS heap memory limit.
    MemoryLimit {
        limit_bytes: usize,
        logs: Vec<ConsoleEntry>,
    },
    /// JavaScript syntax error or uncaught runtime exception.
    Exception {
        message: String,
        logs: Vec<ConsoleEntry>,
    },
    /// Internal runtime setup or worker failure.
    Runtime(String),
}

impl ScriptError {
    /// Returns captured console logs collected before the error occurred.
    #[must_use]
    pub fn logs(&self) -> &[ConsoleEntry] {
        match self {
            Self::Timeout { logs, .. }
            | Self::MemoryLimit { logs, .. }
            | Self::Exception { logs, .. } => logs,
            Self::Runtime(_) => &[],
        }
    }
}

impl fmt::Display for ScriptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout { timeout_ms, .. } => {
                write!(f, "script timed out after {timeout_ms}ms")
            }
            Self::MemoryLimit { limit_bytes, .. } => {
                write!(f, "script exceeded memory limit ({limit_bytes} bytes)")
            }
            Self::Exception { message, .. } => write!(f, "script exception: {message}"),
            Self::Runtime(msg) => write!(f, "script runtime error: {msg}"),
        }
    }
}

impl std::error::Error for ScriptError {}

/// Durable key-value storage seam backing `$persistentStore` and `$prefs` (M4.2).
pub trait ScriptStore: Send + Sync {
    /// Reads the stored string value for `key`, or `None` if absent.
    fn read(&self, key: &str) -> Option<String>;
    /// Persists `value` under `key`, returning `true` on success or `false` on quota/IO failure.
    fn write(&self, key: &str, value: &str) -> bool;
    /// Removes `key`, returning `true` if the operation succeeded.
    fn remove(&self, key: &str) -> bool;
    /// Lists all stored `(key, value)` pairs.
    fn list(&self) -> Vec<(String, String)>;
}

/// Outbound HTTP request passed from JS `$httpClient` / `$task.fetch` into the host (M4.2).
#[derive(Clone, Debug)]
pub struct ScriptHttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
    pub timeout: Duration,
    pub policy: Option<String>,
    pub insecure: bool,
    pub binary_mode: bool,
}

/// Outbound HTTP response delivered back to JS `$httpClient` / `$task.fetch` (M4.2).
#[derive(Clone, Debug)]
pub struct ScriptHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Bytes,
}

/// Async outbound HTTP transport backing `$httpClient` and `$task.fetch` (M4.2).
pub trait ScriptHttpClient: Send + Sync {
    /// Executes an outbound request (implementations MUST enforce `skip_mitm = true`).
    fn fetch<'a>(
        &'a self,
        req: ScriptHttpRequest,
    ) -> BoxFuture<'a, Result<ScriptHttpResponse, String>>;
}

/// Synchronous notification callback invoked when a script calls `$notification.post` or `$notify`.
pub type NotificationCallback = Arc<dyn Fn(&ScriptNotification) + Send + Sync>;

/// Synchronous console callback invoked when a script calls `console.log`/`warn`/`error`.
pub type ConsoleCallback = Arc<dyn Fn(&str, &ConsoleEntry) + Send + Sync>;

/// Host services injected into [`ScriptRuntime`].
#[derive(Clone, Default)]
pub struct ScriptHostServices {
    pub store: Option<Arc<dyn ScriptStore>>,
    pub http_client: Option<Arc<dyn ScriptHttpClient>>,
    pub on_notification: Option<NotificationCallback>,
    pub on_console: Option<ConsoleCallback>,
}

impl fmt::Debug for ScriptHostServices {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptHostServices")
            .field("has_store", &self.store.is_some())
            .field("has_http_client", &self.http_client.is_some())
            .finish_non_exhaustive()
    }
}

/// Abstract sandboxed JavaScript execution seam.
pub trait ScriptRuntime: Send + Sync {
    /// Executes `invocation` off Tokio's async network worker threads under hard resource caps.
    fn execute<'a>(
        &'a self,
        invocation: ScriptInvocation,
    ) -> BoxFuture<'a, Result<ScriptExecutionOutput, ScriptError>>;
}
