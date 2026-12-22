//! `http-request` and `http-response` [`ScriptInterceptor`] bridging [`ScriptRuntime`]
//! into [`mahoro_mitm::interceptor::InterceptorChain`] with pre-dial short-circuiting,
//! streaming-by-default pass-through, `binary-body-mode`, and fail-open error isolation.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, HOST, HeaderMap, HeaderName, HeaderValue};
use http::{Response, StatusCode, Uri};
use mahoro_mitm::interceptor::{
    BoxBody, Interceptor, RequestAction, RequestBodyAction, RequestContext, ResponseAction,
    ResponseBodyAction, current_request_url, empty_body, full_body,
};
use mahoro_mitm::rewrite::{CompiledRegex, EFFECTIVE_URL_ATTR};
use mahoro_mitm::{BoxFuture, MitmError};
use serde::Serialize;

use crate::{
    ConsoleEntry, DEFAULT_HTTP_SCRIPT_TIMEOUT_MS, ScriptBody, ScriptCompat, ScriptDone,
    ScriptError, ScriptInvocation, ScriptMutation, ScriptRequestInput, ScriptResponseInput,
    ScriptRuntime, ShortCircuitResponse,
};

/// Default maximum buffered body size for `requires-body: true` HTTP scripts (2 MiB).
pub const DEFAULT_SCRIPT_MAX_BODY_SIZE: usize = 2 * 1024 * 1024;
/// Maximum number of recent console log entries retained per script for controller inspection.
pub const DEFAULT_SCRIPT_RECENT_LOGS: usize = 64;
const MAX_INFLIGHT_REQUEST_CACHE: usize = 4096;

/// Script trigger kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScriptKind {
    HttpRequest,
    HttpResponse,
    Cron,
    Event,
}

impl ScriptKind {
    /// Returns the canonical lowercase kind name (`"http-request"`, `"http-response"`, `"cron"`, `"event"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HttpRequest => "http-request",
            Self::HttpResponse => "http-response",
            Self::Cron => "cron",
            Self::Event => "event",
        }
    }
}

/// Telemetry and runtime status snapshot for a single script (reused by Controller `GET /mitm/scripts`).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ScriptMetricsSnapshot {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub source: String,
    pub module: Option<String>,
    pub enabled: bool,
    pub run_count: u64,
    pub error_count: u64,
    pub last_run_at_unix_ms: Option<i64>,
    pub last_duration_ms: Option<f64>,
    pub last_error: Option<String>,
    pub recent_logs: Vec<ConsoleEntry>,
}

/// Shared atomic/mutex telemetry state for a script (HTTP, cron, or event).
#[derive(Debug)]
pub struct ScriptTelemetry {
    pub name: String,
    pub kind: ScriptKind,
    pub source: String,
    pub module: Option<String>,
    pub enabled: AtomicBool,
    run_count: AtomicU64,
    error_count: AtomicU64,
    details: Mutex<TelemetryDetails>,
}

#[derive(Debug, Default)]
struct TelemetryDetails {
    last_run_at_unix_ms: Option<i64>,
    last_duration_ms: Option<f64>,
    last_error: Option<String>,
    recent_logs: VecDeque<ConsoleEntry>,
}

impl ScriptTelemetry {
    /// Creates fresh telemetry state for a script.
    #[must_use]
    pub fn new(
        name: String,
        kind: ScriptKind,
        source: String,
        module: Option<String>,
        enabled: bool,
    ) -> Self {
        Self {
            name,
            kind,
            source,
            module,
            enabled: AtomicBool::new(enabled),
            run_count: AtomicU64::new(0),
            error_count: AtomicU64::new(0),
            details: Mutex::new(TelemetryDetails::default()),
        }
    }

    /// Returns whether the script is currently enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Updates the runtime enabled flag.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Records a successful execution with its duration and console logs.
    pub fn record_success(&self, duration_ms: f64, logs: &[ConsoleEntry]) {
        self.run_count.fetch_add(1, Ordering::Relaxed);
        let mut details = self
            .details
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        details.last_run_at_unix_ms = Some(current_unix_ms());
        details.last_duration_ms = Some(duration_ms);
        details.last_error = None;
        push_recent_logs(&mut details.recent_logs, logs);
    }

    /// Records a failed execution (timeout, OOM, or JS exception) with captured logs.
    pub fn record_error(&self, duration_ms: f64, error: &ScriptError) {
        self.run_count.fetch_add(1, Ordering::Relaxed);
        self.error_count.fetch_add(1, Ordering::Relaxed);
        let mut details = self
            .details
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        details.last_run_at_unix_ms = Some(current_unix_ms());
        details.last_duration_ms = Some(duration_ms);
        details.last_error = Some(error.to_string());
        push_recent_logs(&mut details.recent_logs, error.logs());
    }

    /// Produces a serializable [`ScriptMetricsSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> ScriptMetricsSnapshot {
        let details = self
            .details
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ScriptMetricsSnapshot {
            name: self.name.clone(),
            kind: self.kind.as_str().to_owned(),
            source: self.source.clone(),
            module: self.module.clone(),
            enabled: self.is_enabled(),
            run_count: self.run_count.load(Ordering::Relaxed),
            error_count: self.error_count.load(Ordering::Relaxed),
            last_run_at_unix_ms: details.last_run_at_unix_ms,
            last_duration_ms: details.last_duration_ms,
            last_error: details.last_error.clone(),
            recent_logs: details.recent_logs.iter().cloned().collect(),
        }
    }
}

fn push_recent_logs(dest: &mut VecDeque<ConsoleEntry>, logs: &[ConsoleEntry]) {
    for entry in logs {
        if dest.len() >= DEFAULT_SCRIPT_RECENT_LOGS {
            dest.pop_front();
        }
        dest.push_back(entry.clone());
    }
}

/// Declarative specification of an `http-request` or `http-response` JS script.
#[derive(Clone, Debug)]
pub struct HttpScriptSpec {
    pub name: String,
    pub kind: ScriptKind,
    pub source_label: String,
    pub module: Option<String>,
    pub enabled: bool,
    pub url_pattern: String,
    pub code: String,
    pub compat: ScriptCompat,
    pub argument: String,
    pub timeout: Duration,
    pub requires_body: bool,
    pub max_size: usize,
    pub binary_body_mode: bool,
}

impl HttpScriptSpec {
    /// Constructs an enabled `http-request` script with default limits (`requires_body: false`, 5s timeout, 2 MiB max).
    #[must_use]
    pub fn http_request(
        name: impl Into<String>,
        url_pattern: impl Into<String>,
        code: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            kind: ScriptKind::HttpRequest,
            source_label: "inline".to_owned(),
            module: None,
            enabled: true,
            url_pattern: url_pattern.into(),
            code: code.into(),
            compat: ScriptCompat::Standard,
            argument: String::new(),
            timeout: Duration::from_millis(DEFAULT_HTTP_SCRIPT_TIMEOUT_MS),
            requires_body: false,
            max_size: DEFAULT_SCRIPT_MAX_BODY_SIZE,
            binary_body_mode: false,
        }
    }

    /// Constructs an enabled `http-response` script with default limits.
    #[must_use]
    pub fn http_response(
        name: impl Into<String>,
        url_pattern: impl Into<String>,
        code: impl Into<String>,
    ) -> Self {
        Self {
            kind: ScriptKind::HttpResponse,
            ..Self::http_request(name, url_pattern, code)
        }
    }
}

struct CompiledHttpScript {
    spec: HttpScriptSpec,
    url_regex: CompiledRegex,
    telemetry: Arc<ScriptTelemetry>,
}

/// Optional callback receiving structured error strings when a script fails open.
pub type ScriptErrorCallback = Arc<dyn Fn(&str, &ScriptError) + Send + Sync>;

/// [`Interceptor`] executing compiled `http-request` and `http-response` JavaScript scripts
/// inside [`ScriptRuntime`] with pre-dial short-circuiting, streaming-by-default pass-through,
/// binary `Uint8Array` body mode, and strict fail-open resilience.
pub struct ScriptInterceptor {
    runtime: Arc<dyn ScriptRuntime>,
    scripts: Vec<CompiledHttpScript>,
    on_error: Option<ScriptErrorCallback>,
    /// Preserves `$request` head metadata between `on_request` and `on_response*` hooks
    /// so `http-response` scripts observe the matching `$request` object.
    request_cache: Mutex<HashMap<(u64, u64), ScriptRequestInput>>,
}

impl fmt::Debug for ScriptInterceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptInterceptor")
            .field("scripts_len", &self.scripts.len())
            .finish_non_exhaustive()
    }
}

impl ScriptInterceptor {
    /// Compiles and validates `specs` into an immutable [`ScriptInterceptor`].
    pub fn new(
        runtime: Arc<dyn ScriptRuntime>,
        specs: Vec<HttpScriptSpec>,
    ) -> Result<Self, MitmError> {
        let mut scripts = Vec::with_capacity(specs.len());
        let mut seen = HashSet::with_capacity(specs.len());
        for spec in specs {
            if !matches!(
                spec.kind,
                ScriptKind::HttpRequest | ScriptKind::HttpResponse
            ) {
                return Err(MitmError::InvalidConfig(format!(
                    "script {:?}: expected http-request or http-response kind",
                    spec.name
                )));
            }
            if spec.name.trim().is_empty() {
                return Err(MitmError::InvalidConfig(
                    "HTTP script name must not be empty".to_owned(),
                ));
            }
            if !seen.insert(spec.name.clone()) {
                return Err(MitmError::InvalidConfig(format!(
                    "duplicate HTTP script name {:?}",
                    spec.name
                )));
            }
            let url_regex = CompiledRegex::compile(&spec.url_pattern)?;
            let telemetry = Arc::new(ScriptTelemetry::new(
                spec.name.clone(),
                spec.kind,
                spec.source_label.clone(),
                spec.module.clone(),
                spec.enabled,
            ));
            scripts.push(CompiledHttpScript {
                spec,
                url_regex,
                telemetry,
            });
        }
        Ok(Self {
            runtime,
            scripts,
            on_error: None,
            request_cache: Mutex::new(HashMap::new()),
        })
    }

    /// Attaches a callback invoked whenever a script fails open on timeout, OOM, or exception.
    #[must_use]
    pub fn with_error_callback(mut self, callback: ScriptErrorCallback) -> Self {
        self.on_error = Some(callback);
        self
    }

    /// Returns `true` when no HTTP scripts are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.scripts.is_empty()
    }

    /// Returns snapshots of all HTTP scripts with live telemetry counters and recent logs.
    #[must_use]
    pub fn summaries(&self) -> Vec<ScriptMetricsSnapshot> {
        self.scripts
            .iter()
            .map(|s| s.telemetry.snapshot())
            .collect()
    }

    /// Toggles runtime enabled state for the HTTP script matching `name`.
    pub fn set_enabled(&self, name: &str, enabled: bool) -> Option<ScriptMetricsSnapshot> {
        let script = self.scripts.iter().find(|s| s.spec.name == name)?;
        script.telemetry.set_enabled(enabled);
        Some(script.telemetry.snapshot())
    }

    /// Returns `true` if any `http-response` scripts are registered.
    fn has_response_scripts(&self) -> bool {
        self.scripts
            .iter()
            .any(|s| s.spec.kind == ScriptKind::HttpResponse)
    }

    fn cache_request(&self, ctx: &RequestContext, req_input: ScriptRequestInput) {
        if !self.has_response_scripts() {
            return;
        }
        let mut cache = self
            .request_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.len() >= MAX_INFLIGHT_REQUEST_CACHE {
            cache.clear();
        }
        cache.insert((ctx.connection_id, ctx.request_id), req_input);
    }

    fn take_or_build_request(&self, ctx: &RequestContext, remove: bool) -> ScriptRequestInput {
        let mut cache = self
            .request_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (ctx.connection_id, ctx.request_id);
        let found = if remove {
            cache.remove(&key)
        } else {
            cache.get(&key).cloned()
        };
        found.unwrap_or_else(|| ScriptRequestInput {
            url: ctx
                .annotations
                .attribute(EFFECTIVE_URL_ATTR)
                .unwrap_or_else(|| ctx.original_url.clone()),
            method: ctx.method.as_str().to_owned(),
            headers: BTreeMap::new(),
            body: None,
        })
    }

    async fn run_compiled(
        &self,
        ctx: &RequestContext,
        script: &CompiledHttpScript,
        inv: ScriptInvocation,
    ) -> Option<ScriptDone> {
        let start = std::time::Instant::now();
        match self.runtime.execute(inv).await {
            Ok(out) => {
                script.telemetry.record_success(out.duration_ms, &out.logs);
                mahoro_common::notes::number(
                    "script",
                    "success-us",
                    start.elapsed().as_micros() as u64,
                );
                if ctx.annotations.trace_enabled() {
                    let duration_us = (out.duration_ms.max(0.0) * 1000.0).round() as u64;
                    ctx.annotations
                        .record_script_note(mahoro_mitm::interceptor::ScriptTraceNote {
                            name: script.spec.name.clone(),
                            kind: script.spec.kind.as_str(),
                            duration_us,
                            ok: true,
                            short_circuited: matches!(out.done, ScriptDone::ShortCircuit(_)),
                            dropped: false,
                            error: None,
                        });
                }
                Some(out.done)
            }
            Err(err) => {
                let dur = start.elapsed().as_secs_f64() * 1000.0;
                script.telemetry.record_error(dur, &err);
                mahoro_common::notes::number("script", "failure-us", (dur * 1000.) as u64);
                if ctx.annotations.trace_enabled() {
                    ctx.annotations
                        .record_script_note(mahoro_mitm::interceptor::ScriptTraceNote {
                            name: script.spec.name.clone(),
                            kind: script.spec.kind.as_str(),
                            duration_us: start.elapsed().as_micros() as u64,
                            ok: false,
                            short_circuited: false,
                            dropped: false,
                            error: Some(err.to_string()),
                        });
                }
                if let Some(cb) = &self.on_error {
                    cb(&script.spec.name, &err);
                }
                None
            }
        }
    }
}

impl Interceptor for ScriptInterceptor {
    fn on_request<'a>(
        &'a self,
        ctx: &'a RequestContext,
        req: &'a mut http::Request<()>,
    ) -> BoxFuture<'a, RequestAction> {
        Box::pin(async move {
            if self.scripts.is_empty() {
                return RequestAction::Continue;
            }

            let mut current_url = current_request_url(ctx, req);
            let mut max_buffer: Option<usize> = None;
            let mut replaced_body: Option<Bytes> = None;

            for script in &self.scripts {
                if script.spec.kind != ScriptKind::HttpRequest
                    || !script.telemetry.is_enabled()
                    || !script.url_regex.is_match(&current_url)
                {
                    continue;
                }

                if script.spec.requires_body {
                    max_buffer = Some(
                        max_buffer
                            .map_or(script.spec.max_size, |prev| prev.max(script.spec.max_size)),
                    );
                    continue;
                }

                let inv = build_invocation(
                    &script.spec,
                    Some(request_to_input(&current_url, req, None)),
                    None,
                );
                let Some(done) = self.run_compiled(ctx, script, inv).await else {
                    // Fail open on error/timeout/OOM.
                    continue;
                };

                match done {
                    ScriptDone::PassThrough => {}
                    ScriptDone::ShortCircuit(sc) => {
                        ctx.annotations.record_rule_tag(&script.spec.name);
                        ctx.annotations.mark_short_circuited(&script.spec.name);
                        return RequestAction::ShortCircuit(build_short_circuit_response(sc));
                    }
                    ScriptDone::Mutate(mutation) => {
                        apply_request_mutation(ctx, req, &mutation);
                        if let Some(new_body) = mutation.body {
                            replaced_body = Some(new_body.into_bytes());
                        }
                        current_url = current_request_url(ctx, req);
                        if current_url != ctx.original_url {
                            ctx.annotations
                                .set_attribute(EFFECTIVE_URL_ATTR, current_url.clone());
                        }
                        ctx.annotations.record_rule_tag(&script.spec.name);
                    }
                }
            }

            if let Some(body) = replaced_body {
                self.cache_request(
                    ctx,
                    request_to_input(&current_url, req, Some(ScriptBody::Bytes(body.clone()))),
                );
                return RequestAction::ReplaceBody {
                    body,
                    run_body_hooks: max_buffer.is_some(),
                };
            }

            self.cache_request(ctx, request_to_input(&current_url, req, None));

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
            if self.scripts.is_empty() {
                return RequestBodyAction::Continue;
            }

            let mut current_url = current_request_url(ctx, req);
            let mut mutated = false;

            for script in &self.scripts {
                if script.spec.kind != ScriptKind::HttpRequest
                    || !script.spec.requires_body
                    || !script.telemetry.is_enabled()
                    || body.len() > script.spec.max_size
                    || !script.url_regex.is_match(&current_url)
                {
                    continue;
                }

                let script_body = if script.spec.binary_body_mode {
                    ScriptBody::Bytes(body.clone())
                } else {
                    ScriptBody::Text(String::from_utf8_lossy(body.as_ref()).into_owned())
                };
                let inv = build_invocation(
                    &script.spec,
                    Some(request_to_input(&current_url, req, Some(script_body))),
                    None,
                );
                let Some(done) = self.run_compiled(ctx, script, inv).await else {
                    continue;
                };

                match done {
                    ScriptDone::PassThrough => {}
                    ScriptDone::ShortCircuit(sc) => {
                        ctx.annotations.record_rule_tag(&script.spec.name);
                        ctx.annotations.mark_short_circuited(&script.spec.name);
                        return RequestBodyAction::ShortCircuit(build_short_circuit_response(sc));
                    }
                    ScriptDone::Mutate(mutation) => {
                        apply_request_mutation(ctx, req, &mutation);
                        current_url = current_request_url(ctx, req);
                        if current_url != ctx.original_url {
                            ctx.annotations
                                .set_attribute(EFFECTIVE_URL_ATTR, current_url.clone());
                        }
                        if let Some(new_body) = mutation.body {
                            *body = new_body.into_bytes();
                            mutated = true;
                        }
                        ctx.annotations.record_rule_tag(&script.spec.name);
                    }
                }
            }

            self.cache_request(ctx, request_to_input(&current_url, req, None));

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
            if self.scripts.is_empty() {
                return ResponseAction::Continue;
            }

            let effective_url = ctx.annotations.attribute(EFFECTIVE_URL_ATTR);
            let mut max_buffer: Option<usize> = None;
            let mut replaced_body: Option<Bytes> = None;

            // Check upfront whether any `requires_body` response script will need cached `$request`.
            let needs_body_script = self.scripts.iter().any(|s| {
                s.spec.kind == ScriptKind::HttpResponse
                    && s.spec.requires_body
                    && s.telemetry.is_enabled()
                    && matches_response_url(&s.url_regex, ctx, effective_url.as_deref())
            });

            let req_input = self.take_or_build_request(ctx, !needs_body_script);

            for script in &self.scripts {
                if script.spec.kind != ScriptKind::HttpResponse
                    || !script.telemetry.is_enabled()
                    || !matches_response_url(&script.url_regex, ctx, effective_url.as_deref())
                {
                    continue;
                }

                if script.spec.requires_body {
                    max_buffer = Some(
                        max_buffer
                            .map_or(script.spec.max_size, |prev| prev.max(script.spec.max_size)),
                    );
                    continue;
                }

                let inv = build_invocation(
                    &script.spec,
                    Some(req_input.clone()),
                    Some(response_to_input(resp, None)),
                );
                let Some(done) = self.run_compiled(ctx, script, inv).await else {
                    continue;
                };

                match done {
                    ScriptDone::PassThrough => {}
                    ScriptDone::ShortCircuit(sc) => {
                        ctx.annotations.record_rule_tag(&script.spec.name);
                        return ResponseAction::Replace(build_short_circuit_response(sc));
                    }
                    ScriptDone::Mutate(mutation) => {
                        apply_response_head_mutation(resp, &mutation);
                        ctx.annotations.record_rule_tag(&script.spec.name);
                        if let Some(new_body) = mutation.body {
                            replaced_body = Some(new_body.into_bytes());
                        }
                    }
                }
            }

            if let Some(body) = replaced_body {
                return ResponseAction::ReplaceBody {
                    body,
                    run_body_hooks: max_buffer.is_some(),
                };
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
            if self.scripts.is_empty() {
                return ResponseBodyAction::Continue;
            }

            let effective_url = ctx.annotations.attribute(EFFECTIVE_URL_ATTR);
            let req_input = self.take_or_build_request(ctx, true);
            let mut mutated = false;

            for script in &self.scripts {
                if script.spec.kind != ScriptKind::HttpResponse
                    || !script.spec.requires_body
                    || !script.telemetry.is_enabled()
                    || body.len() > script.spec.max_size
                    || !matches_response_url(&script.url_regex, ctx, effective_url.as_deref())
                {
                    continue;
                }

                let script_body = if script.spec.binary_body_mode {
                    ScriptBody::Bytes(body.clone())
                } else {
                    ScriptBody::Text(String::from_utf8_lossy(body.as_ref()).into_owned())
                };
                let inv = build_invocation(
                    &script.spec,
                    Some(req_input.clone()),
                    Some(response_to_input(resp, Some(script_body))),
                );
                let Some(done) = self.run_compiled(ctx, script, inv).await else {
                    // Fail open cleanly: leave `body` and `resp` untouched.
                    continue;
                };

                match done {
                    ScriptDone::PassThrough => {}
                    ScriptDone::ShortCircuit(sc) => {
                        ctx.annotations.record_rule_tag(&script.spec.name);
                        return ResponseBodyAction::Replace(build_short_circuit_response(sc));
                    }
                    ScriptDone::Mutate(mutation) => {
                        apply_response_head_mutation(resp, &mutation);
                        if let Some(new_body) = mutation.body {
                            *body = new_body.into_bytes();
                            mutated = true;
                        }
                        ctx.annotations.record_rule_tag(&script.spec.name);
                    }
                }
            }

            if mutated {
                ResponseBodyAction::Mutated
            } else {
                ResponseBodyAction::Continue
            }
        })
    }
}

fn build_invocation(
    spec: &HttpScriptSpec,
    request: Option<ScriptRequestInput>,
    response: Option<ScriptResponseInput>,
) -> ScriptInvocation {
    ScriptInvocation {
        name: spec.name.clone(),
        source: spec.code.clone(),
        compat: spec.compat,
        argument: spec.argument.clone(),
        timeout: Some(spec.timeout),
        request,
        response,
        binary_body_mode: spec.binary_body_mode,
    }
}

fn matches_response_url(
    regex: &CompiledRegex,
    ctx: &RequestContext,
    effective_url: Option<&str>,
) -> bool {
    regex.is_match(&ctx.original_url) || effective_url.is_some_and(|u| regex.is_match(u))
}

fn headers_to_btree(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in headers {
        let val = String::from_utf8_lossy(v.as_bytes()).into_owned();
        map.entry(k.as_str().to_owned())
            .and_modify(|existing: &mut String| {
                existing.push_str(", ");
                existing.push_str(&val);
            })
            .or_insert(val);
    }
    map
}

fn request_to_input(
    url: &str,
    req: &http::Request<()>,
    body: Option<ScriptBody>,
) -> ScriptRequestInput {
    ScriptRequestInput {
        url: url.to_owned(),
        method: req.method().as_str().to_owned(),
        headers: headers_to_btree(req.headers()),
        body,
    }
}

fn response_to_input(resp: &http::Response<()>, body: Option<ScriptBody>) -> ScriptResponseInput {
    ScriptResponseInput {
        status: resp.status().as_u16(),
        headers: headers_to_btree(resp.headers()),
        body,
    }
}

fn build_short_circuit_response(sc: ShortCircuitResponse) -> Response<BoxBody> {
    let status = StatusCode::from_u16(sc.status).unwrap_or(StatusCode::OK);
    let len = sc.body.len();
    let body = if sc.body.is_empty() {
        empty_body()
    } else {
        full_body(sc.body)
    };
    let mut resp = Response::builder()
        .status(status)
        .body(body)
        .expect("valid short-circuit script response");
    apply_header_map(resp.headers_mut(), &sc.headers);
    if let Ok(val) = HeaderValue::from_str(&len.to_string()) {
        resp.headers_mut().insert(CONTENT_LENGTH, val);
    }
    resp
}

fn apply_request_mutation(
    ctx: &RequestContext,
    req: &mut http::Request<()>,
    mutation: &ScriptMutation,
) {
    if let Some(new_url) = &mutation.url
        && let Some(uri) = parse_script_uri(new_url, req.uri())
    {
        *req.uri_mut() = uri;
    }
    if let Some(new_headers) = &mutation.headers {
        let old_host = req.headers().get(HOST).cloned();
        let mut rebuilt = HeaderMap::new();
        apply_header_map(&mut rebuilt, new_headers);
        if rebuilt.get(HOST) != old_host.as_ref() && rebuilt.contains_key(HOST) {
            ctx.annotations.mark_host_header_overridden();
        }
        *req.headers_mut() = rebuilt;
    }
}

fn apply_response_head_mutation(resp: &mut http::Response<()>, mutation: &ScriptMutation) {
    if let Some(code) = mutation.status
        && let Ok(status) = StatusCode::from_u16(code)
    {
        *resp.status_mut() = status;
    }
    if let Some(new_headers) = &mutation.headers {
        let mut rebuilt = HeaderMap::new();
        apply_header_map(&mut rebuilt, new_headers);
        *resp.headers_mut() = rebuilt;
    }
}

fn apply_header_map(dest: &mut HeaderMap, src: &BTreeMap<String, String>) {
    for (raw_name, raw_val) in src {
        let trimmed = raw_name.trim();
        if trimmed.is_empty()
            || trimmed.starts_with(':')
            || raw_val.contains('\r')
            || raw_val.contains('\n')
        {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(trimmed.to_ascii_lowercase().as_bytes()),
            HeaderValue::from_str(raw_val),
        ) {
            dest.insert(name, value);
        }
    }
}

fn parse_script_uri(raw: &str, current: &Uri) -> Option<Uri> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\r') || trimmed.contains('\n') {
        return None;
    }
    if trimmed.starts_with('/') {
        let pq = trimmed.parse::<http::uri::PathAndQuery>().ok()?;
        let mut b = Uri::builder();
        if let Some(scheme) = current.scheme() {
            b = b.scheme(scheme.clone());
        }
        if let Some(auth) = current.authority() {
            b = b.authority(auth.clone());
        }
        return b.path_and_query(pq).build().ok();
    }
    let uri = trimmed.parse::<Uri>().ok()?;
    let scheme = uri.scheme_str()?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let auth = uri.authority()?;
    let pq = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    Uri::builder()
        .scheme(scheme.to_ascii_lowercase().as_str())
        .authority(auth.as_str())
        .path_and_query(pq)
        .build()
        .ok()
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}
