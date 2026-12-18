//! Sandboxed QuickJS-ng ([`rquickjs`]) implementation of [`crate::ScriptRuntime`].
//!
//! Runs every script invocation on a semaphore-bounded blocking worker thread (never on
//! Tokio's async network workers) with deterministic wall-clock interruption via
//! `set_interrupt_handler`, hard heap capping via `set_memory_limit`, and single-shot
//! `$done` completion across synchronous code, `Promise` microtasks, bounded `setTimeout`,
//! and async `$httpClient` / `$task.fetch` subrequests.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use mahoro_mitm::BoxFuture;
use rquickjs::function::Rest;
use rquickjs::{
    ArrayBuffer, CatchResultExt, Context, Ctx, Function, Object, Persistent, Runtime, TypedArray,
    Value,
};
use tokio::sync::Semaphore;

use crate::{
    ConsoleCallback, ConsoleEntry, ConsoleLevel, MAX_SCRIPT_TIMEOUT_MS, NotificationCallback,
    ScriptBody, ScriptCompat, ScriptDone, ScriptError, ScriptExecutionOutput, ScriptHostServices,
    ScriptHttpClient, ScriptHttpRequest, ScriptHttpResponse, ScriptInvocation, ScriptMutation,
    ScriptNotification, ScriptRequestInput, ScriptResponseInput, ScriptRuntime,
    ScriptRuntimeConfig, ShortCircuitResponse,
};

const QX_PRELUDE: &str = r#"
var $notify = function(title, subtitle, body, opts) {
    $notification.post(title || "", subtitle || "", body || "", opts);
};
var $prefs = {
    valueForKey: function(key) { return $persistentStore.read(key); },
    setValueForKey: function(val, key) { return $persistentStore.write(val, key); },
    removeValueForKey: function(key) { return $persistentStore.remove(key); }
};
var $task = {
    fetch: function(req) {
        return new Promise(function(resolve, reject) {
            var opts = typeof req === "string" ? { url: req, method: "GET" } : Object.assign({}, req);
            var method = (opts.method || "GET").toLowerCase();
            var fn = $httpClient[method] || $httpClient.get;
            fn(opts, function(error, response, data) {
                if (error) {
                    reject({ error: String(error) });
                } else {
                    var res = {
                        statusCode: response ? response.status : 0,
                        status: response ? response.status : 0,
                        headers: (response && response.headers) || {}
                    };
                    if (opts["binary-mode"] || opts.binaryMode) {
                        res.bodyBytes = data;
                    } else {
                        res.body = data;
                    }
                    resolve(res);
                }
            });
        });
    }
};
if (typeof $response === "object" && $response !== null) {
    Object.defineProperty($response, "statusCode", {
        get: function() { return $response.status; },
        set: function(v) { $response.status = v; },
        enumerable: true,
        configurable: true
    });
}
"#;

const HTTP_CLIENT_SHIM: &str = r#"
var $httpClient = (function() {
    function invoke(method, input, callback) {
        var opts = typeof input === "string" ? { url: input } : Object.assign({}, input || {});
        opts.method = method;
        __mahoro_http_request(opts, callback);
    }
    return {
        get: function(input, cb) { invoke("GET", input, cb); },
        post: function(input, cb) { invoke("POST", input, cb); },
        put: function(input, cb) { invoke("PUT", input, cb); },
        delete: function(input, cb) { invoke("DELETE", input, cb); },
        head: function(input, cb) { invoke("HEAD", input, cb); },
        patch: function(input, cb) { invoke("PATCH", input, cb); },
        options: function(input, cb) { invoke("OPTIONS", input, cb); }
    };
})();
"#;

/// Sandboxed QuickJS-ng script runtime backed by a concurrency-limited blocking worker pool.
pub struct QuickJsRuntime {
    config: ScriptRuntimeConfig,
    services: ScriptHostServices,
    concurrency: Arc<Semaphore>,
}

impl fmt::Debug for QuickJsRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuickJsRuntime")
            .field("config", &self.config)
            .field("services", &self.services)
            .finish()
    }
}

impl QuickJsRuntime {
    /// Creates a new [`QuickJsRuntime`] with `config` and host `services`.
    #[must_use]
    pub fn new(config: ScriptRuntimeConfig, services: ScriptHostServices) -> Self {
        let permits = config.max_concurrency.max(1);
        Self {
            config,
            services,
            concurrency: Arc::new(Semaphore::new(permits)),
        }
    }

    /// Returns the runtime's resource configuration.
    #[must_use]
    pub fn config(&self) -> &ScriptRuntimeConfig {
        &self.config
    }
}

impl ScriptRuntime for QuickJsRuntime {
    fn execute<'a>(
        &'a self,
        invocation: ScriptInvocation,
    ) -> BoxFuture<'a, Result<ScriptExecutionOutput, ScriptError>> {
        let config = self.config.clone();
        let services = self.services.clone();
        let concurrency = Arc::clone(&self.concurrency);

        Box::pin(async move {
            let timeout = invocation.timeout.unwrap_or(config.default_timeout).clamp(
                Duration::from_millis(1),
                Duration::from_millis(MAX_SCRIPT_TIMEOUT_MS),
            );

            let permit = tokio::time::timeout(timeout, concurrency.acquire_owned())
                .await
                .map_err(|_| ScriptError::Timeout {
                    timeout_ms: timeout.as_millis() as u64,
                    logs: Vec::new(),
                })?
                .map_err(|_| ScriptError::Runtime("script concurrency pool closed".to_owned()))?;

            let tokio_handle = tokio::runtime::Handle::current();
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                run_on_worker(invocation, config, services, timeout, tokio_handle)
            })
            .await
            .map_err(|error| ScriptError::Runtime(format!("script worker join error: {error}")))?
        })
    }
}

struct PendingTimer {
    fire_at: Instant,
    callback: Persistent<Function<'static>>,
}

struct HttpCompletion {
    id: u64,
    binary_mode: bool,
    result: Result<ScriptHttpResponse, String>,
}

struct InvocationState {
    script_name: String,
    done: Option<ScriptDone>,
    logs: Vec<ConsoleEntry>,
    notifications: Vec<ScriptNotification>,
    max_console_logs: usize,
    max_timers: usize,
    max_subrequests: usize,
    next_timer_id: u64,
    timers: HashMap<u64, PendingTimer>,
    next_http_id: u64,
    subrequests_used: usize,
    pending_http: HashMap<u64, Persistent<Function<'static>>>,
    on_notification: Option<NotificationCallback>,
    on_console: Option<ConsoleCallback>,
}

type SharedState = Rc<RefCell<InvocationState>>;

impl InvocationState {
    fn push_log(&mut self, level: ConsoleLevel, message: String) {
        let entry = ConsoleEntry {
            level,
            message,
            timestamp_unix_ms: current_unix_ms(),
        };
        if let Some(cb) = &self.on_console {
            cb(&self.script_name, &entry);
        }
        if self.logs.len() < self.max_console_logs {
            self.logs.push(entry);
        }
    }

    fn push_notification(&mut self, note: ScriptNotification) {
        if let Some(cb) = &self.on_notification {
            cb(&note);
        }
        self.notifications.push(note);
    }
}

fn run_on_worker(
    invocation: ScriptInvocation,
    config: ScriptRuntimeConfig,
    services: ScriptHostServices,
    timeout: Duration,
    tokio_handle: tokio::runtime::Handle,
) -> Result<ScriptExecutionOutput, ScriptError> {
    let timed_out = Arc::new(AtomicBool::new(false));

    let runtime = Runtime::new()
        .map_err(|error| ScriptError::Runtime(format!("create QuickJS runtime: {error}")))?;
    runtime.set_memory_limit(config.max_memory_bytes);
    runtime.set_max_stack_size(config.max_stack_bytes);

    let context = Context::full(&runtime)
        .map_err(|error| ScriptError::Runtime(format!("create QuickJS context: {error}")))?;

    let state: SharedState = Rc::new(RefCell::new(InvocationState {
        script_name: invocation.name.clone(),
        done: None,
        logs: Vec::new(),
        notifications: Vec::new(),
        max_console_logs: config.max_console_logs,
        max_timers: config.max_timers,
        max_subrequests: config.max_subrequests,
        next_timer_id: 1,
        timers: HashMap::new(),
        next_http_id: 1,
        subrequests_used: 0,
        pending_http: HashMap::new(),
        on_notification: services.on_notification.clone(),
        on_console: services.on_console.clone(),
    }));

    let (http_tx, http_rx) = mpsc::channel::<HttpCompletion>();
    let shared_deadline = Rc::new(Cell::new(Instant::now() + timeout));

    // Phase 1a: Install trusted host globals and optional QX prelude BEFORE arming the
    // user-script deadline/interrupt handler so cold-start context setup on loaded hosts
    // never trips the per-invocation timeout prematurely.
    let setup_result: Result<(), ScriptError> = context.with(|ctx| {
        install_globals(
            &ctx,
            &invocation,
            &state,
            &services,
            Rc::clone(&shared_deadline),
            &tokio_handle,
            &http_tx,
        )
        .map_err(|error| ScriptError::Runtime(format!("install JS host bindings: {error}")))?;

        if invocation.compat == ScriptCompat::Qx {
            eval_checked(&ctx, QX_PRELUDE, &timed_out, timeout, &config, &state)?;
        }
        Ok(())
    });
    if let Err(err) = setup_result {
        clear_persistent_handles(&state);
        return Err(err);
    }

    // Arm the wall-clock deadline and QuickJS interrupt handler right before untrusted JS runs.
    let started_at = Instant::now();
    let deadline = started_at + timeout;
    shared_deadline.set(deadline);
    let timed_out_flag = Arc::clone(&timed_out);
    runtime.set_interrupt_handler(Some(Box::new(move || {
        if Instant::now() >= deadline {
            timed_out_flag.store(true, Ordering::Relaxed);
            true
        } else {
            false
        }
    })));

    // Phase 1b: Evaluate untrusted user script source.
    let eval_result: Result<(), ScriptError> = context.with(|ctx| {
        eval_checked(
            &ctx,
            &invocation.source,
            &timed_out,
            timeout,
            &config,
            &state,
        )
    });

    if let Err(err) = eval_result {
        clear_persistent_handles(&state);
        return Err(err);
    }

    // Phase 2: Pump Promise microtasks, due timers, and async `$httpClient` completions
    // until `$done(...)` is called, all async work drains, or `deadline` expires.
    loop {
        if let Err(err) = pump_jobs(&runtime, &context, &timed_out, timeout, &config, &state) {
            clear_persistent_handles(&state);
            return Err(err);
        }

        let (is_done, next_timer, has_pending_http) = {
            let guard = state.borrow();
            let next_timer = guard.timers.values().map(|t| t.fire_at).min();
            (
                guard.done.is_some(),
                next_timer,
                !guard.pending_http.is_empty(),
            )
        };

        if is_done {
            break;
        }
        if next_timer.is_none() && !has_pending_http {
            break;
        }

        let now = Instant::now();
        if now >= deadline {
            clear_persistent_handles(&state);
            let logs = take_logs(&state);
            return Err(ScriptError::Timeout {
                timeout_ms: timeout.as_millis() as u64,
                logs,
            });
        }

        // Fire all due timers immediately before sleeping.
        let due_callbacks = pop_due_timers(&state, now);
        if !due_callbacks.is_empty() {
            let timer_res = context.with(|ctx| {
                for persistent_fn in due_callbacks {
                    if is_done_set(&state) {
                        break;
                    }
                    let func: Function<'_> = persistent_fn
                        .restore(&ctx)
                        .map_err(|e| ScriptError::Runtime(e.to_string()))?;
                    let call_res: rquickjs::Result<Value<'_>> = func.call(());
                    if let Err(err) = call_res.catch(&ctx) {
                        return Err(classify_js_error(err, &timed_out, timeout, &config, &state));
                    }
                }
                Ok(())
            });
            if let Err(err) = timer_res {
                clear_persistent_handles(&state);
                return Err(err);
            }
            continue;
        }

        let wake_at = next_timer.map_or(deadline, |t| t.min(deadline));
        let wait_dur = wake_at.saturating_duration_since(Instant::now());
        match http_rx.recv_timeout(wait_dur) {
            Ok(completion) => {
                let cb_res = deliver_http_completion(
                    &context, completion, &timed_out, timeout, &config, &state,
                );
                if let Err(err) = cb_res {
                    clear_persistent_handles(&state);
                    return Err(err);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Loop top will check deadline and fire due timers.
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                break;
            }
        }
    }

    clear_persistent_handles(&state);

    let duration_ms = started_at.elapsed().as_secs_f64() * 1000.0;
    let mut guard = state.borrow_mut();
    Ok(ScriptExecutionOutput {
        done: guard.done.take().unwrap_or(ScriptDone::PassThrough),
        duration_ms,
        logs: std::mem::take(&mut guard.logs),
        notifications: std::mem::take(&mut guard.notifications),
        subrequests_used: guard.subrequests_used,
    })
}

fn clear_persistent_handles(state: &SharedState) {
    let mut guard = state.borrow_mut();
    guard.timers.clear();
    guard.pending_http.clear();
}

fn take_logs(state: &SharedState) -> Vec<ConsoleEntry> {
    std::mem::take(&mut state.borrow_mut().logs)
}

fn is_done_set(state: &SharedState) -> bool {
    state.borrow().done.is_some()
}

fn pop_due_timers(state: &SharedState, now: Instant) -> Vec<Persistent<Function<'static>>> {
    let mut guard = state.borrow_mut();
    let mut due_ids: Vec<(Instant, u64)> = guard
        .timers
        .iter()
        .filter_map(|(&id, timer)| (timer.fire_at <= now).then_some((timer.fire_at, id)))
        .collect();
    due_ids.sort_by_key(|&(at, id)| (at, id));
    due_ids
        .into_iter()
        .filter_map(|(_, id)| guard.timers.remove(&id).map(|t| t.callback))
        .collect()
}

fn pump_jobs(
    runtime: &Runtime,
    context: &Context,
    timed_out: &AtomicBool,
    timeout: Duration,
    config: &ScriptRuntimeConfig,
    state: &SharedState,
) -> Result<(), ScriptError> {
    if !runtime.is_job_pending() || is_done_set(state) {
        return Ok(());
    }
    context.with(|ctx| {
        if let Err(job_err) = ctx.drain_jobs() {
            let fallback = job_err.to_string();
            let caught = job_err
                .into_value(&ctx)
                .unwrap_or_else(|_| Value::new_undefined(ctx.clone()));
            return Err(classify_caught_value(
                &ctx, caught, &fallback, timed_out, timeout, config, state,
            ));
        }
        Ok(())
    })
}

fn eval_checked(
    ctx: &Ctx<'_>,
    code: &str,
    timed_out: &AtomicBool,
    timeout: Duration,
    config: &ScriptRuntimeConfig,
    state: &SharedState,
) -> Result<(), ScriptError> {
    if let Err(caught) = ctx.eval::<Value<'_>, _>(code).catch(ctx) {
        return Err(classify_js_error(caught, timed_out, timeout, config, state));
    }
    Ok(())
}

fn deliver_http_completion(
    context: &Context,
    completion: HttpCompletion,
    timed_out: &AtomicBool,
    timeout: Duration,
    config: &ScriptRuntimeConfig,
    state: &SharedState,
) -> Result<(), ScriptError> {
    let callback = state.borrow_mut().pending_http.remove(&completion.id);
    let Some(persistent_fn) = callback else {
        return Ok(());
    };
    context.with(|ctx| {
        let func: Function<'_> = persistent_fn
            .restore(&ctx)
            .map_err(|e| ScriptError::Runtime(e.to_string()))?;
        let call_res: rquickjs::Result<Value<'_>> = match completion.result {
            Err(err_msg) => func.call((
                err_msg,
                Value::new_null(ctx.clone()),
                Value::new_null(ctx.clone()),
            )),
            Ok(resp) => {
                let resp_obj =
                    Object::new(ctx.clone()).map_err(|e| ScriptError::Runtime(e.to_string()))?;
                resp_obj
                    .set("status", i32::from(resp.status))
                    .map_err(|e| ScriptError::Runtime(e.to_string()))?;
                let hdr_obj =
                    Object::new(ctx.clone()).map_err(|e| ScriptError::Runtime(e.to_string()))?;
                for (k, v) in resp.headers {
                    hdr_obj
                        .set(k, v)
                        .map_err(|e| ScriptError::Runtime(e.to_string()))?;
                }
                resp_obj
                    .set("headers", hdr_obj)
                    .map_err(|e| ScriptError::Runtime(e.to_string()))?;

                if completion.binary_mode {
                    let ta = TypedArray::<u8>::new(ctx.clone(), resp.body.as_ref())
                        .map_err(|e| ScriptError::Runtime(e.to_string()))?;
                    func.call((Value::new_null(ctx.clone()), resp_obj, ta))
                } else {
                    let text = String::from_utf8_lossy(resp.body.as_ref()).into_owned();
                    func.call((Value::new_null(ctx.clone()), resp_obj, text))
                }
            }
        };
        if let Err(err) = call_res.catch(&ctx) {
            return Err(classify_js_error(err, timed_out, timeout, config, state));
        }
        Ok(())
    })
}

fn classify_js_error(
    caught: rquickjs::CaughtError<'_>,
    timed_out: &AtomicBool,
    timeout: Duration,
    config: &ScriptRuntimeConfig,
    state: &SharedState,
) -> ScriptError {
    let logs = take_logs(state);
    if timed_out.load(Ordering::Relaxed) {
        return ScriptError::Timeout {
            timeout_ms: timeout.as_millis() as u64,
            logs,
        };
    }
    let message = format!("{caught}");
    if is_oom_message(&message) {
        return ScriptError::MemoryLimit {
            limit_bytes: config.max_memory_bytes,
            logs,
        };
    }
    if message.contains("interrupted") {
        return ScriptError::Timeout {
            timeout_ms: timeout.as_millis() as u64,
            logs,
        };
    }
    ScriptError::Exception { message, logs }
}

fn classify_caught_value<'js>(
    ctx: &Ctx<'js>,
    caught: Value<'js>,
    fallback: &str,
    timed_out: &AtomicBool,
    timeout: Duration,
    config: &ScriptRuntimeConfig,
    state: &SharedState,
) -> ScriptError {
    let logs = take_logs(state);
    if timed_out.load(Ordering::Relaxed) {
        return ScriptError::Timeout {
            timeout_ms: timeout.as_millis() as u64,
            logs,
        };
    }
    let message = if caught.is_undefined() || caught.is_null() {
        fallback.to_owned()
    } else {
        format_js_value(ctx, caught)
    };
    if is_oom_message(&message) {
        return ScriptError::MemoryLimit {
            limit_bytes: config.max_memory_bytes,
            logs,
        };
    }
    if message.contains("interrupted") {
        return ScriptError::Timeout {
            timeout_ms: timeout.as_millis() as u64,
            logs,
        };
    }
    ScriptError::Exception { message, logs }
}

fn is_oom_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("out of memory") || lower.contains("memory limit")
}

fn install_globals(
    ctx: &Ctx<'_>,
    invocation: &ScriptInvocation,
    state: &SharedState,
    services: &ScriptHostServices,
    deadline: Rc<Cell<Instant>>,
    tokio_handle: &tokio::runtime::Handle,
    http_tx: &mpsc::Sender<HttpCompletion>,
) -> rquickjs::Result<()> {
    let globals = ctx.globals();

    // 1. `$argument`
    globals.set("$argument", invocation.argument.as_str())?;

    // 2. `$environment`
    let env_obj = Object::new(ctx.clone())?;
    env_obj.set("system", std::env::consts::OS)?;
    env_obj.set("system-version", "")?;
    env_obj.set("mahoro-version", env!("CARGO_PKG_VERSION"))?;
    env_obj.set("surge-build", "2000")?;
    env_obj.set("surge-version", "5.0.0")?;
    env_obj.set("language", "en")?;
    globals.set("$environment", env_obj)?;

    // 3. `console.{log, warn, error}`
    let console_obj = Object::new(ctx.clone())?;
    for (method_name, level) in [
        ("log", ConsoleLevel::Log),
        ("info", ConsoleLevel::Log),
        ("warn", ConsoleLevel::Warn),
        ("error", ConsoleLevel::Error),
    ] {
        let state_ref = Rc::clone(state);
        let f = Function::new(ctx.clone(), move |args: Rest<Value<'_>>| {
            let parts: Vec<String> = args
                .0
                .into_iter()
                .map(|v| {
                    let c = v.ctx().clone();
                    format_js_value(&c, v)
                })
                .collect();
            state_ref.borrow_mut().push_log(level, parts.join(" "));
        })?;
        console_obj.set(method_name, f)?;
    }
    globals.set("console", console_obj)?;

    // 4. `$notification.post(title, subtitle, body, opts?)`
    let notif_obj = Object::new(ctx.clone())?;
    {
        let state_ref = Rc::clone(state);
        let post_fn = Function::new(ctx.clone(), move |args: Rest<Value<'_>>| {
            let vals = args.0;
            let title = vals
                .first()
                .map(|v| {
                    let c = v.ctx().clone();
                    format_js_value(&c, v.clone())
                })
                .unwrap_or_default();
            let subtitle = vals
                .get(1)
                .map(|v| {
                    let c = v.ctx().clone();
                    format_js_value(&c, v.clone())
                })
                .unwrap_or_default();
            let body = vals
                .get(2)
                .map(|v| {
                    let c = v.ctx().clone();
                    format_js_value(&c, v.clone())
                })
                .unwrap_or_default();
            let url = vals.get(3).and_then(|v| {
                if let Some(s) = v.as_string() {
                    s.to_string().ok()
                } else if let Some(obj) = v.as_object() {
                    obj.get::<_, String>("url")
                        .ok()
                        .or_else(|| obj.get::<_, String>("open-url").ok())
                } else {
                    None
                }
            });
            state_ref
                .borrow_mut()
                .push_notification(ScriptNotification {
                    title,
                    subtitle,
                    body,
                    url,
                });
        })?;
        notif_obj.set("post", post_fn)?;
    }
    globals.set("$notification", notif_obj)?;

    // 5. `$persistentStore.{read, write, remove}`
    let store_obj = Object::new(ctx.clone())?;
    {
        let store = services.store.clone();
        let read_fn = Function::new(ctx.clone(), move |key: String| -> Option<String> {
            store.as_ref().and_then(|s| s.read(&key))
        })?;
        store_obj.set("read", read_fn)?;
    }
    {
        let store = services.store.clone();
        // Surge/Loon signature: `$persistentStore.write(value, key) -> bool`
        let write_fn = Function::new(ctx.clone(), move |val: Value<'_>, key: String| -> bool {
            let Some(store) = store.as_ref() else {
                return false;
            };
            if val.is_null() || val.is_undefined() {
                return store.remove(&key);
            }
            let text = if let Some(s) = val.as_string() {
                s.to_string().unwrap_or_default()
            } else if let Some(b) = val.as_bool() {
                b.to_string()
            } else if let Some(n) = val.as_int() {
                n.to_string()
            } else if let Some(f) = val.as_float() {
                f.to_string()
            } else {
                return false;
            };
            store.write(&key, &text)
        })?;
        store_obj.set("write", write_fn)?;
    }
    {
        let store = services.store.clone();
        let remove_fn = Function::new(ctx.clone(), move |key: String| -> bool {
            store.as_ref().is_some_and(|s| s.remove(&key))
        })?;
        store_obj.set("remove", remove_fn)?;
    }
    globals.set("$persistentStore", store_obj)?;

    // 6. `$done(result?)` — single-shot completion callback
    {
        let state_ref = Rc::clone(state);
        let done_fn = Function::new(ctx.clone(), move |args: Rest<Value<'_>>| {
            if state_ref.borrow().done.is_some() {
                return;
            }
            let parsed = match args.0.into_iter().next() {
                None => ScriptDone::PassThrough,
                Some(val) if val.is_undefined() || val.is_null() => ScriptDone::PassThrough,
                Some(val) => {
                    let c = val.ctx().clone();
                    parse_done_value(&c, val)
                }
            };
            state_ref.borrow_mut().done = Some(parsed);
        })?;
        globals.set("$done", done_fn)?;
    }

    // 7. Bounded `setTimeout(fn, delayMs?)` and `clearTimeout(id)`
    {
        let state_ref = Rc::clone(state);
        let timer_deadline = Rc::clone(&deadline);
        let set_timeout = Function::new(ctx.clone(), move |args: Rest<Value<'_>>| -> u64 {
            let mut iter = args.0.into_iter();
            let Some(first) = iter.next() else {
                return 0;
            };
            let c = first.ctx().clone();
            let Some(func) = first.into_function() else {
                return 0;
            };
            let delay_ms = iter
                .next()
                .and_then(|v| v.as_number())
                .map(|n| n.max(0.0) as u64)
                .unwrap_or(0);
            let mut guard = state_ref.borrow_mut();
            if guard.timers.len() >= guard.max_timers {
                return 0;
            }
            let id = guard.next_timer_id;
            guard.next_timer_id = guard.next_timer_id.saturating_add(1);
            let now = Instant::now();
            let current_deadline = timer_deadline.get();
            let fire_at = now
                .checked_add(Duration::from_millis(delay_ms))
                .unwrap_or(current_deadline)
                .min(current_deadline);
            let persistent = Persistent::save(&c, func);
            guard.timers.insert(
                id,
                PendingTimer {
                    fire_at,
                    callback: persistent,
                },
            );
            id
        })?;
        globals.set("setTimeout", set_timeout)?;
    }
    {
        let state_ref = Rc::clone(state);
        let clear_timeout = Function::new(ctx.clone(), move |id: Option<u64>| {
            if let Some(id) = id {
                state_ref.borrow_mut().timers.remove(&id);
            }
        })?;
        globals.set("clearTimeout", clear_timeout)?;
    }

    // 8. `$httpClient` bridge backed by `ScriptHttpClient` on Tokio
    {
        let state_ref = Rc::clone(state);
        let http_client = services.http_client.clone();
        let handle = tokio_handle.clone();
        let tx = http_tx.clone();
        let http_deadline = Rc::clone(&deadline);
        let http_bridge = Function::new(ctx.clone(), move |args: Rest<Value<'_>>| {
            let mut iter = args.0.into_iter();
            let Some(opts_val) = iter.next() else {
                return;
            };
            let Some(cb_val) = iter.next() else {
                return;
            };
            let c = cb_val.ctx().clone();
            let Some(cb_fn) = cb_val.into_function() else {
                return;
            };
            let parsed_req = match parse_http_request(&c, opts_val, http_deadline.get()) {
                Ok(req) => req,
                Err(msg) => {
                    let _ = cb_fn.call::<_, Value<'_>>((
                        msg,
                        Value::new_null(c.clone()),
                        Value::new_null(c),
                    ));
                    return;
                }
            };
            let Some(client) = http_client.as_ref() else {
                let _ = cb_fn.call::<_, Value<'_>>((
                    "$httpClient is unavailable in this execution context".to_owned(),
                    Value::new_null(c.clone()),
                    Value::new_null(c),
                ));
                return;
            };

            let req_id = {
                let mut guard = state_ref.borrow_mut();
                if guard.subrequests_used >= guard.max_subrequests {
                    let msg = format!(
                        "$httpClient subrequest limit exceeded (max {})",
                        guard.max_subrequests
                    );
                    drop(guard);
                    let _ = cb_fn.call::<_, Value<'_>>((
                        msg,
                        Value::new_null(c.clone()),
                        Value::new_null(c),
                    ));
                    return;
                }
                guard.subrequests_used += 1;
                let id = guard.next_http_id;
                guard.next_http_id += 1;
                guard.pending_http.insert(id, Persistent::save(&c, cb_fn));
                id
            };

            let binary_mode = parsed_req.binary_mode;
            let client_arc: Arc<dyn ScriptHttpClient> = Arc::clone(client);
            let tx_clone = tx.clone();
            handle.spawn(async move {
                let result = client_arc.fetch(parsed_req).await;
                let _ = tx_clone.send(HttpCompletion {
                    id: req_id,
                    binary_mode,
                    result,
                });
            });
        })?;
        globals.set("__mahoro_http_request", http_bridge)?;
        let _: Value<'_> = ctx.eval(HTTP_CLIENT_SHIM)?;
    }

    // 9. `$request` and `$response`
    if let Some(req) = &invocation.request {
        globals.set(
            "$request",
            build_request_object(ctx, req, invocation.binary_body_mode)?,
        )?;
    }
    if let Some(resp) = &invocation.response {
        globals.set(
            "$response",
            build_response_object(ctx, resp, invocation.binary_body_mode)?,
        )?;
    }

    Ok(())
}

fn build_request_object<'js>(
    ctx: &Ctx<'js>,
    req: &ScriptRequestInput,
    binary_mode: bool,
) -> rquickjs::Result<Object<'js>> {
    let obj = Object::new(ctx.clone())?;
    obj.set("url", req.url.as_str())?;
    obj.set("method", req.method.as_str())?;
    let headers_obj = Object::new(ctx.clone())?;
    for (k, v) in &req.headers {
        headers_obj.set(k.as_str(), v.as_str())?;
    }
    obj.set("headers", headers_obj)?;
    if let Some(body) = &req.body {
        attach_body_field(ctx, &obj, body, binary_mode)?;
    }
    Ok(obj)
}

fn build_response_object<'js>(
    ctx: &Ctx<'js>,
    resp: &ScriptResponseInput,
    binary_mode: bool,
) -> rquickjs::Result<Object<'js>> {
    let obj = Object::new(ctx.clone())?;
    obj.set("status", i32::from(resp.status))?;
    let headers_obj = Object::new(ctx.clone())?;
    for (k, v) in &resp.headers {
        headers_obj.set(k.as_str(), v.as_str())?;
    }
    obj.set("headers", headers_obj)?;
    if let Some(body) = &resp.body {
        attach_body_field(ctx, &obj, body, binary_mode)?;
    }
    Ok(obj)
}

fn attach_body_field<'js>(
    ctx: &Ctx<'js>,
    obj: &Object<'js>,
    body: &ScriptBody,
    binary_mode: bool,
) -> rquickjs::Result<()> {
    match body {
        ScriptBody::Text(text) => {
            if binary_mode {
                let ta = TypedArray::<u8>::new(ctx.clone(), text.as_bytes())?;
                obj.set("bodyBytes", ta)?;
            } else {
                obj.set("body", text.as_str())?;
            }
        }
        ScriptBody::Bytes(bytes) => {
            let ta = TypedArray::<u8>::new(ctx.clone(), bytes.as_ref())?;
            obj.set("bodyBytes", ta)?;
            if !binary_mode {
                let text = String::from_utf8_lossy(bytes.as_ref()).into_owned();
                obj.set("body", text)?;
            }
        }
    }
    Ok(())
}

fn parse_done_value<'js>(ctx: &Ctx<'js>, val: Value<'js>) -> ScriptDone {
    let Some(obj) = val.into_object() else {
        return ScriptDone::PassThrough;
    };

    // Check `{ response: { status, headers, body | bodyBytes } }` for pre-dial short-circuit.
    if let Ok(resp_val) = obj.get::<_, Value<'_>>("response")
        && let Some(resp_obj) = resp_val.into_object()
    {
        let status = extract_status(&resp_obj).unwrap_or(200);
        let headers = extract_headers(&resp_obj).unwrap_or_default();
        let body = extract_body(ctx, &resp_obj)
            .map(ScriptBody::into_bytes)
            .unwrap_or_default();
        return ScriptDone::ShortCircuit(ShortCircuitResponse {
            status,
            headers,
            body,
        });
    }

    let url = obj
        .get::<_, Value<'_>>("url")
        .ok()
        .and_then(|v| v.as_string().and_then(|s| s.to_string().ok()));
    let status = extract_status(&obj);
    let headers = extract_headers(&obj);
    let body = extract_body(ctx, &obj);

    if url.is_none() && status.is_none() && headers.is_none() && body.is_none() {
        ScriptDone::PassThrough
    } else {
        ScriptDone::Mutate(ScriptMutation {
            url,
            status,
            headers,
            body,
        })
    }
}

fn extract_status(obj: &Object<'_>) -> Option<u16> {
    for key in ["status", "statusCode"] {
        if let Ok(val) = obj.get::<_, Value<'_>>(key) {
            if let Some(n) = val.as_int()
                && (100..=599).contains(&n)
            {
                return Some(n as u16);
            }
            if let Some(f) = val.as_float()
                && (100.0..=599.0).contains(&f)
            {
                return Some(f as u16);
            }
            if let Some(s) = val.as_string()
                && let Ok(text) = s.to_string()
            {
                // Supports both `"200"` and Quantumult X `"HTTP/1.1 200 OK"`.
                for token in text.split_whitespace() {
                    if let Ok(code) = token.parse::<u16>()
                        && (100..=599).contains(&code)
                    {
                        return Some(code);
                    }
                }
            }
        }
    }
    None
}

fn extract_headers(obj: &Object<'_>) -> Option<BTreeMap<String, String>> {
    let val = obj.get::<_, Value<'_>>("headers").ok()?;
    let hdr_obj = val.into_object()?;
    let mut map = BTreeMap::new();
    for entry in hdr_obj.props::<String, Value<'_>>() {
        if let Ok((k, v)) = entry
            && !v.is_undefined()
            && !v.is_null()
        {
            let value_str = if let Some(s) = v.as_string() {
                s.to_string().unwrap_or_default()
            } else if let Some(n) = v.as_int() {
                n.to_string()
            } else if let Some(b) = v.as_bool() {
                b.to_string()
            } else {
                continue;
            };
            map.insert(k, value_str);
        }
    }
    Some(map)
}

fn extract_body<'js>(ctx: &Ctx<'js>, obj: &Object<'js>) -> Option<ScriptBody> {
    if let Ok(val) = obj.get::<_, Value<'js>>("bodyBytes")
        && let Some(bytes) = extract_uint8_bytes(ctx, val)
    {
        return Some(ScriptBody::Bytes(bytes));
    }
    if let Ok(val) = obj.get::<_, Value<'js>>("body") {
        if let Some(s) = val.as_string()
            && let Ok(text) = s.to_string()
        {
            return Some(ScriptBody::Text(text));
        }
        if let Some(bytes) = extract_uint8_bytes(ctx, val) {
            return Some(ScriptBody::Bytes(bytes));
        }
    }
    None
}

fn extract_uint8_bytes<'js>(_ctx: &Ctx<'js>, val: Value<'js>) -> Option<Bytes> {
    if let Ok(ta) = TypedArray::<u8>::from_value(val.clone()) {
        return read_typed_array_bytes(&ta);
    }
    if let Some(ab) = ArrayBuffer::from_value(val)
        && let Ok(ta) = TypedArray::<u8>::from_arraybuffer(ab)
    {
        return read_typed_array_bytes(&ta);
    }
    None
}

fn read_typed_array_bytes(ta: &TypedArray<'_, u8>) -> Option<Bytes> {
    let len = u32::try_from(ta.len()).ok()?;
    let mut out = Vec::with_capacity(len as usize);
    let obj = ta.as_object();
    for i in 0..len {
        out.push(obj.get::<u32, u8>(i).ok()?);
    }
    Some(Bytes::from(out))
}

fn parse_http_request<'js>(
    ctx: &Ctx<'js>,
    opts_val: Value<'js>,
    deadline: Instant,
) -> Result<ScriptHttpRequest, String> {
    let Some(obj) = opts_val.into_object() else {
        return Err("$httpClient requires a URL string or options object".to_owned());
    };
    let url = obj
        .get::<_, String>("url")
        .map_err(|_| "$httpClient options missing required `url`".to_owned())?;
    let method = obj
        .get::<_, String>("method")
        .unwrap_or_else(|_| "GET".to_owned())
        .to_ascii_uppercase();
    let headers = extract_headers(&obj)
        .unwrap_or_default()
        .into_iter()
        .collect();
    let body = extract_body(ctx, &obj)
        .map(ScriptBody::into_bytes)
        .unwrap_or_default();
    let policy = obj
        .get::<_, Value<'_>>("policy")
        .ok()
        .and_then(|v| v.as_string().and_then(|s| s.to_string().ok()))
        .filter(|s| !s.trim().is_empty());
    let insecure = obj
        .get::<_, Value<'_>>("insecure")
        .ok()
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let binary_mode = obj
        .get::<_, Value<'_>>("binary-mode")
        .ok()
        .and_then(|v| v.as_bool())
        .or_else(|| {
            obj.get::<_, Value<'_>>("binaryMode")
                .ok()
                .and_then(|v| v.as_bool())
        })
        .unwrap_or(false);

    let remaining = deadline.saturating_duration_since(Instant::now());
    let requested_timeout = obj
        .get::<_, Value<'_>>("timeout")
        .ok()
        .and_then(|v| v.as_number())
        .filter(|&n| n > 0.0)
        .map(Duration::from_secs_f64);
    let timeout = requested_timeout
        .map_or(remaining, |req_t| req_t.min(remaining))
        .max(Duration::from_millis(1));

    Ok(ScriptHttpRequest {
        method,
        url,
        headers,
        body,
        timeout,
        policy,
        insecure,
        binary_mode,
    })
}

fn format_js_value<'js>(ctx: &Ctx<'js>, val: Value<'js>) -> String {
    if val.is_undefined() {
        return "undefined".to_owned();
    }
    if val.is_null() {
        return "null".to_owned();
    }
    if let Some(s) = val.as_string()
        && let Ok(text) = s.to_string()
    {
        return text;
    }
    if let Some(b) = val.as_bool() {
        return b.to_string();
    }
    if let Some(i) = val.as_int() {
        return i.to_string();
    }
    if let Some(f) = val.as_float() {
        return f.to_string();
    }
    if let Ok(Some(json_str)) = ctx.json_stringify(val.clone())
        && let Ok(text) = json_str.to_string()
    {
        return text;
    }
    if let Ok(coerced) = val.get::<String>() {
        return coerced;
    }
    "[object]".to_owned()
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}
