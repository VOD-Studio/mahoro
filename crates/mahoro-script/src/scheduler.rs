//! Pure-Rust 5-field and 6-field cron expression parser, next-tick calculator,
//! and hot-reload-safe [`ScriptScheduler`] for `cron` and lifecycle `event` scripts.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use time::{Date, SignedDuration, Time, UtcDateTime, macros::utc_datetime};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::interceptor::{ScriptKind, ScriptMetricsSnapshot, ScriptTelemetry};
use crate::{
    ConsoleEntry, DEFAULT_CRON_SCRIPT_TIMEOUT_MS, ScriptCompat, ScriptInvocation,
    ScriptNotification, ScriptRuntime,
};

/// Kernel lifecycle event trigger for `type: event` scripts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LifecycleEvent {
    Startup,
    ConfigReloaded,
    NetworkChanged,
}

impl LifecycleEvent {
    /// Parses a lifecycle event name case-insensitively.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "startup" => Ok(Self::Startup),
            "config-reloaded" | "config_reloaded" => Ok(Self::ConfigReloaded),
            "network-changed" | "network_changed" | "network-change" => Ok(Self::NetworkChanged),
            other => Err(format!(
                "unsupported lifecycle event {other:?} (expected startup, config-reloaded, or network-changed)"
            )),
        }
    }

    /// Returns the canonical event name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::ConfigReloaded => "config-reloaded",
            Self::NetworkChanged => "network-changed",
        }
    }
}

/// Bitset-backed compiled 5-field or 6-field cron schedule.
///
/// - 5-field: `min hour dom month dow` (runs at second `0`)
/// - 6-field: `sec min hour dom month dow` (Surge/Loon format)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CronSchedule {
    expr: String,
    seconds: u64,
    minutes: u64,
    hours: u32,
    days_of_month: u32,
    dom_wildcard: bool,
    months: u16,
    days_of_week: u8,
    dow_wildcard: bool,
}

impl CronSchedule {
    /// Parses a 5-field or 6-field cron expression.
    pub fn parse(expr: &str) -> Result<Self, String> {
        let trimmed = expr.trim();
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        let (sec_str, min_str, hour_str, dom_str, month_str, dow_str) = match fields.as_slice() {
            [min, hour, dom, month, dow] => ("0", *min, *hour, *dom, *month, *dow),
            [sec, min, hour, dom, month, dow] => (*sec, *min, *hour, *dom, *month, *dow),
            _ => {
                return Err(format!(
                    "invalid cron expression {expr:?}: expected 5 or 6 whitespace-separated fields"
                ));
            }
        };

        let seconds = parse_field_u64(sec_str, 0, 59, None)?;
        let minutes = parse_field_u64(min_str, 0, 59, None)?;
        let hours = parse_field_u64(hour_str, 0, 23, None)? as u32;
        let dom_wildcard = dom_str == "*" || dom_str == "?";
        let days_of_month =
            parse_field_u64(if dom_str == "?" { "*" } else { dom_str }, 1, 31, None)? as u32;
        let months = parse_field_u64(month_str, 1, 12, Some(parse_month_alias))? as u16;
        let dow_wildcard = dow_str == "*" || dow_str == "?";
        let raw_dow = parse_field_u64(
            if dow_str == "?" { "*" } else { dow_str },
            0,
            7,
            Some(parse_dow_alias),
        )?;
        // Normalize Sunday `7` -> bit `0`.
        let mut days_of_week = (raw_dow & 0x7F) as u8;
        if (raw_dow & (1 << 7)) != 0 {
            days_of_week |= 1 << 0;
        }

        let schedule = Self {
            expr: trimmed.to_owned(),
            seconds,
            minutes,
            hours,
            days_of_month,
            dom_wildcard,
            months,
            days_of_week,
            dow_wildcard,
        };
        // Reject impossible calendar combinations (e.g. Feb 30 or Feb 31).
        let probe = utc_datetime!(2024-01-01 00:00);
        if schedule.next_after(probe).is_none() {
            return Err(format!(
                "cron expression {expr:?} never matches any valid calendar date"
            ));
        }
        Ok(schedule)
    }

    /// Returns the normalized cron expression string.
    #[must_use]
    pub fn expr(&self) -> &str {
        &self.expr
    }

    /// Computes the earliest UTC timestamp strictly after `after` matching this schedule.
    #[must_use]
    pub fn next_after(&self, after: UtcDateTime) -> Option<UtcDateTime> {
        let start = after
            .replace_nanosecond(0)
            .ok()?
            .checked_add(SignedDuration::SECOND)?;
        let mut date = start.date();
        while date.year() <= start.year() + 8 {
            let month = date.month();
            if self.months & (1 << month as u8) == 0 {
                // Skip the rest of this month, including leap days.
                date = date.replace_day(month.length(date.year())).ok()?;
            } else if self.matches_day(date) {
                let earliest = if date == start.date() {
                    start.time()
                } else {
                    Time::MIDNIGHT
                };
                if let Some(time) = self.time_at_or_after(earliest) {
                    return Some(UtcDateTime::new(date, time));
                }
            }
            date = date.next_day()?;
        }
        None
    }

    fn time_at_or_after(&self, earliest: Time) -> Option<Time> {
        let (first_hour, mut first_minute, mut first_second) = earliest.as_hms();
        for hour in matching_bits(u64::from(self.hours), first_hour) {
            if hour != first_hour {
                first_minute = 0;
                first_second = 0;
            }
            for minute in matching_bits(self.minutes, first_minute) {
                let from = if minute == first_minute {
                    first_second
                } else {
                    0
                };
                if let Some(second) = matching_bits(self.seconds, from).next() {
                    return Time::from_hms(hour, minute, second).ok();
                }
            }
        }
        None
    }

    fn matches_day(&self, date: Date) -> bool {
        let dom_match = (self.days_of_month & (1u32 << date.day())) != 0;
        let dow = date.weekday().number_days_from_sunday();
        let dow_match = (self.days_of_week & (1u8 << dow)) != 0;
        if !self.dom_wildcard && !self.dow_wildcard {
            dom_match || dow_match
        } else {
            dom_match && dow_match
        }
    }
}

fn matching_bits(mask: u64, from: u8) -> impl Iterator<Item = u8> {
    let mut remaining = mask & (u64::MAX << from);
    std::iter::from_fn(move || {
        if remaining == 0 {
            return None;
        }
        let bit = remaining.trailing_zeros() as u8;
        remaining &= remaining - 1;
        Some(bit)
    })
}

fn parse_field_u64(
    field: &str,
    min: u32,
    max: u32,
    alias: Option<fn(&str) -> Option<u32>>,
) -> Result<u64, String> {
    if field.is_empty() {
        return Err("empty cron field".to_owned());
    }
    let mut mask = 0u64;
    for part in field.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(format!("empty list item in cron field {field:?}"));
        }
        let (range_part, step) = match part.split_once('/') {
            Some((left, step_str)) => {
                let s = step_str
                    .parse::<u32>()
                    .map_err(|_| format!("invalid cron step {step_str:?} in {field:?}"))?;
                if s == 0 {
                    return Err(format!("cron step must be >= 1 in {field:?}"));
                }
                (left, s)
            }
            None => (part, 1),
        };

        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((a_str, b_str)) = range_part.split_once('-') {
            let a = parse_atom(a_str, min, max, alias)?;
            let b = parse_atom(b_str, min, max, alias)?;
            if a > b {
                return Err(format!("cron range start > end in {field:?}"));
            }
            (a, b)
        } else {
            let a = parse_atom(range_part, min, max, alias)?;
            let end = if part.contains('/') { max } else { a };
            (a, end)
        };

        let mut v = start;
        while v <= end {
            mask |= 1u64 << v;
            match v.checked_add(step) {
                Some(next) => v = next,
                None => break,
            }
        }
    }
    if mask == 0 {
        return Err(format!("cron field {field:?} matches no values"));
    }
    Ok(mask)
}

fn parse_atom(
    raw: &str,
    min: u32,
    max: u32,
    alias: Option<fn(&str) -> Option<u32>>,
) -> Result<u32, String> {
    let trimmed = raw.trim();
    if let Some(alias_fn) = alias
        && let Some(val) = alias_fn(trimmed)
    {
        return Ok(val);
    }
    let num = trimmed
        .parse::<u32>()
        .map_err(|_| format!("invalid cron token {raw:?}"))?;
    if num < min || num > max {
        return Err(format!("cron value {num} out of bounds ({min}..={max})"));
    }
    Ok(num)
}

fn parse_month_alias(raw: &str) -> Option<u32> {
    match raw.to_ascii_uppercase().as_str() {
        "JAN" => Some(1),
        "FEB" => Some(2),
        "MAR" => Some(3),
        "APR" => Some(4),
        "MAY" => Some(5),
        "JUN" => Some(6),
        "JUL" => Some(7),
        "AUG" => Some(8),
        "SEP" => Some(9),
        "OCT" => Some(10),
        "NOV" => Some(11),
        "DEC" => Some(12),
        _ => None,
    }
}

fn parse_dow_alias(raw: &str) -> Option<u32> {
    match raw.to_ascii_uppercase().as_str() {
        "SUN" => Some(0),
        "MON" => Some(1),
        "TUE" => Some(2),
        "WED" => Some(3),
        "THU" => Some(4),
        "FRI" => Some(5),
        "SAT" => Some(6),
        _ => None,
    }
}

/// Declarative specification of a `cron` or lifecycle `event` script.
#[derive(Clone, Debug)]
pub struct ScheduledScriptSpec {
    pub name: String,
    pub kind: ScriptKind,
    pub source_label: String,
    pub module: Option<String>,
    pub enabled: bool,
    pub cron: Option<String>,
    pub event: Option<LifecycleEvent>,
    pub code: String,
    pub compat: ScriptCompat,
    pub argument: String,
    pub timeout: Duration,
}

impl ScheduledScriptSpec {
    /// Constructs an enabled `cron` script with the default 30-second timeout.
    #[must_use]
    pub fn cron(name: impl Into<String>, expr: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: ScriptKind::Cron,
            source_label: "inline".to_owned(),
            module: None,
            enabled: true,
            cron: Some(expr.into()),
            event: None,
            code: code.into(),
            compat: ScriptCompat::Standard,
            argument: String::new(),
            timeout: Duration::from_millis(DEFAULT_CRON_SCRIPT_TIMEOUT_MS),
        }
    }

    /// Constructs an enabled lifecycle `event` script with the default 30-second timeout.
    #[must_use]
    pub fn event(name: impl Into<String>, event: LifecycleEvent, code: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: ScriptKind::Event,
            source_label: "inline".to_owned(),
            module: None,
            enabled: true,
            cron: None,
            event: Some(event),
            code: code.into(),
            compat: ScriptCompat::Standard,
            argument: String::new(),
            timeout: Duration::from_millis(DEFAULT_CRON_SCRIPT_TIMEOUT_MS),
        }
    }
}

/// Result returned by [`ScriptScheduler::run_script_now`] (reused by `POST /mitm/scripts/{name}/run`).
#[derive(Clone, Debug, Serialize)]
pub struct ManualRunResult {
    pub name: String,
    pub ok: bool,
    pub duration_ms: f64,
    pub error: Option<String>,
    pub logs: Vec<ConsoleEntry>,
    pub notifications: Vec<ScriptNotification>,
}

#[derive(Clone)]
struct RegisteredScheduledScript {
    spec: ScheduledScriptSpec,
    schedule: Option<CronSchedule>,
    telemetry: Arc<ScriptTelemetry>,
}

/// Managed scheduler for `cron` and lifecycle `event` JavaScript scripts.
///
/// Cancels all spawned cron tasks cleanly upon [`Self::shutdown`] or [`Drop`],
/// preventing leaked tasks across `PUT /configs` hot-reloads.
pub struct ScriptScheduler {
    runtime: Arc<dyn ScriptRuntime>,
    scripts: Vec<RegisteredScheduledScript>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    event_debounce: Duration,
    last_event_fire: Mutex<HashMap<LifecycleEvent, Instant>>,
}

impl fmt::Debug for ScriptScheduler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptScheduler")
            .field("scripts_len", &self.scripts.len())
            .finish_non_exhaustive()
    }
}

impl Drop for ScriptScheduler {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl ScriptScheduler {
    /// Compiles schedules and registers `specs` without starting background loops yet.
    ///
    /// Call [`Self::start`] inside a Tokio runtime to launch cron loops.
    pub fn new(
        runtime: Arc<dyn ScriptRuntime>,
        specs: Vec<ScheduledScriptSpec>,
    ) -> Result<Self, String> {
        let mut scripts = Vec::with_capacity(specs.len());
        let mut seen = HashSet::with_capacity(specs.len());

        for spec in specs {
            if spec.name.trim().is_empty() {
                return Err("scheduled script name must not be empty".to_owned());
            }
            if !seen.insert(spec.name.clone()) {
                return Err(format!("duplicate scheduled script name {:?}", spec.name));
            }
            let schedule = match spec.kind {
                ScriptKind::Cron => {
                    let expr = spec.cron.as_deref().ok_or_else(|| {
                        format!("cron script {:?}: missing cron expression", spec.name)
                    })?;
                    Some(CronSchedule::parse(expr)?)
                }
                ScriptKind::Event => {
                    if spec.event.is_none() {
                        return Err(format!("event script {:?}: missing event", spec.name));
                    }
                    None
                }
                other => {
                    return Err(format!(
                        "script {:?}: expected cron or event kind, got {}",
                        spec.name,
                        other.as_str()
                    ));
                }
            };
            let telemetry = Arc::new(ScriptTelemetry::new(
                spec.name.clone(),
                spec.kind,
                spec.source_label.clone(),
                spec.module.clone(),
                spec.enabled,
            ));
            scripts.push(RegisteredScheduledScript {
                spec,
                schedule,
                telemetry,
            });
        }

        let (shutdown_tx, _) = watch::channel(false);
        Ok(Self {
            runtime,
            scripts,
            shutdown_tx,
            tasks: Mutex::new(Vec::new()),
            event_debounce: Duration::from_millis(250),
            last_event_fire: Mutex::new(HashMap::new()),
        })
    }

    /// Configures the debounce interval applied to repeated lifecycle events.
    #[must_use]
    pub fn with_event_debounce(mut self, debounce: Duration) -> Self {
        self.event_debounce = debounce;
        self
    }

    /// Starts background cron loops on the active Tokio runtime.
    pub fn start(&self) {
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !tasks.is_empty() {
            return;
        }
        for script in &self.scripts {
            let Some(schedule) = script.schedule.clone() else {
                continue;
            };
            let runtime = Arc::clone(&self.runtime);
            let script = script.clone();
            let mut shutdown_rx = self.shutdown_tx.subscribe();
            let handle = tokio::spawn(async move {
                loop {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    let now = UtcDateTime::now();
                    let Some(next_tick) = schedule.next_after(now) else {
                        break;
                    };
                    let wait = (next_tick - now).unsigned_abs();
                    tokio::select! {
                        biased;
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        () = tokio::time::sleep(wait) => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            if script.telemetry.is_enabled() {
                                // Run sequentially per script so slow ticks never overlap.
                                let _ = execute_registered(&runtime, &script).await;
                            }
                        }
                    }
                }
            });
            tasks.push(handle);
        }
    }

    /// Cancels all running cron loops immediately (idempotent).
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for handle in tasks.drain(..) {
            handle.abort();
        }
    }

    /// Dispatches all enabled `event` scripts matching `event`, applying debouncing.
    ///
    /// Returns the number of matching scripts executed (`0` if debounced or none enabled).
    pub async fn trigger_event(&self, event: LifecycleEvent) -> usize {
        if !self.event_debounce.is_zero() {
            let now = Instant::now();
            let mut last = self
                .last_event_fire
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(prev) = last.get(&event)
                && now.saturating_duration_since(*prev) < self.event_debounce
            {
                return 0;
            }
            last.insert(event, now);
        }

        let mut fired = 0usize;
        for script in &self.scripts {
            if script.spec.kind == ScriptKind::Event
                && script.spec.event == Some(event)
                && script.telemetry.is_enabled()
            {
                let _ = execute_registered(&self.runtime, script).await;
                fired += 1;
            }
        }
        fired
    }

    /// Executes a named `cron` or `event` script immediately on demand (regardless of schedule).
    pub async fn run_script_now(&self, name: &str) -> Option<ManualRunResult> {
        let script = self.scripts.iter().find(|s| s.spec.name == name)?;
        Some(execute_registered(&self.runtime, script).await)
    }

    /// Returns telemetry snapshots for all registered `cron` and `event` scripts.
    #[must_use]
    pub fn summaries(&self) -> Vec<ScriptMetricsSnapshot> {
        self.scripts
            .iter()
            .map(|s| s.telemetry.snapshot())
            .collect()
    }

    /// Toggles runtime enabled state for the scheduled script matching `name`.
    pub fn set_enabled(&self, name: &str, enabled: bool) -> Option<ScriptMetricsSnapshot> {
        let script = self.scripts.iter().find(|s| s.spec.name == name)?;
        script.telemetry.set_enabled(enabled);
        Some(script.telemetry.snapshot())
    }
}

async fn execute_registered(
    runtime: &Arc<dyn ScriptRuntime>,
    script: &RegisteredScheduledScript,
) -> ManualRunResult {
    let inv = ScriptInvocation {
        name: script.spec.name.clone(),
        source: script.spec.code.clone(),
        compat: script.spec.compat,
        argument: script.spec.argument.clone(),
        timeout: Some(script.spec.timeout),
        request: None,
        response: None,
        binary_body_mode: false,
    };
    let start = Instant::now();
    match runtime.execute(inv).await {
        Ok(out) => {
            script.telemetry.record_success(out.duration_ms, &out.logs);
            ManualRunResult {
                name: script.spec.name.clone(),
                ok: true,
                duration_ms: out.duration_ms,
                error: None,
                logs: out.logs,
                notifications: out.notifications,
            }
        }
        Err(err) => {
            let dur = start.elapsed().as_secs_f64() * 1000.0;
            script.telemetry.record_error(dur, &err);
            ManualRunResult {
                name: script.spec.name.clone(),
                ok: false,
                duration_ms: dur,
                error: Some(err.to_string()),
                logs: err.logs().to_vec(),
                notifications: Vec::new(),
            }
        }
    }
}
