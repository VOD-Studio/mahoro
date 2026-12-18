//! Pure-Rust 5-field and 6-field cron expression parser, next-tick calculator,
//! and hot-reload-safe [`ScriptScheduler`] for `cron` and lifecycle `event` scripts.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Datelike, NaiveDate, TimeZone, Timelike, Utc};
use serde::Serialize;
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
        let probe = Utc
            .with_ymd_and_hms(2024, 1, 1, 0, 0, 0)
            .single()
            .expect("valid probe date");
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
    pub fn next_after(&self, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        // Start from the next whole second strictly after `after`.
        let start = after
            .with_nanosecond(0)?
            .checked_add_signed(chrono::Duration::seconds(1))?;
        let max_year = start.year() + 8;

        let mut year = start.year();
        let mut month = start.month();
        let mut day = start.day();
        let mut hour = start.hour();
        let mut minute = start.minute();
        let mut second = start.second();

        while year <= max_year {
            // 1. Find matching month.
            let Some(next_month) = next_set_bit(u64::from(self.months), month, 12) else {
                year += 1;
                month = 1;
                day = 1;
                hour = 0;
                minute = 0;
                second = 0;
                continue;
            };
            if next_month != month {
                month = next_month;
                day = 1;
                hour = 0;
                minute = 0;
                second = 0;
            }

            // 2. Find matching day within (year, month).
            let dim = days_in_month(year, month);
            let mut found_day = None;
            for d in day..=dim {
                if let Some(date) = NaiveDate::from_ymd_opt(year, month, d)
                    && self.matches_day(date)
                {
                    found_day = Some(d);
                    break;
                }
            }
            let Some(next_day) = found_day else {
                month += 1;
                if month > 12 {
                    year += 1;
                    month = 1;
                }
                day = 1;
                hour = 0;
                minute = 0;
                second = 0;
                continue;
            };
            if next_day != day {
                day = next_day;
                hour = 0;
                minute = 0;
                second = 0;
            }

            // 3. Find matching hour.
            let Some(next_hour) = next_set_bit(u64::from(self.hours), hour, 23) else {
                let next_date = NaiveDate::from_ymd_opt(year, month, day)?.succ_opt()?;
                year = next_date.year();
                month = next_date.month();
                day = next_date.day();
                hour = 0;
                minute = 0;
                second = 0;
                continue;
            };
            if next_hour != hour {
                hour = next_hour;
                minute = 0;
                second = 0;
            }

            // 4. Find matching minute.
            let Some(next_min) = next_set_bit(self.minutes, minute, 59) else {
                hour += 1;
                if hour > 23 {
                    let next_date = NaiveDate::from_ymd_opt(year, month, day)?.succ_opt()?;
                    year = next_date.year();
                    month = next_date.month();
                    day = next_date.day();
                    hour = 0;
                }
                minute = 0;
                second = 0;
                continue;
            };
            if next_min != minute {
                minute = next_min;
                second = 0;
            }

            // 5. Find matching second.
            let Some(next_sec) = next_set_bit(self.seconds, second, 59) else {
                minute += 1;
                if minute > 59 {
                    minute = 0;
                    hour += 1;
                    if hour > 23 {
                        let next_date = NaiveDate::from_ymd_opt(year, month, day)?.succ_opt()?;
                        year = next_date.year();
                        month = next_date.month();
                        day = next_date.day();
                        hour = 0;
                    }
                }
                second = 0;
                continue;
            };

            return Utc
                .with_ymd_and_hms(year, month, day, hour, minute, next_sec)
                .single();
        }
        None
    }

    fn matches_day(&self, date: NaiveDate) -> bool {
        let dom_match = (self.days_of_month & (1u32 << date.day())) != 0;
        let dow = date.weekday().num_days_from_sunday(); // Sun = 0 .. Sat = 6
        let dow_match = (self.days_of_week & (1u8 << dow)) != 0;
        if !self.dom_wildcard && !self.dow_wildcard {
            dom_match || dow_match
        } else {
            dom_match && dow_match
        }
    }
}

fn next_set_bit(mask: u64, from: u32, max: u32) -> Option<u32> {
    (from..=max).find(|&bit| (mask & (1u64 << bit)) != 0)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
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
                    let now = Utc::now();
                    let Some(next_tick) = schedule.next_after(now) else {
                        break;
                    };
                    let wait = (next_tick - now)
                        .to_std()
                        .unwrap_or_else(|_| Duration::from_millis(10));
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
