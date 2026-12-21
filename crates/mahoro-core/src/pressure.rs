//! Opt-in, generation-scoped memory pressure control. Only idle or optional
//! resources participate. Active forwarding and routing never consult a budget.

mod sample;
#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mahoro_common::buffer_pool::PoolBudget;
use serde::{Deserialize, Serialize};
use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::AbortHandle;

use crate::tunnel::Tunnel;

pub use sample::{Group, Sample};

const HISTORY: usize = 32;
const RECOVERY_SAMPLES: u8 = 3;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Settings {
    pub enable: bool,
    pub report_only: bool,
    pub budget_bytes: Option<u64>,
    pub sample_interval_ms: Option<u64>,
    pub host_ttl_ms: Option<u64>,
    pub critical_jobs: Option<usize>,
}

impl Settings {
    pub fn validate(&self) -> Result<(), String> {
        if self.budget_bytes == Some(0) {
            return Err("memory-watchdog.budget-bytes must be positive".into());
        }
        if !(250..=60_000).contains(&self.interval_ms()) {
            return Err("memory-watchdog.sample-interval-ms must be 250..60000".into());
        }
        if !(self.interval_ms()..=3_600_000).contains(&self.ttl_ms()) {
            return Err(
                "memory-watchdog.host-ttl-ms must be at least one interval and at most 3600000"
                    .into(),
            );
        }
        if !(1..=64).contains(&self.job_limit()) {
            return Err("memory-watchdog.critical-jobs must be 1..64".into());
        }
        Ok(())
    }

    fn interval_ms(&self) -> u64 {
        self.sample_interval_ms.unwrap_or(2_000)
    }

    fn ttl_ms(&self) -> u64 {
        self.host_ttl_ms
            .unwrap_or_else(|| self.interval_ms().max(30_000))
    }

    fn job_limit(&self) -> usize {
        self.critical_jobs.unwrap_or(1)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    #[default]
    Normal,
    Elevated,
    High,
    Critical,
}

impl Level {
    fn from_percent(percent: u8) -> Self {
        match percent {
            95.. => Self::Critical,
            85.. => Self::High,
            70.. => Self::Elevated,
            _ => Self::Normal,
        }
    }

    fn recovery(self) -> (u8, Self) {
        match self {
            Self::Critical => (90, Self::High),
            Self::High => (80, Self::Elevated),
            Self::Elevated => (65, Self::Normal),
            Self::Normal => (0, Self::Normal),
        }
    }

    fn divisor(self) -> NonZeroUsize {
        match self {
            Self::Critical => NonZeroUsize::new(4).unwrap(),
            Self::High => NonZeroUsize::new(2).unwrap(),
            _ => NonZeroUsize::MIN,
        }
    }

    fn buffer_limit(self) -> usize {
        match self {
            Self::Normal => 65_536,
            Self::Elevated => 16_384,
            Self::High => 4096,
            Self::Critical => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Transition {
    pub unix_ms: u64,
    pub from: Level,
    pub to: Level,
    pub report_only: bool,
    pub utilization_percent: Option<u8>,
    pub host: Option<Level>,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Reclaimed {
    pub idle_buffer_bytes: usize,
    pub dns_slots: usize,
    pub capture_bytes: usize,
}

#[derive(Debug, Serialize)]
pub struct Snapshot {
    pub report_only: bool,
    pub level: Level,
    pub budget_bytes: Option<u64>,
    pub sample: Sample,
    pub utilization_percent: Option<u8>,
    pub host: Option<Level>,
    pub idle_buffer_max_bytes: usize,
    pub dns_max_entries: usize,
    pub capture_max_bytes: Option<usize>,
    pub capture_bytes: Option<usize>,
    pub capture_paused: bool,
    pub capture_skips: u64,
    pub background_job_limit: Option<usize>,
    pub active_connections: usize,
    pub reclaimed: Reclaimed,
    pub transitions: VecDeque<Transition>,
}

#[derive(Default)]
struct Signals {
    sample: Sample,
    host: Option<(Level, Instant)>,
    level: Level,
    cool_samples: u8,
}

impl Signals {
    fn host(&self, now: Instant) -> Option<Level> {
        self.host
            .filter(|(_, expiry)| *expiry > now)
            .map(|(level, _)| level)
    }

    // A host notification is a temporary floor, not an override. Only
    // periodic measurements advance recovery, never a burst of callbacks.
    fn update(&mut self, settings: &Settings, now: Instant, input: Input) -> Option<Transition> {
        match input {
            Input::Sample(sample) => self.sample = sample,
            Input::Host(level) => {
                self.host = Some((level, now + Duration::from_millis(settings.ttl_ms())))
            }
        }
        let host = self.host(now);
        let utilization_percent = self.sample.percent(settings.budget_bytes);
        let percent = utilization_percent.unwrap_or_default();
        let requested = Level::from_percent(percent).max(host.unwrap_or_default());
        let from = self.level;
        let (exit, lower) = from.recovery();
        if requested > from {
            self.level = requested;
        } else if requested >= from || percent >= exit {
            self.cool_samples = 0;
            return None;
        } else {
            if matches!(input, Input::Sample(_)) {
                self.cool_samples += 1;
            }
            if self.cool_samples < RECOVERY_SAMPLES {
                return None;
            }
            self.level = lower;
        }
        self.cool_samples = 0;
        Some(Transition {
            unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            from,
            to: self.level,
            report_only: settings.report_only,
            utilization_percent,
            host,
        })
    }
}

enum Input {
    Sample(Sample),
    Host(Level),
}

#[derive(Default)]
struct State {
    stopped: bool,
    signals: Signals,
    pool: Option<PoolBudget>,
    reclaimed: Reclaimed,
    transitions: VecDeque<Transition>,
}

impl State {
    fn apply(&mut self, tunnel: &Tunnel, level: Level) {
        let Some(pool) = &mut self.pool else { return };
        let released = pool.set_max_bytes(level.buffer_limit());
        self.reclaimed.idle_buffer_bytes =
            self.reclaimed.idle_buffer_bytes.saturating_add(released);
        let (_, removed) = tunnel
            .resolver()
            .trim_response_caches(level.divisor(), level == Level::Critical);
        self.reclaimed.dns_slots = self.reclaimed.dns_slots.saturating_add(removed);
        #[cfg(feature = "mitm")]
        if let Some(store) = tunnel.capture_store() {
            let bytes = store.config().max_memory / level.divisor().get();
            let released = store.set_memory_budget(bytes, level == Level::Critical);
            self.reclaimed.capture_bytes = self.reclaimed.capture_bytes.saturating_add(released);
        }
    }
}

type Observer = Box<dyn Fn(&Transition) + Send + Sync>;

pub struct Watchdog {
    tunnel: Weak<Tunnel>,
    settings: Settings,
    state: Mutex<State>,
    observer: Option<Observer>,
    critical: watch::Sender<bool>,
    jobs: Arc<Semaphore>,
    worker: OnceLock<AbortHandle>,
}

impl Watchdog {
    /// Install only on a committed tunnel, after validating settings.
    pub fn start(tunnel: &Arc<Tunnel>, settings: &Settings) -> Arc<Self> {
        Self::launch(tunnel, settings, None)
    }

    /// The observer executes synchronously in transition order. Enqueue only
    /// bounded metadata, do not re-enter the watchdog or retain the tunnel.
    pub fn start_with_observer(
        tunnel: &Arc<Tunnel>,
        settings: &Settings,
        observer: impl Fn(&Transition) + Send + Sync + 'static,
    ) -> Arc<Self> {
        Self::launch(tunnel, settings, Some(Box::new(observer)))
    }

    fn launch(tunnel: &Arc<Tunnel>, settings: &Settings, observer: Option<Observer>) -> Arc<Self> {
        let watchdog = Arc::new(Self {
            tunnel: Arc::downgrade(tunnel),
            settings: settings.clone(),
            state: Mutex::new(State {
                stopped: !settings.enable,
                pool: (settings.enable && !settings.report_only).then(PoolBudget::default),
                ..State::default()
            }),
            observer,
            critical: watch::Sender::new(false),
            jobs: Arc::new(Semaphore::new(settings.job_limit())),
            worker: OnceLock::new(),
        });
        if settings.enable {
            let weak = Arc::downgrade(&watchdog);
            let interval = Duration::from_millis(settings.interval_ms());
            let task = tokio::spawn(async move {
                let mut timer = tokio::time::interval(interval);
                timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    timer.tick().await;
                    // No strong reference across I/O. An aborted sample can
                    // finish reading files, but cannot publish or act on them.
                    let Ok(sample) = tokio::task::spawn_blocking(Sample::collect).await else {
                        break;
                    };
                    let Some(watchdog) = weak.upgrade() else {
                        break;
                    };
                    if !watchdog.update(Input::Sample(sample)) {
                        break;
                    }
                }
            });
            watchdog
                .worker
                .set(task.abort_handle())
                .expect("single watchdog worker");
        }
        watchdog
    }

    /// Thread-safe Android/iOS/desktop memory callback. Renew the floor while
    /// pressure persists; Normal withdraws it. False means this generation is
    /// retired. Reacquire the handle from the current tunnel after reload.
    pub fn notify_host(&self, level: Level) -> bool {
        self.update(Input::Host(level))
    }

    fn update(&self, input: Input) -> bool {
        let Some(tunnel) = self.tunnel.upgrade() else {
            // A host can keep an old callback handle longer than its tunnel.
            // Never leave the process-wide idle pool restricted in that case.
            self.stop();
            return false;
        };
        let mut state = self.state.lock().expect("memory watchdog");
        if state.stopped {
            return false;
        }
        if let Some(event) = state.signals.update(&self.settings, Instant::now(), input) {
            if !self.settings.report_only {
                self.critical.send_replace(event.to == Level::Critical);
                state.apply(&tunnel, event.to);
            }
            if state.transitions.len() == HISTORY {
                state.transitions.pop_front();
            }
            state.transitions.push_back(event);
            if let Some(observer) = &self.observer {
                observer(&event);
            }
        }
        true
    }

    /// Reapply a reduced budget after replacing a resolver cache or capture
    /// store in-place. New tunnels get a separate watchdog instead.
    pub fn reapply(&self) {
        let Some(tunnel) = self.tunnel.upgrade() else {
            return;
        };
        let mut state = self.state.lock().expect("memory watchdog");
        let level = state.signals.level;
        if !state.stopped && level != Level::Normal {
            state.apply(&tunnel, level);
        }
    }

    /// Only automatic background jobs wait. Recovery releases waiters without
    /// waiting for a running job; stopping closes admission for this generation.
    pub async fn admit_background(&self) -> Result<Option<OwnedSemaphorePermit>, AcquireError> {
        let mut critical = self.critical.subscribe();
        while *critical.borrow_and_update() {
            tokio::select! {
                permit = self.jobs.clone().acquire_owned() => return permit.map(Some),
                _ = critical.changed() => {}
            }
        }
        Ok(None)
    }

    pub fn snapshot(&self) -> Option<Snapshot> {
        let tunnel = self.tunnel.upgrade()?;
        let state = self.state.lock().expect("memory watchdog");
        if state.stopped {
            return None;
        }
        let sample = state.signals.sample;
        let critical = state.signals.level == Level::Critical && !self.settings.report_only;
        #[cfg(feature = "mitm")]
        let capture = tunnel.capture_store().map(|store| {
            let snapshot = store.state();
            (
                snapshot.max_memory,
                snapshot.memory_bytes,
                store.pressure_skips(),
            )
        });
        #[cfg(not(feature = "mitm"))]
        let capture: Option<(usize, usize, u64)> = None;
        Some(Snapshot {
            report_only: self.settings.report_only,
            level: state.signals.level,
            budget_bytes: self.settings.budget_bytes,
            sample,
            utilization_percent: sample.percent(self.settings.budget_bytes),
            host: state.signals.host(Instant::now()),
            idle_buffer_max_bytes: PoolBudget::max_bytes(),
            dns_max_entries: tunnel.resolver().response_cache_budget(),
            capture_max_bytes: capture.map(|entry| entry.0),
            capture_bytes: capture.map(|entry| entry.1),
            capture_paused: critical && capture.is_some(),
            capture_skips: capture.map_or(0, |entry| entry.2),
            background_job_limit: critical.then_some(self.settings.job_limit()),
            active_connections: tunnel.stats().len(),
            reclaimed: state.reclaimed,
            transitions: state.transitions.clone(),
        })
    }

    /// Serialize with both host notifications and sampled actions. Running
    /// foreground operations are never cancelled or forced to return buffers.
    pub fn stop(&self) {
        if let Some(worker) = self.worker.get() {
            worker.abort();
        }
        let mut state = self.state.lock().expect("memory watchdog");
        if state.stopped {
            return;
        }
        state.stopped = true;
        self.jobs.close();
        self.critical.send_replace(true);
        if state.signals.level != Level::Normal
            && let Some(tunnel) = self.tunnel.upgrade()
        {
            state.apply(&tunnel, Level::Normal);
        }
        state.pool = None;
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.stop();
    }
}
