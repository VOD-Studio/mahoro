//! Ephemeral per-generation decision notes. Only stable reason codes, indices,
//! bounded proxy labels and tracker IDs cross this boundary; never log messages.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use serde::Serialize;
use tokio::time::Instant;

const FLOWS: usize = 256;
const EVENTS: usize = 48;
const LABEL_BYTES: usize = 96;
const LIFETIME: Duration = Duration::from_secs(120);

#[derive(Clone, Debug, Serialize)]
pub struct Event {
    elapsed_us: u64,
    stage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Summary {
    id: Box<str>,
    network: &'static str,
    omitted: u64,
    outcome: &'static str,
    elapsed_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    tracker: Option<Box<str>>,
}

/// Fixed-size observations, not per-packet events. A successful send or
/// write-back is acceptance by that stage, not delivery to the remote peer.
#[derive(Clone, Debug, Default, Serialize)]
pub struct UdpCounters {
    pub lookup_errors: u64,
    pub send_accepted: u64,
    pub empty_sends: u64,
    pub send_errors: u64,
    pub filtered_peers: u64,
    pub replies: u64,
    pub receive_errors: u64,
    pub receive_timeouts: u64,
    pub incompatible_family: u64,
    pub writeback_accepted: u64,
    pub writeback_queue_full: u64,
    pub writeback_errors: u64,
    pub writeback_timeouts: u64,
}

// Before session dispatch there may be no trace, or one owned by another
// configuration generation. Keep these counters with the accepting generation.
#[derive(Clone, Copy, Default, Serialize)]
struct UdpDrops {
    admission_rejected: u64,
    invalid_target: u64,
    dispatch_rejected: u64,
    session_full: u64,
    session_closed: u64,
}

pub enum UdpDrop {
    AdmissionRejected,
    InvalidTarget,
    DispatchRejected,
    SessionFull,
    SessionClosed,
}

impl UdpDrop {
    pub fn record(self, store: Option<&Arc<Store>>) {
        let Some(store) = store else { return };
        let drops = &mut store.window().udp_drops;
        let count = match self {
            Self::AdmissionRejected => &mut drops.admission_rejected,
            Self::InvalidTarget => &mut drops.invalid_target,
            Self::DispatchRejected => &mut drops.dispatch_rejected,
            Self::SessionFull => &mut drops.session_full,
            Self::SessionClosed => &mut drops.session_closed,
        };
        *count = count.saturating_add(1);
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Record {
    #[serde(skip)]
    start: Instant,
    #[serde(flatten)]
    summary: Summary,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp: Option<UdpCounters>,
    events: Vec<Event>,
}

impl Record {
    fn push(&mut self, event: Event) {
        if self.events.len() >= EVENTS {
            self.summary.omitted += 1;
            return;
        }
        self.summary.elapsed_us = event.elapsed_us;
        self.events.push(event);
    }
}

// Handles in long-lived streams cannot pin evicted buffers or hold the store open.
type Entry = Mutex<Box<Record>>;
#[derive(Clone)]
pub struct Context(Weak<Entry>);

tokio::task_local! {
    static CURRENT: Context;
}

impl Context {
    #[must_use]
    pub fn capture() -> Option<Self> {
        CURRENT.try_with(Clone::clone).ok()
    }

    /// Hyper multiplexes HTTP/2 requests on tasks distinct from the TCP relay.
    pub async fn scope<T>(context: Option<Self>, work: impl Future<Output = T>) -> T {
        let work = std::pin::pin!(work);
        match context {
            Some(context) => CURRENT.scope(context, work).await,
            None => work.await,
        }
    }

    fn update(&self, action: impl FnOnce(&mut Record, u64)) {
        if let Some(entry) = self.0.upgrade() {
            let mut record = entry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let elapsed = record.start.elapsed();
            if elapsed < LIFETIME && record.summary.outcome == "active" {
                action(&mut record, elapsed.as_micros() as u64);
            }
        }
    }
}

struct Closing(Context);

impl Drop for Closing {
    fn drop(&mut self) {
        self.0.update(|record, elapsed| {
            record.summary.elapsed_us = elapsed;
            record.summary.outcome = "cancelled";
        });
    }
}

struct Slot {
    start: Instant,
    record: Arc<Entry>,
}

#[derive(Default)]
struct Window {
    slots: VecDeque<Slot>,
    evicted: u64,
    udp_drops: UdpDrops,
    expiring: bool,
}

impl Window {
    fn expire(&mut self) {
        while self
            .slots
            .front()
            .is_some_and(|s| s.start.elapsed() >= LIFETIME)
        {
            self.slots.pop_front();
        }
    }
}

/// At most 256 × 48 fixed-size events plus one 96-byte label per event. All
/// entries (including open connections) expire two minutes after admission.
#[derive(Default)]
pub struct Store(Mutex<Window>);

#[derive(Serialize)]
pub struct Index {
    evicted: u64,
    udp_drops: UdpDrops,
    flows: Vec<Summary>,
}

impl Store {
    fn window(&self) -> std::sync::MutexGuard<'_, Window> {
        let mut window = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        window.expire();
        window
    }

    pub fn index(&self) -> Index {
        let window = self.window();
        Index {
            evicted: window.evicted,
            udp_drops: window.udp_drops,
            flows: window
                .slots
                .iter()
                .rev()
                .map(|slot| {
                    slot.record
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .summary
                        .clone()
                })
                .collect(),
        }
    }

    pub fn get(&self, id: &str) -> Option<Record> {
        self.window().slots.iter().rev().find_map(|slot| {
            let record = slot
                .record
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (record.summary.id.as_ref() == id || record.summary.tracker.as_deref() == Some(id))
                .then(|| (**record).clone())
        })
    }

    fn admit(self: &Arc<Self>, id: &str, network: &'static str) -> Context {
        let mut window = self.window();
        let start = Instant::now();
        if !window.expiring {
            window.expiring = true;
            // No periodic sampling. Keep at most one sleeper while occupied and
            // no strong reference across a reload or the last flow's expiry.
            let weak = Arc::downgrade(self);
            tokio::spawn(async move {
                let mut next = start + LIFETIME;
                loop {
                    tokio::time::sleep_until(next).await;
                    let Some(store) = weak.upgrade() else { break };
                    let mut window = store.window();
                    let Some(oldest) = window.slots.front() else {
                        window.expiring = false;
                        break;
                    };
                    next = oldest.start + LIFETIME;
                }
            });
        } else if window.slots.len() == FLOWS {
            window.evicted += 1;
            window.slots.pop_front();
        }
        let record = Arc::new(Mutex::new(Box::new(Record {
            start,
            summary: Summary {
                id: safe_label(id),
                network,
                omitted: 0,
                outcome: "active",
                elapsed_us: 0,
                tracker: None,
            },
            udp: (network == "udp").then(UdpCounters::default),
            events: Vec::new(),
        })));
        let context = Context(Arc::downgrade(&record));
        window.slots.push_back(Slot { start, record });
        context
    }

    pub async fn trace<T>(
        self: &Arc<Self>,
        id: &str,
        network: &'static str,
        work: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        let context = self.admit(id, network);
        let _closing = Closing(context.clone());
        CURRENT
            .scope(context, async {
                let result = work.await;
                finish(result.as_ref().err().map_or("closed", error_code));
                result
            })
            .await
    }
}

fn safe_label(text: &str) -> Box<str> {
    if text.len() > LABEL_BYTES
        || text
            .chars()
            .any(|c| c.is_control() || ":/?#@=&\\".contains(c))
    {
        "[redacted]".into()
    } else {
        text.into()
    }
}

/// A prediction uses the same event vocabulary but never enters the live
/// window. No destination, rule payload or process data is attached.
#[derive(Serialize)]
pub struct Explanation {
    events: Vec<Event>,
    omitted: u64,
}

pub async fn explain<T>(work: impl Future<Output = T>) -> (T, Explanation) {
    let entry = Arc::new(Mutex::new(Box::new(Record {
        start: Instant::now(),
        summary: Summary {
            id: Box::default(),
            network: "",
            elapsed_us: 0,
            omitted: 0,
            tracker: None,
            outcome: "active",
        },
        udp: None,
        events: Vec::new(),
    })));
    let result = CURRENT.scope(Context(Arc::downgrade(&entry)), work).await;
    let mut record = entry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let events = std::mem::take(&mut record.events);
    (
        result,
        Explanation {
            events,
            omitted: record.summary.omitted,
        },
    )
}

pub fn error_code(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => "refused",
        io::ErrorKind::ConnectionReset => "reset",
        io::ErrorKind::TimedOut => "timeout",
        io::ErrorKind::UnexpectedEof => "unexpected-eof",
        io::ErrorKind::PermissionDenied => "denied",
        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted => "aborted",
        _ => "error",
    }
}

pub fn finish(outcome: &'static str) {
    let _ = CURRENT.try_with(|ctx| {
        ctx.update(|record, elapsed| {
            record.summary.elapsed_us = elapsed;
            record.summary.outcome = outcome;
        })
    });
}

/// Update the current UDP record without consuming the bounded decision log.
pub fn udp(update: impl FnOnce(&mut UdpCounters)) {
    let _ = CURRENT.try_with(|ctx| {
        ctx.update(|record, elapsed| {
            if let Some(udp) = &mut record.udp {
                update(udp);
                record.summary.elapsed_us = elapsed;
            }
        });
    });
}

pub fn mark(stage: &'static str, reason: &'static str) {
    event(stage, Some(reason), None, None);
}

pub fn number(stage: &'static str, reason: &'static str, value: u64) {
    event(stage, Some(reason), None, Some(value));
}

pub fn proxy(stage: &'static str, label: &str) {
    event(stage, None, Some(label), None);
}

pub fn tracker(id: impl FnOnce() -> String) {
    let _ = CURRENT.try_with(|ctx| {
        ctx.update(|record, _| {
            if record.summary.tracker.is_none() {
                record.summary.tracker = Some(safe_label(&id()));
            }
        })
    });
}

fn event(
    stage: &'static str,
    reason: Option<&'static str>,
    label: Option<&str>,
    value: Option<u64>,
) {
    let _ = CURRENT.try_with(|ctx| {
        ctx.update(|record, elapsed_us| {
            record.push(Event {
                elapsed_us,
                stage,
                reason,
                value,
                label: label.map(safe_label),
            });
        })
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn eviction_expiry_and_cancellation_release_events_even_for_open_streams() {
        let store = Arc::new(Store::default());
        let pending = |id| {
            let store = store.clone();
            tokio::spawn(async move { store.trace::<()>(id, "tcp", std::future::pending()).await })
        };
        let first = pending("first");
        tokio::task::yield_now().await;
        let context = store.admit("second", "udp");
        for _ in 0..FLOWS {
            store.admit("later", "udp");
        }
        assert!(context.0.upgrade().is_none());
        assert!(store.get("first").is_none());
        assert_eq!(store.index().evicted, 2);
        first.abort();
        let last = pending("last");
        tokio::task::yield_now().await;
        last.abort();
        let _ = last.await;
        assert_eq!(store.get("last").unwrap().summary.outcome, "cancelled");
        tokio::time::advance(LIFETIME).await;
        assert!(store.index().flows.is_empty());
    }

    #[tokio::test]
    async fn concurrent_requests_cannot_mix_labels_or_discard_terminal_outcomes() {
        tracker(|| panic!("disabled"));
        let store = Arc::new(Store::default());
        let run = |name| {
            store.trace::<()>(name, "tcp", async move {
                tokio::task::yield_now().await;
                proxy("member", name);
                proxy("member", "https://user:secret@host/?token=private");
                for _ in 0..EVENTS {
                    mark("dial", "start");
                }
                Err(io::Error::new(io::ErrorKind::ConnectionRefused, "private"))
            })
        };
        let _ = tokio::join!(run("a"), run("b"));
        for name in ["a", "b"] {
            let flow = store.get(name).unwrap();
            assert_eq!(flow.events[0].label.as_deref(), Some(name));
            assert_eq!(flow.summary.omitted, 2);
            assert_eq!(flow.summary.outcome, "refused");
            let output = serde_json::to_string(&flow).unwrap();
            assert!(!output.contains("secret") && !output.contains("private"));
        }
    }
}
