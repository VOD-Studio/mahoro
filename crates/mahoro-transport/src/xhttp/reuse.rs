//! Connection reuse across XHTTP connections (`reuse-settings`, also called XMUX).

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::client::{MakeTransport, Transport};
use super::{Range, ReuseConfig};

/// The reference starts with this many requests when `h-max-request-times` is unset.
const UNLIMITED_REQUESTS: i32 = (1 << 30) - 1;

struct Entry {
    transport: Mutex<Option<Transport>>,
    open: AtomicI32,
    left_requests: AtomicI32,
    reuse_count: AtomicI32,
    max_reuse: i32,
    unreusable_at: Option<Instant>,
    closed: AtomicBool,
}

impl Entry {
    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let transport = self
                .transport
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .take();
            if let Some(transport) = transport {
                transport.close();
            }
        }
    }

    fn expired(&self, now: Instant) -> bool {
        self.unreusable_at.is_some_and(|deadline| now > deadline)
    }

    fn release(&self) {
        let remaining = self.open.fetch_sub(1, Ordering::AcqRel) - 1;
        let remaining = if remaining < 0 {
            self.open.store(0, Ordering::Release);
            0
        } else {
            remaining
        };
        if remaining == 0
            && (self.left_requests.load(Ordering::Acquire) <= 0
                || (self.max_reuse > 0
                    && self.reuse_count.load(Ordering::Acquire) >= self.max_reuse)
                || self.expired(Instant::now()))
        {
            self.close();
        }
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.close();
    }
}

/// A transport borrowed for one XHTTP connection. Dropping it releases a reused transport.
pub(crate) struct Lease {
    pub(crate) transport: Transport,
    entry: Option<Arc<Entry>>,
}

impl Lease {
    pub(crate) fn plain(transport: Transport) -> Self {
        Self {
            transport,
            entry: None,
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(entry) = self.entry.take() {
            entry.release();
        } else {
            self.transport.close();
        }
    }
}

/// Shares transports between connections within the configured limits.
pub struct ReuseManager {
    max_concurrency: i32,
    max_connections: usize,
    c_max_reuse_times: Range,
    h_max_request_times: Range,
    h_max_reusable_secs: Range,
    entries: Mutex<Vec<Arc<Entry>>>,
}

impl ReuseManager {
    pub fn new(config: &ReuseConfig) -> Result<Self, String> {
        let (concurrency, connections) = config.manager_limits()?;
        let (c_max_reuse_times, h_max_request_times, h_max_reusable_secs) =
            config.entry_limits()?;
        Ok(Self {
            max_concurrency: i32::try_from(concurrency.rand()).unwrap_or(i32::MAX),
            max_connections: usize::try_from(connections.rand()).unwrap_or(usize::MAX),
            c_max_reuse_times,
            h_max_request_times,
            h_max_reusable_secs,
            entries: Mutex::new(Vec::new()),
        })
    }

    fn cleanup(entries: &mut Vec<Arc<Entry>>, now: Instant) {
        entries.retain(|entry| {
            if entry.closed.load(Ordering::Acquire) {
                return false;
            }
            let idle = entry.open.load(Ordering::Acquire) == 0;
            if idle && (entry.left_requests.load(Ordering::Acquire) <= 0 || entry.expired(now)) {
                entry.close();
                return false;
            }
            true
        });
    }

    fn pick(&self, entries: &[Arc<Entry>], now: Instant) -> Option<Arc<Entry>> {
        let mut best: Option<&Arc<Entry>> = None;
        for entry in entries {
            let open = entry.open.load(Ordering::Acquire);
            if entry.closed.load(Ordering::Acquire)
                || entry.left_requests.load(Ordering::Acquire) <= 0
                || (entry.max_reuse > 0
                    && entry.reuse_count.load(Ordering::Acquire) >= entry.max_reuse)
                || entry.expired(now)
                || (self.max_concurrency > 0 && open >= self.max_concurrency)
            {
                continue;
            }
            if best.is_none_or(|best| open < best.open.load(Ordering::Acquire)) {
                best = Some(entry);
            }
        }
        best.cloned()
    }

    fn should_create(&self, entries: &[Arc<Entry>]) -> bool {
        entries.is_empty() || (self.max_connections > 0 && entries.len() < self.max_connections)
    }

    fn new_entry(&self, transport: Transport, now: Instant) -> Arc<Entry> {
        let limit = |range: Range| i32::try_from(range.rand()).unwrap_or(i32::MAX);
        Arc::new(Entry {
            transport: Mutex::new(Some(transport)),
            open: AtomicI32::new(0),
            left_requests: AtomicI32::new(if self.h_max_request_times.max > 0 {
                limit(self.h_max_request_times)
            } else {
                UNLIMITED_REQUESTS
            }),
            reuse_count: AtomicI32::new(0),
            max_reuse: if self.c_max_reuse_times.max > 0 {
                limit(self.c_max_reuse_times)
            } else {
                0
            },
            unreusable_at: (self.h_max_reusable_secs.max > 0)
                .then(|| now + Duration::from_secs(self.h_max_reusable_secs.rand().max(0) as u64)),
            closed: AtomicBool::new(false),
        })
    }

    pub(crate) fn get(&self, make: &MakeTransport<'_>) -> Lease {
        let now = Instant::now();
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        Self::cleanup(&mut entries, now);
        let picked = if self.should_create(&entries) {
            None
        } else {
            self.pick(&entries, now)
        };
        let found = picked.and_then(|entry| {
            let transport = entry
                .transport
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone()?;
            Some((entry, transport))
        });
        let reused = found.is_some();
        let (entry, transport) = match found {
            Some(found) => found,
            None => {
                let transport = make();
                let entry = self.new_entry(transport.clone(), now);
                entries.push(entry.clone());
                (entry, transport)
            }
        };
        if reused {
            entry.reuse_count.fetch_add(1, Ordering::AcqRel);
        }
        entry.open.fetch_add(1, Ordering::AcqRel);
        if entry.left_requests.load(Ordering::Acquire) > 0 {
            entry.left_requests.fetch_sub(1, Ordering::AcqRel);
        }
        Lease {
            transport,
            entry: Some(entry),
        }
    }

    #[cfg(test)]
    pub(crate) fn entry_count(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .len()
    }
}
