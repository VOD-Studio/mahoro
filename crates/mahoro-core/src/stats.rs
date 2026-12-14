//! Connection tracking, live traffic counters, and External Controller statistics snapshots.
//!
//! Ported from `reference/mihomo/tunnel/statistic/{manager.go,tracker.go}`.
//! Produces JSON payloads wire-compatible with `/connections`, `/traffic`, and `/memory`.

use mahoro_common::atomic::{AtomicI64, AtomicU64};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use mahoro_common::metadata::Metadata;
use serde::Serialize;
use uuid::Uuid;

/// Point-in-time JSON snapshot of a single tracked connection (`tunnel/statistic.TrackerInfo`).
#[derive(Debug, Clone, Serialize)]
pub struct TrackerInfo {
    pub id: Uuid,
    pub metadata: Metadata,
    pub upload: i64,
    pub download: i64,
    #[serde(serialize_with = "mahoro_common::local_time::serialize_local")]
    pub start: DateTime<Utc>,
    pub chains: Vec<String>,
    #[serde(rename = "providerChains")]
    pub provider_chains: Vec<String>,
    pub rule: String,
    #[serde(rename = "rulePayload")]
    pub rule_payload: String,
}

/// Snapshot returned by `GET /connections` and `WS /connections`.
#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    #[serde(rename = "downloadTotal")]
    pub download_total: i64,
    #[serde(rename = "uploadTotal")]
    pub upload_total: i64,
    pub connections: Vec<TrackerInfo>,
    pub memory: u64,
}

/// One-second traffic sample emitted by `WS /traffic`.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct TrafficBlip {
    pub up: i64,
    pub down: i64,
}

/// Memory usage payload emitted by `WS /memory`.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct MemoryUsage {
    pub inuse: u64,
    pub oslimit: u64,
}

/// Optional callback invoked when a connection is force-closed via API (`DELETE /connections`).
type CloseCallback = Box<dyn Fn() + Send + Sync>;

/// Live handle for a single active TCP or UDP connection registered with [`ConnectionManager`].
pub struct ConnectionTracker {
    id: Uuid,
    metadata: Metadata,
    start: DateTime<Utc>,
    chains: Vec<String>,
    provider_chains: Vec<String>,
    rule: String,
    rule_payload: String,
    upload_total: AtomicI64,
    download_total: AtomicI64,
    push_to_manager: bool,
    closed: AtomicBool,
    on_close: RwLock<Option<CloseCallback>>,
    manager: Arc<ConnectionManager>,
}

impl std::fmt::Debug for ConnectionTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionTracker")
            .field("id", &self.id)
            .field("upload", &self.upload_total.load(Ordering::Relaxed))
            .field("download", &self.download_total.load(Ordering::Relaxed))
            .field("rule", &self.rule)
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .finish()
    }
}

/// Parameters for creating and registering a new [`ConnectionTracker`].
#[derive(Debug, Clone)]
pub struct NewTrackerParams {
    pub metadata: Metadata,
    pub chains: Vec<String>,
    pub provider_chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
    pub initial_upload: i64,
    pub initial_download: i64,
    pub push_to_manager: bool,
}

impl ConnectionTracker {
    /// Returns the UUID identifying this connection.
    #[must_use]
    pub fn id(&self) -> Uuid {
        self.id
    }

    /// Returns the UUID formatted as a hyphenated string (matches `Tracker.ID()`).
    #[must_use]
    pub fn id_string(&self) -> String {
        self.id.to_string()
    }

    /// Records `bytes` uploaded on this connection and updates global manager totals if enabled.
    pub fn record_upload(&self, bytes: i64) {
        if bytes <= 0 {
            return;
        }
        self.upload_total.fetch_add(bytes, Ordering::Relaxed);
        if self.push_to_manager {
            self.manager.push_uploaded(bytes);
        }
    }

    /// Records `bytes` downloaded on this connection and updates global manager totals if enabled.
    pub fn record_download(&self, bytes: i64) {
        if bytes <= 0 {
            return;
        }
        self.download_total.fetch_add(bytes, Ordering::Relaxed);
        if self.push_to_manager {
            self.manager.push_downloaded(bytes);
        }
    }

    /// Attaches a cancellation callback or invokes it immediately if already closed.
    pub fn set_on_close<F>(&self, callback: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.on_close.write() {
            if self.is_closed() {
                drop(guard);
                callback();
            } else {
                *guard = Some(Box::new(callback));
            }
        }
    }

    /// Returns whether this connection has been closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Closes this connection, triggers any registered cancellation callback, and unregisters it.
    pub fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.manager.leave(&self.id);
        let cb = self.on_close.write().ok().and_then(|mut g| g.take());
        if let Some(callback) = cb {
            callback();
        }
    }

    /// Returns a point-in-time serializable [`TrackerInfo`] snapshot.
    #[must_use]
    pub fn info(&self) -> TrackerInfo {
        TrackerInfo {
            id: self.id,
            metadata: self.metadata.clone(),
            upload: self.upload_total.load(Ordering::Relaxed),
            download: self.download_total.load(Ordering::Relaxed),
            start: self.start,
            chains: self.chains.clone(),
            provider_chains: self.provider_chains.clone(),
            rule: self.rule.clone(),
            rule_payload: self.rule_payload.clone(),
        }
    }
}

/// Global connection registry and traffic statistics manager (`tunnel/statistic.Manager`).
#[derive(Default)]
pub struct ConnectionManager {
    connections: DashMap<Uuid, Arc<ConnectionTracker>>,
    upload_temp: AtomicI64,
    download_temp: AtomicI64,
    upload_blip: AtomicI64,
    download_blip: AtomicI64,
    upload_total: AtomicI64,
    download_total: AtomicI64,
    memory: AtomicU64,
}

impl std::fmt::Debug for ConnectionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionManager")
            .field("active_connections", &self.len())
            .field("upload_total", &self.upload_total.load(Ordering::Relaxed))
            .field(
                "download_total",
                &self.download_total.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl ConnectionManager {
    /// Creates a new empty [`ConnectionManager`] wrapped in an [`Arc`].
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Creates, registers, and returns a new [`ConnectionTracker`].
    pub fn track(self: &Arc<Self>, params: NewTrackerParams) -> Arc<ConnectionTracker> {
        let id = Uuid::new_v4();
        if params.push_to_manager {
            if params.initial_upload > 0 {
                self.push_uploaded(params.initial_upload);
            }
            if params.initial_download > 0 {
                self.push_downloaded(params.initial_download);
            }
        }
        let tracker = Arc::new(ConnectionTracker {
            id,
            metadata: params.metadata,
            start: Utc::now(),
            chains: params.chains,
            provider_chains: params.provider_chains,
            rule: params.rule,
            rule_payload: params.rule_payload,
            upload_total: AtomicI64::new(params.initial_upload),
            download_total: AtomicI64::new(params.initial_download),
            push_to_manager: params.push_to_manager,
            closed: AtomicBool::new(false),
            on_close: RwLock::new(None),
            manager: Arc::clone(self),
        });
        self.connections.insert(id, Arc::clone(&tracker));
        tracker
    }

    /// Removes a connection by ID from the active table.
    pub fn leave(&self, id: &Uuid) {
        self.connections.remove(id);
    }

    /// Looks up an active connection by UUID.
    #[must_use]
    pub fn get(&self, id: &Uuid) -> Option<Arc<ConnectionTracker>> {
        self.connections.get(id).map(|entry| entry.value().clone())
    }

    /// Looks up an active connection by string UUID.
    #[must_use]
    pub fn get_by_str(&self, id: &str) -> Option<Arc<ConnectionTracker>> {
        let uuid = Uuid::parse_str(id).ok()?;
        if uuid
            .as_hyphenated()
            .encode_lower(&mut Uuid::encode_buffer())
            != id
        {
            return None;
        }
        self.get(&uuid)
    }

    /// Closes a single active connection by UUID string (`DELETE /connections/{id}`).
    /// Returns `true` if a matching connection existed and was closed.
    pub fn close_connection(&self, id: &str) -> bool {
        let Some(tracker) = self.get_by_str(id) else {
            return false;
        };
        tracker.close();
        true
    }

    /// Closes all currently tracked connections (`DELETE /connections`).
    /// Returns the number of connections closed.
    pub fn close_all(&self) -> usize {
        self.close_matching(|_| true)
    }

    /// A reinitialized proxy provider retires connections that used any member of its chain.
    pub(crate) fn close_for_provider(&self, name: &str) -> usize {
        self.close_matching(|tracker| tracker.provider_chains.iter().any(|item| item == name))
    }

    fn close_matching(&self, matches: impl Fn(&ConnectionTracker) -> bool) -> usize {
        // Closing a tracker removes it from this map, so release every shard before callbacks.
        let trackers: Vec<_> = self
            .connections
            .iter()
            .filter(|entry| matches(entry.value()))
            .map(|entry| entry.value().clone())
            .collect();
        let count = trackers.len();
        for tracker in trackers {
            tracker.close();
        }
        count
    }

    /// Returns the number of currently active tracked connections.
    #[must_use]
    pub fn len(&self) -> usize {
        self.connections.len()
    }

    /// Returns `true` if no active connections are currently tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.connections.is_empty()
    }

    /// Adds uploaded bytes to both cumulative and per-second blip counters.
    pub fn push_uploaded(&self, size: i64) {
        self.upload_temp.fetch_add(size, Ordering::Relaxed);
        self.upload_total.fetch_add(size, Ordering::Relaxed);
    }

    /// Adds downloaded bytes to both cumulative and per-second blip counters.
    pub fn push_downloaded(&self, size: i64) {
        self.download_temp.fetch_add(size, Ordering::Relaxed);
        self.download_total.fetch_add(size, Ordering::Relaxed);
    }

    /// Advances the 1-second traffic window: moves `*_temp` into `*_blip` and resets `*_temp`.
    /// Call once per second from a background ticker task.
    pub fn tick(&self) -> TrafficBlip {
        let up = self.upload_temp.swap(0, Ordering::AcqRel);
        let down = self.download_temp.swap(0, Ordering::AcqRel);
        self.upload_blip.store(up, Ordering::Release);
        self.download_blip.store(down, Ordering::Release);
        TrafficBlip { up, down }
    }

    /// Returns the latest 1-second upload/download rate sample (`Manager.Now()`).
    #[must_use]
    pub fn now(&self) -> TrafficBlip {
        TrafficBlip {
            up: self.upload_blip.load(Ordering::Acquire),
            down: self.download_blip.load(Ordering::Acquire),
        }
    }

    /// Returns cumulative `(upload_total, download_total)` bytes (`Manager.Total()`).
    #[must_use]
    pub fn total(&self) -> (i64, i64) {
        (
            self.upload_total.load(Ordering::Relaxed),
            self.download_total.load(Ordering::Relaxed),
        )
    }

    /// Refreshes and returns current process RSS memory in bytes (`Manager.Memory()`).
    pub fn memory(&self) -> u64 {
        if let Ok(memory) = mahoro_net::memory::process_memory(std::process::id()) {
            self.memory.store(memory.rss, Ordering::Relaxed);
        }
        self.memory.load(Ordering::Relaxed)
    }

    /// Returns a [`MemoryUsage`] payload for `WS /memory`.
    pub fn memory_usage(&self) -> MemoryUsage {
        MemoryUsage {
            inuse: self.memory(),
            oslimit: 0,
        }
    }

    /// Resets all upload/download counters to zero (`Manager.ResetStatistic()`).
    pub fn reset_statistic(&self) {
        self.upload_temp.store(0, Ordering::Relaxed);
        self.upload_blip.store(0, Ordering::Relaxed);
        self.upload_total.store(0, Ordering::Relaxed);
        self.download_temp.store(0, Ordering::Relaxed);
        self.download_blip.store(0, Ordering::Relaxed);
        self.download_total.store(0, Ordering::Relaxed);
    }

    /// Builds a point-in-time [`Snapshot`] for `GET /connections` and `WS /connections`.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        let connections = self.connections.iter().map(|entry| entry.info()).collect();
        Snapshot {
            download_total: self.download_total.load(Ordering::Relaxed),
            upload_total: self.upload_total.load(Ordering::Relaxed),
            connections,
            memory: self.memory.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use mahoro_common::metadata::{InboundType, Metadata, Network};

    use super::{ConnectionManager, NewTrackerParams};

    #[test]
    fn closes_concurrent_registrations_without_holding_map_guards() {
        let manager = ConnectionManager::new();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..50 {
                        let tracker = manager.track(NewTrackerParams {
                            metadata: Metadata::default(),
                            chains: Vec::new(),
                            provider_chains: Vec::new(),
                            rule: String::new(),
                            rule_payload: String::new(),
                            initial_upload: 1,
                            initial_download: 0,
                            push_to_manager: true,
                        });
                        let manager = Arc::downgrade(&manager);
                        let id = tracker.id();
                        tracker.set_on_close(move || {
                            assert!(manager.upgrade().unwrap().get(&id).is_none());
                        });
                    }
                });
            }
        });
        let snapshot = manager.snapshot();
        assert_eq!(snapshot.connections.len(), 200);
        assert_eq!(snapshot.upload_total, 200);
        assert_eq!(manager.close_all(), 200);
        assert!(manager.is_empty());
    }

    #[test]
    fn provider_reload_only_closes_matching_provider_chains() {
        let manager = ConnectionManager::new();
        let track = |chain: &[&str]| {
            manager.track(NewTrackerParams {
                metadata: Metadata::default(),
                chains: vec!["source".to_owned()],
                provider_chains: chain.iter().map(|name| (*name).to_owned()).collect(),
                rule: String::new(),
                rule_payload: String::new(),
                initial_upload: 0,
                initial_download: 0,
                push_to_manager: true,
            })
        };
        let nested = track(&["relay", "source", ""]);
        let direct = track(&["source"]);
        let unrelated = track(&["source-other", ""]);
        assert_eq!(manager.close_for_provider("source"), 2);
        assert!(nested.is_closed() && direct.is_closed());
        assert!(!unrelated.is_closed());
        assert_eq!(manager.close_for_provider("source"), 0);
        assert_eq!(manager.close_all(), 1);
    }

    #[test]
    fn tracker_lifecycle_counters_tick_and_snapshot_json() {
        let mgr = ConnectionManager::new();
        let meta = Metadata {
            network: Network::Tcp,
            inbound_type: InboundType::Http,
            host: "example.com".to_string(),
            dst_port: 443,
            ..Default::default()
        };

        let tracker = mgr.track(NewTrackerParams {
            metadata: meta,
            chains: vec!["HK-01".to_string(), "PROXY".to_string()],
            provider_chains: vec!["airport-a".to_string()],
            rule: "DOMAIN-SUFFIX".to_string(),
            rule_payload: "example.com".to_string(),
            initial_upload: 128,
            initial_download: 256,
            push_to_manager: true,
        });

        let closed_flag = Arc::new(AtomicBool::new(false));
        let flag_clone = Arc::clone(&closed_flag);
        tracker.set_on_close(move || {
            flag_clone.store(true, Ordering::SeqCst);
        });

        tracker.record_upload(1000);
        tracker.record_download(2000);

        assert_eq!(mgr.total(), (1128, 2256));
        let blip = mgr.tick();
        assert_eq!((blip.up, blip.down), (1128, 2256));
        assert_eq!((mgr.now().up, mgr.now().down), (1128, 2256));
        // Second tick with no new traffic zeroes the 1-second blip while preserving totals.
        let blip2 = mgr.tick();
        assert_eq!((blip2.up, blip2.down), (0, 0));
        assert_eq!(mgr.total(), (1128, 2256));

        let _ = mgr.memory();
        let snap = mgr.snapshot();
        assert_eq!(snap.upload_total, 1128);
        assert_eq!(snap.download_total, 2256);
        assert_eq!(snap.connections.len(), 1);

        let json: serde_json::Value = serde_json::to_value(&snap).expect("serialize snapshot");
        assert_eq!(json["uploadTotal"], 1128);
        assert_eq!(json["downloadTotal"], 2256);
        assert_eq!(json["connections"][0]["rule"], "DOMAIN-SUFFIX");
        assert_eq!(json["connections"][0]["rulePayload"], "example.com");
        assert_eq!(json["connections"][0]["chains"][0], "HK-01");
        assert_eq!(json["connections"][0]["providerChains"][0], "airport-a");
        assert_eq!(json["connections"][0]["metadata"]["host"], "example.com");

        // Only the exact connection ID shown in the snapshot closes it.
        assert!(!mgr.close_connection(&tracker.id().simple().to_string()));
        assert!(!closed_flag.load(Ordering::SeqCst));
        assert!(mgr.close_connection(&tracker.id_string()));
        assert!(closed_flag.load(Ordering::SeqCst));
        assert!(tracker.is_closed());
        assert!(mgr.is_empty());

        // Registration can race a controller closing the newly published tracker.
        let late_flag = Arc::clone(&closed_flag);
        tracker.set_on_close(move || late_flag.store(false, Ordering::SeqCst));
        assert!(!closed_flag.load(Ordering::SeqCst));

        // Reset clears totals
        mgr.reset_statistic();
        assert_eq!(mgr.total(), (0, 0));
    }
}
