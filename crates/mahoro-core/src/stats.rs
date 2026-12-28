//! Connection tracking, live traffic counters, and External Controller statistics snapshots.
//!
//! Ported from `reference/mihomo/tunnel/statistic/{manager.go,tracker.go}`.
//! Produces JSON payloads wire-compatible with `/connections`, `/traffic`, and `/memory`.

use mahoro_common::atomic::{AtomicI64, AtomicU64};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};

use dashmap::DashMap;
use foldhash::fast::RandomState as FastRandomState;
use mahoro_common::conn_trace::{self, ConnectionTraceStore, FlowMetadataInit, FlowTraceGuard};
use mahoro_common::metadata::Metadata;
#[cfg(feature = "embed")]
use mahoro_common::observer::ObserverSlot;
use parking_lot::Mutex;
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

const TRAFFIC_STRIPES: usize = 64;

static NEXT_TRAFFIC_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static THREAD_TRAFFIC_STRIPE: usize =
        NEXT_TRAFFIC_STRIPE.fetch_add(1, Ordering::Relaxed) & (TRAFFIC_STRIPES - 1);
}

#[inline]
fn current_traffic_stripe() -> usize {
    THREAD_TRAFFIC_STRIPE.try_with(|&id| id).unwrap_or(0)
}

/// Generates an RFC 4122 v4 UUID from the thread-local CSPRNG without an OS syscall per call.
#[inline]
pub(crate) fn fast_uuid_v4() -> Uuid {
    let mut bytes = [0u8; 16];
    rand::fill(&mut bytes);
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}

#[repr(align(64))]
#[derive(Default)]
struct TrafficStripe {
    upload_temp: AtomicI64,
    download_temp: AtomicI64,
    upload_total: AtomicI64,
    download_total: AtomicI64,
}

struct Traffic {
    stripes: [TrafficStripe; TRAFFIC_STRIPES],
}

impl Traffic {
    #[inline]
    fn push_uploaded(&self, size: i64) {
        let stripe = &self.stripes[current_traffic_stripe()];
        stripe.upload_temp.fetch_add(size, Ordering::Relaxed);
        stripe.upload_total.fetch_add(size, Ordering::Relaxed);
    }

    #[inline]
    fn push_downloaded(&self, size: i64) {
        let stripe = &self.stripes[current_traffic_stripe()];
        stripe.download_temp.fetch_add(size, Ordering::Relaxed);
        stripe.download_total.fetch_add(size, Ordering::Relaxed);
    }
}

/// Point-in-time JSON snapshot of a single tracked connection (`tunnel/statistic.TrackerInfo`).
#[derive(Debug, Clone, Serialize)]
pub struct TrackerInfo {
    pub id: Uuid,
    pub metadata: Metadata,
    pub upload: i64,
    pub download: i64,
    #[serde(serialize_with = "mahoro_common::local_time::serialize_local")]
    pub start: OffsetDateTime,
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

// Freeze the mutable counters during the map walk, but borrow immutable
// metadata and chains from the tracker after releasing the shard guards.
struct ConnectionSample {
    tracker: Arc<ConnectionTracker>,
    upload: i64,
    download: i64,
}

impl Serialize for ConnectionSample {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Row<'a> {
            id: Uuid,
            #[serde(serialize_with = "serialize_destination")]
            metadata: &'a Metadata,
            upload: i64,
            download: i64,
            #[serde(serialize_with = "mahoro_common::local_time::serialize_local")]
            start: OffsetDateTime,
            chains: &'a [String],
            provider_chains: &'a [String],
            rule: &'a str,
            rule_payload: &'a str,
        }

        fn serialize_destination<S: serde::Serializer>(
            metadata: &Metadata,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            let Some(scope) = metadata.scoped_destination() else {
                return metadata.serialize(serializer);
            };
            // Only the Controller adds an interface zone to a scoped address.
            let mut value = serde_json::to_value(metadata).map_err(serde::ser::Error::custom)?;
            value["destinationIP"] = format!("{}%{}", scope.address, scope.zone).into();
            value.serialize(serializer)
        }

        let details = self.tracker.details.as_ref().expect("detailed sample");
        Row {
            id: self.tracker.id,
            metadata: &details.metadata,
            upload: self.upload,
            download: self.download,
            start: details.start,
            chains: &details.chains,
            provider_chains: &self.tracker.provider_chains,
            rule: &details.rule,
            rule_payload: &details.rule_payload,
        }
        .serialize(serializer)
    }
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

/// 回调可关闭连接，但不能阻塞或更换本管理器的观察者。登记回调返回后才能通知同一连接移出。
#[cfg(feature = "embed")]
pub trait ConnectionObserver: Send + Sync {
    fn on_open(&self, tracker: &ConnectionTracker);
    fn on_close(&self, tracker: &ConnectionTracker);
    fn on_dial_failure(&self, failure: DialFailure<'_>);
}

/// 业务出站用尽重试或遇到永久错误时的现场；未建立连接，不产生 tracker。
#[cfg(feature = "embed")]
pub struct DialFailure<'a> {
    pub metadata: &'a Metadata,
    pub rule: &'a str,
    pub rule_payload: &'a str,
    pub error: &'a std::io::Error,
    pub start: OffsetDateTime,
    matched: &'a crate::tunnel::MatchOutcome,
}

#[cfg(feature = "embed")]
impl DialFailure<'_> {
    /// 只在需要记录历史时展开策略组，叶节点在前，最外层策略组在后。
    #[must_use]
    pub fn chains(&self) -> Vec<String> {
        self.matched.adapter.chain(self.metadata)
    }
}

/// Optional callback invoked when a connection is force-closed via API (`DELETE /connections`).
type CloseCallback = Box<dyn Fn() + Send + Sync>;

/// Live handle for a single active TCP or UDP connection registered with [`ConnectionManager`].
pub struct ConnectionTracker {
    id: Uuid,
    details: Option<Box<Details>>,
    provider_chains: Vec<String>,
    upload_total: AtomicI64,
    download_total: AtomicI64,
    push_to_manager: bool,
    #[cfg(feature = "embed")]
    opened_or_removed: AtomicBool,
    closed: AtomicBool,
    has_on_close: AtomicBool,
    on_close: Mutex<Option<CloseCallback>>,
    ledger: Option<Box<crate::cache::ledger::Recorder>>,
    // The registry owns active trackers. Share only the counters strongly so
    // recording bytes never needs to upgrade the weak registry back-reference.
    manager: Weak<ConnectionManager>,
    traffic: Arc<Traffic>,
}

struct Details {
    metadata: Metadata,
    start: OffsetDateTime,
    chains: Vec<String>,
    rule: String,
    rule_payload: String,
}

impl std::fmt::Debug for ConnectionTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionTracker")
            .field("id", &self.id)
            .field("upload", &self.upload_total.load(Ordering::Relaxed))
            .field("download", &self.download_total.load(Ordering::Relaxed))
            .field("rule", &self.details.as_ref().map(|d| &d.rule))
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

    #[cfg(feature = "embed")]
    #[must_use]
    pub fn metadata(&self) -> &Metadata {
        &self
            .details
            .as_ref()
            .expect("embedded tracking is always detailed")
            .metadata
    }

    /// 为 false 的内部拨号不计入全局流量，宿主统计也应跳过。
    #[cfg(feature = "embed")]
    #[must_use]
    pub fn push_to_manager(&self) -> bool {
        self.push_to_manager
    }

    /// Returns the cumulative `(upload, download)` bytes transferred on this connection.
    #[must_use]
    pub fn transfer_totals(&self) -> (i64, i64) {
        (
            self.upload_total.load(Ordering::Relaxed),
            self.download_total.load(Ordering::Relaxed),
        )
    }

    /// 返回本连接的累计（上传、下载）字节数，不复制元数据。
    #[cfg(feature = "embed")]
    #[must_use]
    pub fn total(&self) -> (i64, i64) {
        self.transfer_totals()
    }

    #[cfg(feature = "embed")]
    fn finish_open_or_leave(&self, manager: &ConnectionManager) {
        // 登记回调可以重入关闭，不能等它返回。回调结束和移出表各到达一次，由后到者通知关闭。
        if self.opened_or_removed.swap(true, Ordering::AcqRel) {
            manager.observer.notify(|observer| observer.on_close(self));
        }
    }

    /// Records `bytes` uploaded on this connection and updates global manager totals if enabled.
    pub fn record_upload(&self, bytes: i64) {
        if bytes <= 0 {
            return;
        }
        self.upload_total.fetch_add(bytes, Ordering::Relaxed);
        if self.push_to_manager {
            self.traffic.push_uploaded(bytes);
            if let Some(recorder) = &self.ledger {
                recorder.upload(bytes);
            }
        }
    }

    /// Records `bytes` downloaded on this connection and updates global manager totals if enabled.
    pub fn record_download(&self, bytes: i64) {
        if bytes <= 0 {
            return;
        }
        let previous = self.download_total.fetch_add(bytes, Ordering::Relaxed);
        if self.push_to_manager {
            if previous == 0 {
                mahoro_common::notes::mark("first-reply", "received");
            }
            self.traffic.push_downloaded(bytes);
            if let Some(recorder) = &self.ledger {
                recorder.download(bytes);
            }
        }
    }

    /// Attaches a cancellation callback or invokes it immediately if already closed.
    pub fn set_on_close<F>(&self, callback: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        let mut guard = self.on_close.lock();
        self.has_on_close.store(true, Ordering::SeqCst);
        if self.closed.load(Ordering::SeqCst) {
            drop(guard);
            callback();
        } else {
            *guard = Some(Box::new(callback));
        }
    }

    /// Returns whether this connection has been closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Closes this connection, triggers any registered cancellation callback, and unregisters it.
    pub fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(manager) = self.manager.upgrade() {
            manager.leave_if(&self.id, |current| std::ptr::eq(current, self));
        }
        if self.has_on_close.load(Ordering::SeqCst) {
            let cb = self.on_close.lock().take();
            if let Some(callback) = cb {
                callback();
            }
        }
    }

    /// Flows admitted without a consumer never fabricate a late snapshot.
    #[must_use]
    pub fn info(&self) -> Option<TrackerInfo> {
        let details = self.details.as_ref()?;
        Some(TrackerInfo {
            id: self.id,
            metadata: details.metadata.clone(),
            upload: self.upload_total.load(Ordering::Relaxed),
            download: self.download_total.load(Ordering::Relaxed),
            start: details.start,
            chains: details.chains.clone(),
            provider_chains: self.provider_chains.clone(),
            rule: details.rule.clone(),
            rule_payload: details.rule_payload.clone(),
        })
    }
}

/// Global connection registry and traffic statistics manager (`tunnel/statistic.Manager`).
pub struct ConnectionManager {
    connections: DashMap<Uuid, Arc<ConnectionTracker>, FastRandomState>,
    traces: Arc<ConnectionTraceStore>,
    headless: AtomicBool,
    logbook: arc_swap::ArcSwapOption<crate::cache::logbook::Logbook>,
    #[cfg(feature = "embed")]
    observer: ObserverSlot<dyn ConnectionObserver>,
    traffic: Arc<Traffic>,
    upload_blip: AtomicI64,
    download_blip: AtomicI64,
    memory: AtomicU64,
    ledger: arc_swap::ArcSwapOption<crate::cache::ledger::Ledger>,
}

impl Default for ConnectionManager {
    fn default() -> Self {
        Self {
            connections: DashMap::with_hasher_and_shard_amount(FastRandomState::default(), 64),
            traces: ConnectionTraceStore::new_arc(),
            headless: AtomicBool::default(),
            logbook: arc_swap::ArcSwapOption::empty(),
            ledger: arc_swap::ArcSwapOption::empty(),
            #[cfg(feature = "embed")]
            observer: ObserverSlot::default(),
            traffic: Arc::new(Traffic {
                stripes: std::array::from_fn(|_| TrafficStripe::default()),
            }),
            upload_blip: AtomicI64::default(),
            download_blip: AtomicI64::default(),
            memory: AtomicU64::default(),
        }
    }
}

impl std::fmt::Debug for ConnectionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (upload_total, download_total) = self.total();
        f.debug_struct("ConnectionManager")
            .field("active_connections", &self.len())
            .field("upload_total", &upload_total)
            .field("download_total", &download_total)
            .finish()
    }
}

impl ConnectionManager {
    /// Creates a new empty [`ConnectionManager`] wrapped in an [`Arc`].
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Returns the opt-in, bounded [`ConnectionTraceStore`] attached to this manager.
    #[must_use]
    pub fn traces(&self) -> &Arc<ConnectionTraceStore> {
        &self.traces
    }

    /// Only the daemon that owns all Controller transports can declare this.
    /// Libraries stay detailed by default, even before an observer attaches.
    pub fn set_controller_active(&self, active: bool) {
        self.headless
            .store(!active && !cfg!(feature = "embed"), Ordering::Release);
    }

    pub(crate) fn compact(&self) -> bool {
        self.headless.load(Ordering::Acquire)
            && !self.traces.is_enabled()
            && self.ledger.load().is_none()
            && self.logbook.load().is_none()
    }

    pub fn logbook(&self) -> Option<Arc<crate::cache::logbook::Logbook>> {
        self.logbook.load_full()
    }

    pub fn set_logbook(&self, book: Option<Arc<crate::cache::logbook::Logbook>>) {
        self.logbook.store(book);
    }

    /// Borrow the caller's routing state until it moves into the tracker or interceptor.
    pub(crate) fn with_trace<'m, F: Future>(
        &self,
        metadata: &'m mut Metadata,
        operation: impl FnOnce(&'m mut Metadata, Option<Uuid>, Option<FlowTraceGuard>) -> F,
    ) -> impl Future<Output = F::Output> {
        use futures_util::future::Either::{Left, Right};
        if self.traces.is_enabled() {
            let id = fast_uuid_v4();
            if let Some(guard) = self.traces.begin_flow(|| FlowMetadataInit {
                id: id.to_string(),
                network: metadata.network.as_str().to_owned(),
                inbound_type: metadata.inbound_type.as_str().to_owned(),
                inbound_name: metadata.in_name.clone(),
                source: metadata
                    .src_ip
                    .map(|ip| std::net::SocketAddr::new(ip, metadata.src_port)),
                host: metadata.host.clone(),
                dst_ip: metadata.dst_ip,
                dst_port: metadata.dst_port,
            }) {
                return Left(conn_trace::scope(
                    guard.trace(),
                    operation(metadata, Some(id), Some(guard)),
                ));
            }
        }
        Right(operation(metadata, None, None))
    }

    /// 更换或卸载返回后，旧回调已退出。新观察者可在注册后取快照，存量连接移出时也会收到通知。
    #[cfg(feature = "embed")]
    pub fn set_observer(&self, observer: Option<Arc<dyn ConnectionObserver>>) {
        self.observer.set(observer);
    }

    #[cfg(feature = "embed")]
    pub(crate) fn notify_dial_failure(
        &self,
        matched: &crate::tunnel::MatchOutcome,
        metadata: &Metadata,
        error: &std::io::Error,
    ) {
        if metadata.inbound_type == mahoro_common::metadata::InboundType::Inner
            || error.kind() == std::io::ErrorKind::Interrupted
        {
            return;
        }
        self.observer.notify(|observer| {
            observer.on_dial_failure(DialFailure {
                metadata,
                rule: &matched.rule_name,
                rule_payload: &matched.rule_payload,
                error,
                start: OffsetDateTime::now_utc(),
                matched,
            });
        });
    }

    pub fn ledger(&self) -> Option<Arc<crate::cache::ledger::Ledger>> {
        self.ledger.load_full()
    }

    pub fn set_ledger(&self, ledger: Option<Arc<crate::cache::ledger::Ledger>>) {
        self.ledger.store(ledger);
    }

    /// Creates, registers, and returns a new [`ConnectionTracker`].
    pub fn track(self: &Arc<Self>, params: NewTrackerParams) -> Arc<ConnectionTracker> {
        self.track_with_id(fast_uuid_v4(), params)
    }

    /// Creates, registers, and returns a new [`ConnectionTracker`] with an explicit correlation UUID.
    /// Reusing an ID replaces its registration without cancelling the previous connection.
    pub fn track_with_id(
        self: &Arc<Self>,
        id: Uuid,
        params: NewTrackerParams,
    ) -> Arc<ConnectionTracker> {
        self.track_via(id, params, |_| None)
    }

    pub(crate) fn track_via(
        self: &Arc<Self>,
        id: Uuid,
        params: NewTrackerParams,
        leaf: impl FnOnce(&NewTrackerParams) -> Option<Arc<dyn mahoro_outbound::adapter::ProxyAdapter>>,
    ) -> Arc<ConnectionTracker> {
        let ledger = if params.push_to_manager {
            self.ledger.load().as_ref().and_then(|ledger| {
                let adapter = leaf(&params);
                ledger
                    .record(&params, adapter.as_ref().and_then(|a| a.dialer_proxy()))
                    .map(Box::new)
            })
        } else {
            None
        };
        if params.push_to_manager {
            mahoro_common::notes::tracker(|| id.to_string());
            #[cfg(feature = "embed")]
            if params.metadata.inbound_type != mahoro_common::metadata::InboundType::Inner {
                crate::logging::route(&params);
            }
            if params.initial_upload > 0 {
                self.push_uploaded(params.initial_upload);
            }
            if params.initial_download > 0 {
                self.push_downloaded(params.initial_download);
            }
        }
        let tracker = Arc::new(ConnectionTracker {
            id,
            details: mahoro_outbound::adapter::tracking_details().then(|| {
                Box::new(Details {
                    metadata: params.metadata,
                    start: OffsetDateTime::now_utc(),
                    chains: params.chains,
                    rule: params.rule,
                    rule_payload: params.rule_payload,
                })
            }),
            provider_chains: params.provider_chains,
            upload_total: AtomicI64::new(params.initial_upload),
            download_total: AtomicI64::new(params.initial_download),
            push_to_manager: params.push_to_manager,
            #[cfg(feature = "embed")]
            opened_or_removed: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            has_on_close: AtomicBool::new(false),
            on_close: Mutex::new(None),
            ledger,
            manager: Arc::downgrade(self),
            traffic: Arc::clone(&self.traffic),
        });
        let previous = self.connections.insert(id, Arc::clone(&tracker));
        self.finish_removal(previous);
        #[cfg(feature = "embed")]
        {
            self.observer.notify(|observer| observer.on_open(&tracker));
            tracker.finish_open_or_leave(self);
        }
        tracker
    }

    /// Removes the current registration by ID without cancelling the connection.
    pub fn leave(&self, id: &Uuid) {
        self.leave_if(id, |_| true);
    }

    fn leave_if(&self, id: &Uuid, matches: impl FnOnce(&ConnectionTracker) -> bool) {
        let removed = self
            .connections
            .remove_if(id, |_, tracker| matches(tracker));
        self.finish_removal(removed.map(|(_, tracker)| tracker));
    }

    // Dispatch after releasing the map shard, including when an ID was reused.
    fn finish_removal(&self, removed: Option<Arc<ConnectionTracker>>) {
        #[cfg(not(feature = "embed"))]
        drop(removed);
        #[cfg(feature = "embed")]
        if let Some(tracker) = removed {
            tracker.finish_open_or_leave(self);
        }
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
    #[inline]
    pub fn push_uploaded(&self, size: i64) {
        self.traffic.push_uploaded(size);
    }

    /// Adds downloaded bytes to both cumulative and per-second blip counters.
    #[inline]
    pub fn push_downloaded(&self, size: i64) {
        self.traffic.push_downloaded(size);
    }

    /// Advances the 1-second traffic window: moves `*_temp` into `*_blip` and resets `*_temp`.
    /// Call once per second from a background ticker task.
    pub fn tick(&self) -> TrafficBlip {
        let mut up = 0i64;
        let mut down = 0i64;
        for stripe in &self.traffic.stripes {
            up = up.wrapping_add(stripe.upload_temp.swap(0, Ordering::AcqRel));
            down = down.wrapping_add(stripe.download_temp.swap(0, Ordering::AcqRel));
        }
        self.upload_blip.store(up, Ordering::Release);
        self.download_blip.store(down, Ordering::Release);
        let _ = self.traces.prune_expired();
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
        let mut up = 0i64;
        let mut down = 0i64;
        for stripe in &self.traffic.stripes {
            up = up.wrapping_add(stripe.upload_total.load(Ordering::Relaxed));
            down = down.wrapping_add(stripe.download_total.load(Ordering::Relaxed));
        }
        (up, down)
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
        for stripe in &self.traffic.stripes {
            stripe.upload_temp.store(0, Ordering::Relaxed);
            stripe.upload_total.store(0, Ordering::Relaxed);
            stripe.download_temp.store(0, Ordering::Relaxed);
            stripe.download_total.store(0, Ordering::Relaxed);
        }
        self.upload_blip.store(0, Ordering::Relaxed);
        self.download_blip.store(0, Ordering::Relaxed);
    }

    /// Samples `/connections` for immediate serialization, without copying each tracker's data.
    #[must_use]
    pub fn controller_snapshot(&self) -> impl Serialize + use<> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Sample {
            download_total: i64,
            upload_total: i64,
            connections: Option<Vec<ConnectionSample>>,
            memory: u64,
        }

        let connections: Vec<_> = self
            .connections
            .iter()
            .filter_map(|entry| {
                entry.details.as_ref()?;
                let (upload, download) = entry.transfer_totals();
                Some(ConnectionSample {
                    tracker: Arc::clone(entry.value()),
                    upload,
                    download,
                })
            })
            .collect();
        let (upload_total, download_total) = self.total();
        Sample {
            download_total,
            upload_total,
            connections: (!connections.is_empty()).then_some(connections),
            memory: self.memory.load(Ordering::Relaxed),
        }
    }

    /// Builds a fully owned point-in-time [`Snapshot`] for library callers.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        let connections = self
            .connections
            .iter()
            .filter_map(|entry| entry.info())
            .collect();
        let (upload_total, download_total) = self.total();
        Snapshot {
            download_total,
            upload_total,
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

    fn params() -> NewTrackerParams {
        NewTrackerParams {
            metadata: Metadata::default(),
            chains: Vec::new(),
            provider_chains: Vec::new(),
            rule: String::new(),
            rule_payload: String::new(),
            initial_upload: 1,
            initial_download: 0,
            push_to_manager: true,
        }
    }

    #[test]
    fn stale_close_cannot_unregister_a_reused_id() {
        let manager = ConnectionManager::new();
        for leave_first in [false, true] {
            let old = manager.track(params());
            let id = old.id();
            if leave_first {
                manager.leave(&id);
            }
            let current = manager.track_with_id(id, params());
            assert!(!old.is_closed());
            old.close();
            assert!(old.is_closed());
            assert!(Arc::ptr_eq(&manager.get(&id).unwrap(), &current));
            assert!(!current.is_closed());
            assert!(manager.close_connection(&current.id_string()));
            assert!(current.is_closed());
            assert!(manager.is_empty());
        }
    }

    #[test]
    fn registry_owns_abandoned_trackers_only_while_managed() {
        let manager = ConnectionManager::new();
        let tracker = manager.track(params());
        let id = tracker.id();
        let weak_tracker = Arc::downgrade(&tracker);
        let weak_manager = Arc::downgrade(&manager);
        drop(tracker);
        manager.get(&id).unwrap().record_download(37);
        assert_eq!(manager.total(), (1, 37));
        drop(manager);
        assert!(weak_manager.upgrade().is_none());
        assert!(weak_tracker.upgrade().is_none());
    }

    #[test]
    fn tracker_outliving_registry_still_cancels_once() {
        let manager = ConnectionManager::new();
        let tracker = manager.track(params());
        let weak = Arc::downgrade(&manager);
        let (cancel, cancelled) = std::sync::mpsc::channel();
        tracker.set_on_close(move || cancel.send(()).unwrap());
        drop(manager);
        assert!(weak.upgrade().is_none());
        tracker.record_upload(4);
        assert_eq!(tracker.transfer_totals(), (5, 0));
        tracker.close();
        tracker.close();
        assert_eq!(cancelled.try_iter().count(), 1);
    }

    #[cfg(feature = "embed")]
    #[test]
    fn replacement_notifies_removal_once_before_opening_successor() {
        use super::{ConnectionObserver, ConnectionTracker, DialFailure};

        #[derive(Default)]
        struct Events(parking_lot::Mutex<Vec<(&'static str, i64)>>);

        impl ConnectionObserver for Events {
            fn on_open(&self, tracker: &ConnectionTracker) {
                self.0.lock().push(("open", tracker.total().0));
            }

            fn on_close(&self, tracker: &ConnectionTracker) {
                self.0.lock().push(("close", tracker.total().0));
            }

            fn on_dial_failure(&self, _: DialFailure<'_>) {
                unreachable!()
            }
        }

        let manager = ConnectionManager::new();
        let events = Arc::new(Events::default());
        manager.set_observer(Some(events.clone()));
        let old = manager.track(params());
        let current = manager.track_with_id(
            old.id(),
            NewTrackerParams {
                initial_upload: 2,
                ..params()
            },
        );
        old.close();
        current.close();
        assert_eq!(
            *events.0.lock(),
            [("open", 1), ("close", 1), ("open", 2), ("close", 2)]
        );
    }

    #[test]
    fn closes_concurrent_registrations_without_holding_map_guards() {
        let manager = ConnectionManager::new();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..50 {
                        let tracker = manager.track(params());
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
