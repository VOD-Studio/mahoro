//! Central proxy routing engine (`Tunnel`): mode dispatch (`rule`/`global`/`direct`),
//! FakeIP lookback, SNI sniffing, rule evaluation, outbound dialing, and bidirectional
//! streaming relay integrated with [`ConnectionManager`] and [`CacheStore`].
//!
//! Ported from `reference/mihomo/tunnel/tunnel.go`.

mod build;
mod config_test;
mod dns_route;
mod dry_run;
mod forwarding;
#[cfg(feature = "mitm")]
mod mitm;
mod prediction;
mod providers;
mod registry;
mod relay;
mod routing;
mod tcp;
#[cfg(test)]
mod tests;

#[cfg(feature = "embed")]
pub use build::RuntimeUpdate;
pub use config_test::{ConfigTest, TestProgress};
pub use dry_run::DryRunMatch;
pub(crate) use forwarding::ForwardingStatus;
pub use forwarding::{ForwardingGeneration, ForwardingPause};
pub use prediction::Prediction;

use build::TunnelContinuity;
use registry::ProxyRegistry;
use routing::RuleProbe;

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::Path;
#[cfg(feature = "embed")]
use std::sync::Weak;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::SystemTime;

use indexmap::IndexMap;
use mahoro_common::constant::{DnsMode, FindProcessMode, LogLevel, RuleType, TunnelMode};
use mahoro_common::metadata::Metadata;
use mahoro_common::notes;
use mahoro_dns::resolver::DnsResolver;
use mahoro_net::dialer::Dialer;
use mahoro_outbound::adapter::{DialContext, ProxyAdapter, ProxyInfo, ProxyType};
use mahoro_rules::rule::logic::SubRulesMap;
use mahoro_rules::rule::{CompiledRuleTable, Rule, RuleWrapper};
use serde::Serialize;
use time::OffsetDateTime;
use tokio::sync::{mpsc, watch};

use crate::cache::CacheStore;
use crate::dial_proxy::{ProxyMap, RuntimeProxyDialer, runtime_log};
use crate::dns_config::Geodata;
use crate::geo_runtime::GeoRuntime;
use crate::proxy_provider::ProxyProviders;
use crate::resource::ProviderRuntime;
use crate::resource::http::HttpSettings;
use crate::rule_provider::RuleProviders;
use crate::sniffer::Sniffer;
use crate::stats::{ConnectionManager, NewTrackerParams};
use crate::udp::UdpPacket;
use crate::udp_dispatch::{PacketSource, UdpDispatcher};

fn rule_time(timestamp: u64) -> OffsetDateTime {
    let time =
        OffsetDateTime::from_unix_timestamp(timestamp as i64).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    mahoro_common::local_time::to_local(time)
}

/// Serializable rule info entry returned by `GET /rules`.
#[derive(Debug, Clone, Serialize)]
pub struct RuleInfo {
    #[serde(rename = "type")]
    pub rule_type: String,
    pub payload: String,
    pub proxy: String,
    pub index: usize,
    pub disabled: bool,
    pub size: i64,
    #[serde(serialize_with = "mahoro_common::local_time::serialize")]
    pub hit_at: OffsetDateTime,
    #[serde(serialize_with = "mahoro_common::local_time::serialize")]
    pub miss_at: OffsetDateTime,
    #[serde(rename = "hitCount")]
    pub hit_count: u64,
    #[serde(rename = "missCount")]
    pub miss_count: u64,
}

/// Outcome of rule matching against a connection's [`Metadata`].
pub struct MatchOutcome {
    pub adapter: Arc<dyn ProxyAdapter>,
    pub rule_name: String,
    pub rule_payload: String,
}

/// Central proxy tunnel coordinating DNS, rules, proxies, cache, and connection statistics.
pub struct Tunnel {
    mode: AtomicU8,
    find_process_mode: AtomicU8,
    sniffer_enabled: AtomicBool,
    sniffer: Sniffer,
    rules: arc_swap::ArcSwap<CompiledRuleTable>,
    sub_rules: SubRulesMap,
    geo: Option<Arc<GeoRuntime>>,
    rule_providers: RuleProviders,
    rule_provider_updates: watch::Sender<()>,
    provider_tasks: Arc<ProviderRuntime>,
    #[cfg(feature = "embed")]
    scheduled_probes: tokio::sync::Semaphore,
    #[cfg(feature = "embed")]
    previous_providers: Weak<ProviderRuntime>,
    #[cfg(feature = "embed")]
    rule_load_order: Vec<usize>,
    #[cfg(feature = "embed")]
    dns_rule_providers: std::collections::HashSet<String>,
    pub(crate) provider_http: Arc<arc_swap::ArcSwap<HttpSettings>>,
    proxy_providers: Arc<ProxyProviders>,
    proxy_dialer: Arc<RuntimeProxyDialer>,
    resolver: Arc<DnsResolver>,
    dialer: RwLock<Arc<Dialer>>,
    cache: Option<Arc<CacheStore>>,
    selection: parking_lot::Mutex<()>,
    notes: Option<Arc<notes::Store>>,
    udp_dispatcher: OnceLock<Arc<UdpDispatcher>>,
    forwarding: OnceLock<Arc<ForwardingStatus>>,
    watchdog: OnceLock<Arc<crate::pressure::Watchdog>>,
    enrollment_routes: HashMap<String, (String, [u8; 32])>,
    #[cfg(feature = "mitm")]
    mitm: RwLock<Option<Arc<crate::mitm::MitmRuntime>>>,
    #[cfg(feature = "mitm")]
    http_engine: RwLock<Option<Arc<crate::mitm::HttpEngineRuntime>>>,
    #[cfg(feature = "mitm")]
    mitm_rules: RwLock<Option<Arc<crate::mitm::MitmRules>>>,
    #[cfg(feature = "mitm")]
    capture: RwLock<Option<Arc<crate::mitm::CaptureStore>>>,
    #[cfg(feature = "mitm-script")]
    script_manager: RwLock<Option<Arc<crate::script::ScriptManager>>>,
    #[cfg(feature = "mitm-script")]
    module_registry: RwLock<Option<Arc<crate::script::ModuleRegistry>>>,
    #[cfg(feature = "mitm-script")]
    module_rules_prefix_len: std::sync::Mutex<usize>,
}

impl Tunnel {
    /// Creates a new [`Tunnel`] with default built-in adapters (`DIRECT`, `REJECT`, `REJECT-DROP`, `PASS`).
    #[must_use]
    pub fn new(
        mode: TunnelMode,
        resolver: Arc<DnsResolver>,
        dialer: Arc<Dialer>,
        stats: Arc<ConnectionManager>,
        cache: Option<Arc<CacheStore>>,
    ) -> Self {
        Self::with_registry(
            mode,
            resolver,
            dialer,
            stats,
            cache,
            ProxyRegistry::default(),
            Arc::default(),
        )
    }

    fn with_registry(
        mode: TunnelMode,
        resolver: Arc<DnsResolver>,
        dialer: Arc<Dialer>,
        stats: Arc<ConnectionManager>,
        cache: Option<Arc<CacheStore>>,
        registry: ProxyRegistry,
        provider_http: Arc<arc_swap::ArcSwap<HttpSettings>>,
    ) -> Self {
        let providers = Arc::new(registry.providers);
        Self {
            mode: AtomicU8::new(mode_to_u8(mode)),
            find_process_mode: AtomicU8::new(FindProcessMode::Strict as u8),
            sniffer_enabled: AtomicBool::new(false),
            sniffer: Sniffer::default(),
            rules: arc_swap::ArcSwap::from_pointee(CompiledRuleTable::default()),
            geo: None,
            rule_providers: RuleProviders::new(),
            rule_provider_updates: watch::Sender::new(()),
            sub_rules: SubRulesMap::default(),
            provider_tasks: Arc::default(),
            // 每组各有并发上限。嵌入端再按隧道限制定时探测，避免首轮同时拨出数百条连接，挤占控制器。
            #[cfg(feature = "embed")]
            scheduled_probes: tokio::sync::Semaphore::new(12),
            #[cfg(feature = "embed")]
            previous_providers: Weak::new(),
            #[cfg(feature = "embed")]
            rule_load_order: Vec::new(),
            #[cfg(feature = "embed")]
            dns_rule_providers: Default::default(),
            provider_http,
            proxy_providers: providers.clone(),
            proxy_dialer: Arc::new(RuntimeProxyDialer {
                proxies: arc_swap::ArcSwap::from_pointee(ProxyMap::new(registry.proxies)),
                providers: OnceLock::from(providers),
                stats,
                unified_delay: AtomicBool::new(false),
                custom_trust_certificates: Default::default(),
                dns_service: Default::default(),
                logs: Default::default(),
            }),
            resolver,
            dialer: RwLock::new(dialer),
            cache,
            selection: parking_lot::Mutex::new(()),
            notes: None,
            udp_dispatcher: OnceLock::new(),
            forwarding: OnceLock::new(),
            watchdog: OnceLock::new(),
            enrollment_routes: HashMap::new(),
            #[cfg(feature = "mitm")]
            mitm: RwLock::new(None),
            #[cfg(feature = "mitm")]
            http_engine: RwLock::new(None),
            #[cfg(feature = "mitm")]
            mitm_rules: RwLock::new(None),
            #[cfg(feature = "mitm")]
            capture: RwLock::new(None),
            #[cfg(feature = "mitm-script")]
            script_manager: RwLock::new(None),
            #[cfg(feature = "mitm-script")]
            module_registry: RwLock::new(None),
            #[cfg(feature = "mitm-script")]
            module_rules_prefix_len: std::sync::Mutex::new(0),
        }
    }

    /// Retains databases activated by prior configurations of the same daemon.
    pub fn inherit_geodata_usage(&self, previous: &Self) {
        if let (Some(geo), Some(previous)) = (&self.geo, &previous.geo) {
            geo.inherit_usage(previous);
        }
    }

    /// Keeps queued ingress packets and their partitions through daemon reload.
    /// Repeating the same handoff is harmless. Never replace a live queue.
    pub fn inherit_udp_dispatcher(&self, previous: &Self) -> Result<(), String> {
        let previous = previous.udp_dispatcher();
        let current = self.udp_dispatcher.get_or_init(|| Arc::clone(previous));
        if !Arc::ptr_eq(current, previous) {
            return Err("UDP dispatcher already initialized for another queue".into());
        }
        Ok(())
    }

    pub fn udp_dispatcher(&self) -> &Arc<UdpDispatcher> {
        self.udp_dispatcher.get_or_init(Arc::default)
    }

    /// Returns the timestamp of the first existing database in Geo update order.
    pub fn geodata_modified_at(home: &Path) -> io::Result<SystemTime> {
        let mut last_error = io::Error::from(io::ErrorKind::NotFound);
        for kind in [
            Geodata::GeoIp,
            Geodata::Mmdb,
            Geodata::Asn,
            Geodata::GeoSite,
        ] {
            match std::fs::metadata(kind.path(home)).and_then(|file| file.modified()) {
                Ok(modified) => return Ok(modified),
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }

    /// 配置构建的隧道共享这一代 Geo 规则、DNS 和提供者使用的数据库。
    #[cfg(feature = "embed")]
    pub fn geo_runtime(&self) -> Option<&Arc<GeoRuntime>> {
        self.geo.as_ref()
    }

    /// Refreshes the active databases and makes each successful replacement visible to matchers.
    pub async fn update_geodata(self: &Arc<Self>) -> Result<(), String> {
        if let Some(geo) = &self.geo {
            geo.update(self).await?;
        }
        Ok(())
    }

    /// Returns the active [`TunnelMode`].
    #[must_use]
    pub fn mode(&self) -> TunnelMode {
        u8_to_mode(self.mode.load(Ordering::Acquire))
    }

    /// Hot-switches the tunnel routing mode (`PATCH /configs`).
    pub fn set_mode(&self, mode: TunnelMode) {
        self.mode.store(mode_to_u8(mode), Ordering::Release);
    }

    /// Enables or disables protocol sniffing on inbound sessions.
    pub fn set_sniffer_enabled(&self, enabled: bool) {
        self.sniffer_enabled.store(enabled, Ordering::Release);
    }

    pub(crate) async fn sniff_udp<R>(
        &self,
        metadata: &mut Metadata,
        payload: &[u8],
        packets: &mut impl PacketSource<UdpPacket<R>>,
    ) -> Vec<UdpPacket<R>> {
        if self.sniffer_enabled.load(Ordering::Acquire) {
            self.sniffer
                .sniff_udp(metadata, payload, packets, self.geo.as_deref())
                .await
        } else {
            Vec::new()
        }
    }

    /// Replaces the active rule table atomically.
    pub fn update_rules(&self, rules: Vec<Arc<RuleWrapper>>) {
        let compiled = Arc::new(CompiledRuleTable::new(rules));
        #[cfg(feature = "mitm-script")]
        {
            *self
                .module_rules_prefix_len
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = 0;
        }
        self.rules.store(compiled);
    }

    /// Replaces the active proxy registry atomically.
    pub fn update_proxies(&self, proxies: IndexMap<String, Arc<dyn ProxyAdapter>>) {
        self.proxy_dialer
            .proxies
            .store(Arc::new(ProxyMap::new(proxies)));
    }

    /// Registers a single proxy or group by name.
    pub fn insert_proxy(&self, adapter: Arc<dyn ProxyAdapter>) {
        self.proxy_dialer.proxies.rcu(|current| {
            let mut ordered = current.ordered().clone();
            ordered.insert(adapter.name().to_string(), Arc::clone(&adapter));
            ProxyMap::new(ordered)
        });
    }

    /// Looks up a proxy or group by name.
    #[must_use]
    pub fn get_proxy(&self, name: &str) -> Option<Arc<dyn ProxyAdapter>> {
        self.proxy_dialer.proxies.load().get(name).cloned()
    }

    /// Returns the current state of all registered proxies.
    #[must_use]
    pub fn proxies_info(&self) -> IndexMap<String, ProxyInfo> {
        self.proxies_snapshot()
            .into_iter()
            .map(|(name, proxy)| (name, proxy.info()))
            .collect()
    }

    /// Clones the registered adapter handles without evaluating group selections.
    #[must_use]
    pub fn proxies_snapshot(&self) -> IndexMap<String, Arc<dyn ProxyAdapter>> {
        self.proxy_dialer.proxies.load().ordered().clone()
    }

    /// Applies and persists a selection without rechecking the member.
    pub fn select_proxy(&self, group_name: &str, proxy_name: &str) -> Result<(), String> {
        let group = self
            .get_proxy(group_name)
            .ok_or_else(|| format!("proxy group `{group_name}` not found"))?;
        let _selection = self.selection.lock();
        group.select(proxy_name)?;
        self.persist_selection(group_name, proxy_name);
        Ok(())
    }

    /// Applies a controller selection and waits for any required health probe.
    pub async fn select_proxy_manually(
        &self,
        group_name: &str,
        proxy_name: &str,
    ) -> Result<(), String> {
        let group = self
            .get_proxy(group_name)
            .ok_or_else(|| format!("proxy group `{group_name}` not found"))?;
        let probe = {
            // A later choice must not reach disk before an earlier one. Probes run unlocked.
            let _selection = self.selection.lock();
            let probe = group.select_with_probe(proxy_name, &self.dial_context())?;
            self.persist_selection(group_name, proxy_name);
            probe
        };
        if let Some(probe) = probe {
            // The check belongs to the daemon even if the control request disconnects.
            let _ = tokio::spawn(probe).await;
        }
        Ok(())
    }

    fn persist_selection(&self, group_name: &str, proxy_name: &str) {
        if let Some(book) = self.stats().logbook() {
            book.selected(group_name, proxy_name, true);
        }
        if let Some(cache) = &self.cache {
            let _ = cache.set_selected(group_name, proxy_name);
        }
    }

    /// Returns snapshots of all compiled rules (`GET /rules`).
    #[must_use]
    pub fn rules_info(&self) -> Vec<RuleInfo> {
        let guard = self.rules.load();
        guard.flush_pending_misses();
        guard
            .rules()
            .iter()
            .enumerate()
            .map(|(index, rw)| RuleInfo {
                rule_type: rw.rule_type().as_str().to_string(),
                payload: rw.payload().to_string(),
                proxy: rw.adapter().to_string(),
                index,
                disabled: rw.is_disabled(),
                size: match rw.rule_type() {
                    RuleType::GeoSite => self
                        .geo
                        .as_ref()
                        .map_or(0, |geo| geo.sites.count(rw.payload()))
                        as i64,
                    RuleType::GeoIp | RuleType::SrcGeoIp => self
                        .geo
                        .as_ref()
                        .map_or(0, |geo| geo.ips.count(rw.payload()))
                        as i64,
                    _ => -1,
                },
                hit_at: rule_time(rw.hit_at()),
                miss_at: rule_time(rw.miss_at()),
                hit_count: rw.hit_count(),
                miss_count: rw.miss_count(),
            })
            .collect()
    }

    /// Toggles disabled state on specific rule indices (`PATCH /rules/disable`).
    pub fn set_rules_disabled(&self, updates: &HashMap<usize, bool>) {
        self.rules.load().set_rules_disabled(updates);
    }

    /// Returns the shared [`DnsResolver`].
    #[must_use]
    pub fn resolver(&self) -> &Arc<DnsResolver> {
        &self.resolver
    }

    /// Attaches the daemon's log channel before the runtime starts outbounds.
    pub fn set_outbound_logger(&self, logs: mpsc::Sender<(LogLevel, String)>) {
        let _ = self.proxy_dialer.logs.set(logs);
    }

    /// Supplies the current DNS service to outbound sessions that can outlive a reload.
    pub fn set_dns_service(
        &self,
        service: impl Fn() -> Option<Arc<DnsResolver>> + Send + Sync + 'static,
    ) {
        let _ = self.proxy_dialer.dns_service.set(Arc::new(service));
    }

    /// Returns the shared [`ConnectionManager`].
    #[must_use]
    pub fn stats(&self) -> &Arc<ConnectionManager> {
        &self.proxy_dialer.stats
    }

    pub fn attach_logbook(&self, book: Arc<crate::cache::logbook::Logbook>) {
        self.stats().set_logbook(Some(book.clone()));
        self.resolver
            .observe_upstream(&(book as Arc<dyn mahoro_dns::resolver::UpstreamStatus>));
    }

    /// Arm only after the last fallible activation step, never during `-t`.
    pub fn start_watchdog(self: &Arc<Self>, settings: &crate::pressure::Settings) {
        if settings.enable {
            self.watchdog.get_or_init(|| {
                let stats = self.stats().clone();
                crate::pressure::Watchdog::start_with_observer(self, settings, move |event| {
                    use crate::cache::logbook::Kind;
                    use crate::pressure::Level;
                    if let Some(book) = stats.logbook() {
                        book.record(match event.to {
                            Level::Normal => Kind::MemoryNormal,
                            Level::Elevated => Kind::MemoryElevated,
                            Level::High => Kind::MemoryHigh,
                            Level::Critical => Kind::MemoryCritical,
                        });
                    }
                })
            });
        }
    }

    pub fn watchdog(&self) -> Option<&Arc<crate::pressure::Watchdog>> {
        self.watchdog.get()
    }

    async fn background_permit(
        &self,
    ) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, tokio::sync::AcquireError> {
        match self.watchdog() {
            Some(watchdog) => watchdog.admit_background().await,
            None => Ok(None),
        }
    }

    pub(crate) fn track_route(
        &self,
        params: NewTrackerParams,
        trace_id: Option<uuid::Uuid>,
    ) -> Arc<crate::stats::ConnectionTracker> {
        if params.chains.len() > 1
            && let Some(book) = self.stats().logbook()
        {
            use crate::cache::logbook::Kind;
            book.outcome(true, Kind::GroupOutage, Kind::GroupRecovered);
            for pair in params.chains.windows(2) {
                book.selected(&pair[1], &pair[0], false);
            }
        }
        self.stats().track_via(
            trace_id.unwrap_or_else(crate::stats::fast_uuid_v4),
            params,
            |route| {
                let leaf = route.chains.first()?;
                if let Some(provider) = route
                    .provider_chains
                    .first()
                    .and_then(|name| self.proxy_providers.get(name))
                {
                    return provider
                        .snapshot()
                        .proxies
                        .iter()
                        .find(|p| p.name() == leaf)
                        .cloned();
                }
                self.get_proxy(leaf)
            },
        )
    }

    /// A replacement configuration always gets a fresh, empty window.
    pub fn notes(&self) -> Option<&Arc<notes::Store>> {
        self.notes.as_ref()
    }

    pub(crate) fn trace_flow(
        &self,
        network: &'static str,
        operation: impl Future<Output = io::Result<()>>,
    ) -> impl Future<Output = io::Result<()>> {
        use futures_util::future::Either::{Left, Right};
        if let Some(store) = &self.notes {
            // Box the relay itself, not the wrapper: the notes and task-local
            // scopes then move just a pointer through their suspension points.
            let operation = Box::pin(operation);
            Left(async move {
                let id = uuid::Uuid::new_v4();
                let mut text = uuid::Uuid::encode_buffer();
                store
                    .trace(
                        id.as_hyphenated().encode_lower(&mut text),
                        network,
                        operation,
                    )
                    .await
            })
        } else if self.stats().compact() {
            Right(Left(mahoro_outbound::adapter::compact_relay(operation)))
        } else {
            Right(Right(operation))
        }
    }

    /// Returns the optional persistent [`CacheStore`].
    #[must_use]
    pub fn cache(&self) -> Option<&Arc<CacheStore>> {
        self.cache.as_ref()
    }

    /// Builds a [`DialContext`] for outbound adapters and delay tests.
    #[must_use]
    pub fn dial_context(&self) -> DialContext {
        let dialer = self
            .dialer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        DialContext::new(dialer, Arc::clone(&self.resolver))
            .with_proxy_dialer(self.proxy_dialer.clone())
    }

    pub(crate) fn log_udp_memory_error(&self) {
        runtime_log!(
            self.proxy_dialer,
            LogLevel::Warning,
            "[UDP] closing association: out of memory"
        );
    }

    pub(crate) fn log_dial_error(
        &self,
        route: &MatchOutcome,
        metadata: &Metadata,
        error: &io::Error,
    ) {
        if error.kind() != io::ErrorKind::Interrupted
            && let Some(book) = self.stats().logbook()
            && route.adapter.members().is_some()
        {
            use crate::cache::logbook::Kind;
            book.outcome(false, Kind::GroupOutage, Kind::GroupRecovered);
        }
        if route.rule_name.is_empty() {
            runtime_log!(
                self.proxy_dialer,
                LogLevel::Warning,
                "[{}] dial {} {} --> {} error: {error}",
                metadata.network.as_str().to_ascii_uppercase(),
                route.adapter.name(),
                metadata.source_detail(),
                metadata.remote_address()
            );
        } else {
            runtime_log!(
                self.proxy_dialer,
                LogLevel::Warning,
                "[{}] dial {} (match {}/{}) {} --> {} error: {error}",
                metadata.network.as_str().to_ascii_uppercase(),
                route.adapter.name(),
                route.rule_name,
                route.rule_payload,
                metadata.source_detail(),
                metadata.remote_address()
            );
        }
    }
}

const fn mode_to_u8(m: TunnelMode) -> u8 {
    match m {
        TunnelMode::Global => 0,
        TunnelMode::Rule => 1,
        TunnelMode::Direct => 2,
    }
}

const fn u8_to_mode(v: u8) -> TunnelMode {
    match v {
        0 => TunnelMode::Global,
        2 => TunnelMode::Direct,
        _ => TunnelMode::Rule,
    }
}
