//! Central proxy routing engine (`Tunnel`): mode dispatch (`rule`/`global`/`direct`),
//! FakeIP lookback, SNI sniffing, rule evaluation, outbound dialing, and bidirectional
//! streaming relay integrated with [`ConnectionManager`] and [`CacheStore`].
//!
//! Ported from `reference/mihomo/tunnel/tunnel.go`.

mod config_test;
#[cfg(feature = "embed")]
mod dry_run;
mod forwarding;
mod providers;
mod registry;

pub use config_test::{ConfigTest, TestProgress};
#[cfg(feature = "embed")]
pub use dry_run::DryRunMatch;
pub(crate) use forwarding::ForwardingStatus;
pub use forwarding::{ForwardingGeneration, ForwardingPause};
use registry::ProxyRegistry;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock, RwLock, Weak};
use std::time::{Duration, SystemTime};

use hickory_proto::op::Message;
use indexmap::IndexMap;
use mahoro_common::buffer_pool::PooledBuffer;
use mahoro_common::conn_trace::{
    FlowMetadataInit, FlowStatus, FlowTrace, FlowTraceGuard, TraceStage,
};
use mahoro_common::constant::{DnsMode, FindProcessMode, LogLevel, RuleType, TunnelMode};
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_common::structure::DynValue;
use mahoro_dns::fakeip::FakeIpPool;
use mahoro_dns::hosts::HostValue;
use mahoro_dns::resolver::{
    CacheAlgorithm, DnsResolver, IpFamily, QueryInitiator, ResolverConfig, with_query_initiator,
};
use mahoro_dns::upstream::{DnsDatagram, DnsIo, DnsStream, RESPECT_RULES_TAG, UpstreamRouter};
use mahoro_net::dialer::{DialOptions, Dialer};
use mahoro_outbound::adapter::{
    BoxFuture, DatagramSocket, DialContext, ProxyAdapter, ProxyInfo, ProxyType,
};
use mahoro_outbound::outbound::DirectAdapter;
use mahoro_rules::rule::logic::SubRulesMap;
use mahoro_rules::rule::parser::parse_rule_line;
use mahoro_rules::rule::{
    CompiledRuleTable, Rule, RuleMatchHelper, RuleRef, RuleWrapper, now_unix_secs,
};
use mahoro_transport::tlsmirror::enrollment;
use serde::Serialize;
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc, watch};

use crate::cache::CacheStore;
use crate::config::{ConfigError, RawConfig, ValidatedConfig};
use crate::dial_proxy::{RuntimeProxyDialer, runtime_log};
use crate::dial_retry::DialRetry;
use crate::dns_config::Geodata;
use crate::geo_rules::GeoRuleLists;
use crate::geo_runtime::GeoRuntime;
use crate::process::find_process;
use crate::proxy_provider::{ProxyProvider, ProxyProviders};
use crate::resource::http::HttpSettings;
use crate::resource::{ProviderRuntime, report_update};
use crate::rule_provider::{RuleProvider, RuleProviders};
use crate::sniffer::Sniffer;
use crate::stats::{ConnectionManager, ConnectionTracker, NewTrackerParams};
use crate::udp::UdpPacket;
use crate::udp_dispatch::UdpDispatcher;

fn set_hosts_destination(metadata: &mut Metadata, destination: HostValue) {
    metadata.dst_ip = destination.ip().map(|ip| ip.to_canonical());
    metadata.dst_ip_scope = match destination {
        HostValue::ScopedIpv6(scope) => Some(scope),
        _ => None,
    };
}

fn rule_time(timestamp: u64) -> OffsetDateTime {
    let time =
        OffsetDateTime::from_unix_timestamp(timestamp as i64).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    mahoro_common::local_time::to_local(time)
}

// Aligned to 4 × Shadowsocks AEAD max chunk (0x3fff = 16,383 bytes) to avoid tiny tail chunks.
const RELAY_BUF_SIZE: usize = if cfg!(feature = "low-memory") {
    0x3fff
} else {
    4 * 0x3fff
};
const FIRST_PAYLOAD_TIMEOUT: Duration = Duration::from_millis(200);
const FIRST_PAYLOAD_LIMIT: usize = 4096;

struct CloseTrackerOnDrop<'a>(&'a ConnectionTracker);

impl Drop for CloseTrackerOnDrop<'_> {
    fn drop(&mut self) {
        self.0.close();
    }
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

// 试匹配在实际胜出的分支记录位置，不能按规则正文反查：禁用项和相同规则仍占序号。
struct RuleProbe {
    mode: TunnelMode,
    index: usize,
    total: Option<usize>,
}

#[derive(Clone, Copy)]
enum RuleLookup {
    Destination,
    Process,
}

fn find_proxy_in_chain(
    mut adapter: Arc<dyn ProxyAdapter>,
    metadata: &Metadata,
    kinds: &[ProxyType],
) -> Option<Arc<dyn ProxyAdapter>> {
    loop {
        if kinds.contains(&adapter.proxy_type()) {
            return Some(adapter);
        }
        adapter = adapter.unwrap_member(metadata)?;
    }
}

/// Central proxy tunnel coordinating DNS, rules, proxies, cache, and connection statistics.
pub struct Tunnel {
    mode: AtomicU8,
    find_process_mode: AtomicU8,
    sniffer_enabled: AtomicBool,
    sniffer: Sniffer,
    rules: RwLock<Arc<CompiledRuleTable>>,
    sub_rules: SubRulesMap,
    geo: Option<Arc<GeoRuntime>>,
    rule_providers: RuleProviders,
    rule_provider_updates: watch::Sender<()>,
    provider_tasks: Arc<ProviderRuntime>,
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
    udp_dispatcher: OnceLock<Arc<UdpDispatcher>>,
    forwarding: OnceLock<Arc<ForwardingStatus>>,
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

/// 只在宿主持久化成功后提交；丢弃候选不会改变正在运行的隧道。
#[cfg(feature = "embed")]
#[must_use]
pub struct RuntimeUpdate {
    tunnel: Arc<Tunnel>,
    dns: mahoro_dns::resolver::ResolverUpdate,
    ipv6: bool,
    bootstrap_ipv6: bool,
    tcp_concurrent: bool,
    unified_delay: bool,
    dialer: Arc<Dialer>,
    http: Option<Arc<HttpSettings>>,
    loader: mahoro_rules::geodata::loader::LoaderKind,
}

#[cfg(feature = "embed")]
impl RuntimeUpdate {
    pub fn apply(self) {
        let tunnel = self.tunnel;
        tunnel.resolver.apply_runtime_update(self.dns);
        tunnel.resolver.set_ipv6(self.ipv6);
        tunnel.resolver.set_bootstrap_ipv6(self.bootstrap_ipv6);
        tunnel.resolver.set_tcp_concurrent(self.tcp_concurrent);
        tunnel
            .proxy_dialer
            .unified_delay
            .store(self.unified_delay, Ordering::Release);
        *tunnel
            .dialer
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = self.dialer;
        if let Some(http) = self.http {
            tunnel.provider_http.store(http);
        }
        if let Some(geo) = &tunnel.geo {
            geo.settings.loader.set(self.loader);
        }
    }
}

fn validate_fakeip_ranges(raw: &RawConfig) -> Result<(), String> {
    if raw.dns.uses_fake_ip()
        && raw.dns.fake_ip_range.is_empty()
        && raw.dns.fake_ip_range6.is_empty()
    {
        return Err(
            "disallow `fake-ip-range` and `fake-ip-range6` both empty with fake-ip mode".into(),
        );
    }
    Ok(())
}

fn fakeip_pool(
    raw: &RawConfig,
    cache: Option<&Arc<CacheStore>>,
    ipv6: bool,
) -> Result<Option<Arc<FakeIpPool>>, String> {
    let cidr = if ipv6 {
        &raw.dns.fake_ip_range6
    } else {
        &raw.dns.fake_ip_range
    };
    if !raw.dns.uses_fake_ip() || cidr.is_empty() {
        return Ok(None);
    }
    if !raw.dns.enable {
        FakeIpPool::validate_range(cidr).map_err(|error| error.to_string())?;
        return Ok(None);
    }
    let pool = match cache {
        Some(cache) if raw.profile.store_fake_ip => {
            FakeIpPool::persistent(cidr, cache.persistent_fakeip(ipv6))
        }
        _ => FakeIpPool::new(cidr, 1000),
    };
    pool.map(|pool| Some(Arc::new(pool)))
        .map_err(|error| error.to_string())
}

enum TunnelContinuity<'a> {
    ConfigTest {
        proxies: Box<ProxyRegistry>,
        warn: &'a mut dyn FnMut(String),
    },
    New(Arc<ConnectionManager>),
    Reload {
        tunnel: &'a Tunnel,
        raw: &'a RawConfig,
    },
}

impl TunnelContinuity<'_> {
    fn preserved_proxy(
        &self,
        definition: &IndexMap<String, DynValue>,
        next_raw: &RawConfig,
    ) -> Option<Arc<dyn ProxyAdapter>> {
        let Self::Reload { tunnel, raw } = self else {
            return None;
        };
        if !mahoro_outbound::TAILSCALE_ENABLED {
            return None;
        }
        if raw.tls.custom_certificates != next_raw.tls.custom_certificates
            || raw.routing_mark != next_raw.routing_mark
            || raw.interface_name != next_raw.interface_name
        {
            return None;
        }
        let Some(DynValue::String(name)) = definition.get("name") else {
            return None;
        };
        let previous = tunnel
            .get_proxy(name)
            .filter(|proxy| proxy.proxy_type() == ProxyType::Tailscale)?;
        raw.proxies
            .iter()
            .any(|entry| entry == definition)
            .then_some(previous)
    }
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
            rules: RwLock::new(Arc::new(CompiledRuleTable::default())),
            geo: None,
            rule_providers: RuleProviders::new(),
            rule_provider_updates: watch::Sender::new(()),
            sub_rules: SubRulesMap::default(),
            provider_tasks: Arc::default(),
            #[cfg(feature = "embed")]
            previous_providers: Weak::new(),
            #[cfg(feature = "embed")]
            rule_load_order: Vec::new(),
            #[cfg(feature = "embed")]
            dns_rule_providers: Default::default(),
            provider_http,
            proxy_providers: providers.clone(),
            proxy_dialer: Arc::new(RuntimeProxyDialer {
                proxies: RwLock::new(registry.proxies),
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
            udp_dispatcher: OnceLock::new(),
            forwarding: OnceLock::new(),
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

    /// Constructs a live [`Tunnel`] from a parsed mihomo [`RawConfig`].
    pub fn from_raw_config(
        raw: &RawConfig,
        cache: Option<Arc<CacheStore>>,
    ) -> Result<Arc<Self>, String> {
        let rules = raw
            .rules
            .iter()
            .map(|line| parse_rule_line(line, None).map_err(|e| format!("rule `{line}`: {e}")))
            .collect::<Result<_, _>>()?;
        Self::build(
            raw,
            rules,
            None,
            cache,
            TunnelContinuity::New(ConnectionManager::new()),
            Path::new("."),
        )
        .map_err(|error| error.to_string())
    }

    /// Rebuilds the routing tables while preserving the daemon's active connections and counters.
    pub fn from_validated_config(
        config: &ValidatedConfig,
        cache: Option<Arc<CacheStore>>,
        stats: Arc<ConnectionManager>,
    ) -> Result<Arc<Self>, String> {
        Self::from_validated_config_at(config, cache, stats, Path::new("."))
    }

    pub fn from_validated_config_at(
        config: &ValidatedConfig,
        cache: Option<Arc<CacheStore>>,
        stats: Arc<ConnectionManager>,
        home: &Path,
    ) -> Result<Arc<Self>, String> {
        Self::from_validated_config_at_with_diagnostic(config, cache, stats, home)
            .map_err(|error| error.to_string())
    }

    /// Builds routing tables with typed configuration diagnostics for compatibility dispatch.
    pub fn from_validated_config_at_with_diagnostic(
        config: &ValidatedConfig,
        cache: Option<Arc<CacheStore>>,
        stats: Arc<ConnectionManager>,
        home: &Path,
    ) -> Result<Arc<Self>, ConfigError> {
        Self::from_validated_config_with(config, cache, TunnelContinuity::New(stats), home)
    }

    /// Validate a replacement against its own proxy and provider definitions,
    /// reusing immutable rule patterns from the active generation where possible.
    pub fn parse_reload_at(&self, buf: &[u8], home: &Path) -> Result<ValidatedConfig, ConfigError> {
        let previous = self.rules.read().ok().map(|table| table.clone());
        crate::config::parse_with_home(buf, Some(home), previous.as_deref(), &mut |_| Ok(()))
    }

    /// Rebuilds the live tunnel and retains unchanged named Tailscale devices.
    pub fn reload_validated_config_at(
        config: &ValidatedConfig,
        cache: Option<Arc<CacheStore>>,
        previous: &Self,
        previous_raw: &RawConfig,
        home: &Path,
    ) -> Result<Arc<Self>, String> {
        Self::from_validated_config_with(
            config,
            cache,
            TunnelContinuity::Reload {
                tunnel: previous,
                raw: previous_raw,
            },
            home,
        )
        .map_err(|error| error.to_string())
    }

    fn from_validated_config_with(
        config: &ValidatedConfig,
        cache: Option<Arc<CacheStore>>,
        continuity: TunnelContinuity<'_>,
        home: &Path,
    ) -> Result<Arc<Self>, ConfigError> {
        Self::build(
            &config.raw,
            config.rules.clone(),
            Some(config),
            cache,
            continuity,
            home,
        )
    }

    /// Checks whether configured rules or DNS filters need external geodata.
    #[must_use]
    pub fn needs_geodata(config: &ValidatedConfig) -> bool {
        crate::dns_config::needs_geodata(&config.raw, &GeoRuleLists::from_rules(config.all_rules()))
            || config
                .raw
                .rule_providers
                .values()
                .any(RuleProvider::payload_uses_geodata)
    }

    /// Prepares geodata before activating the configured tunnel.
    pub async fn prepare_geodata(config: &ValidatedConfig, home: &Path) -> Result<(), String> {
        crate::dns_config::prepare_geodata(
            &config.raw,
            home,
            &GeoRuleLists::from_rules(config.all_rules()),
        )
        .await
    }

    fn build(
        raw: &RawConfig,
        rules: Vec<RuleRef>,
        validated: Option<&ValidatedConfig>,
        cache: Option<Arc<CacheStore>>,
        continuity: TunnelContinuity<'_>,
        home: &Path,
    ) -> Result<Arc<Self>, ConfigError> {
        let sub_rules = validated.map(|config| &config.sub_rules);
        let mode = raw.mode;
        let stats = match &continuity {
            TunnelContinuity::ConfigTest { .. } => ConnectionManager::new(),
            TunnelContinuity::New(stats) => stats.clone(),
            TunnelContinuity::Reload { tunnel, .. } => tunnel.stats().clone(),
        };
        let trace_reload = matches!(continuity, TunnelContinuity::Reload { .. });
        let trace_config = if raw.connection_trace.enable || trace_reload {
            Some(
                raw.connection_trace
                    .to_trace_config()
                    .map_err(ConfigError::from)?,
            )
        } else {
            None
        };
        let previous_rules = match &continuity {
            TunnelContinuity::Reload { tunnel, .. } => {
                tunnel.rules.read().ok().map(|table| table.clone())
            }
            _ => None,
        };
        #[cfg(feature = "embed")]
        let previous = match &continuity {
            TunnelContinuity::Reload { tunnel, raw } => Some((*tunnel, *raw)),
            _ => None,
        };
        let mut stderr = |message: String| eprintln!("{message}");
        let (registry, warn): (_, &mut dyn FnMut(String)) = match continuity {
            TunnelContinuity::ConfigTest { proxies, warn } => (*proxies, warn),
            lifecycle => (
                ProxyRegistry::prepare(
                    raw,
                    validated.map(|config| &config.proxy_groups),
                    cache.as_deref(),
                    Some(&lifecycle),
                    home,
                )?,
                &mut stderr,
            ),
        };
        let geo_rules = GeoRuleLists::from_rules(
            rules
                .iter()
                .chain(sub_rules.into_iter().flat_map(|map| map.values().flatten())),
        );
        let geo = Arc::new(GeoRuntime::new(raw, home, &geo_rules)?);

        let mut rule_providers = RuleProviders::new();
        let rule_provider_updates = watch::Sender::new(());
        for (name, definition) in &raw.rule_providers {
            #[cfg(feature = "embed")]
            if let Some((tunnel, old)) = previous
                && !tunnel.provider_tasks.is_stopped()
                && tunnel.geo.as_ref().is_some_and(|geo| geo.home == home)
                && old.rule_providers.get(name) == Some(definition)
                && let Some(provider) = tunnel.rule_providers.get(name)
                && provider.reusable()
            {
                rule_providers.insert(name.clone(), provider.clone());
                continue;
            }
            let provider = RuleProvider::from_config(
                name,
                definition,
                home,
                geo.clone(),
                rule_provider_updates.clone(),
            )?;
            rule_providers.insert(name.clone(), Arc::new(provider));
        }
        let hosts = crate::hosts_config::parse_hosts(raw, &mut *warn)?;
        // Keep the same diagnostic priority for primary, fallback, policy,
        // proxy, direct and bootstrap resolvers as config.parseDNS.
        let nameservers = crate::dns_config::primary_nameservers(&raw.dns)?;
        let (fallback_nameservers, fallback_addresses) =
            crate::dns_config::parse_nameservers_with_addresses(
                raw.dns.fallback.iter().map(String::as_str),
                raw.dns.respect_rules,
            )?;
        let policy = crate::dns_config::nameserver_policy(
            &geo.sites,
            &rule_providers,
            &raw.dns.nameserver_policy,
            "dns.nameserver-policy",
            raw.dns.respect_rules,
        )?;
        let proxy_nameservers = crate::dns_config::parse_nameservers(
            raw.dns.proxy_server_nameserver.iter().map(String::as_str),
            false,
        )?;
        let proxy_policy = crate::dns_config::nameserver_policy(
            &geo.sites,
            &rule_providers,
            &raw.dns.proxy_server_nameserver_policy,
            "dns.proxy-server-nameserver-policy",
            false,
        )?;
        if proxy_nameservers.is_empty() && !raw.dns.proxy_server_nameserver_policy.is_empty() {
            return Err("disallow empty `proxy-server-nameserver` when `proxy-server-nameserver-policy` is set".into());
        }
        let direct_nameservers = crate::dns_config::parse_nameservers(
            raw.dns.direct_nameserver.iter().map(String::as_str),
            false,
        )?;
        let default_nameservers = crate::dns_config::bootstrap_nameservers(&raw.dns)?;
        raw.dns.validate_fake_ip_prefixes()?;
        let fakeip_filter = crate::dns_config::fakeip_filter(
            raw,
            &fallback_addresses,
            &geo.sites,
            &rule_providers,
            warn,
        )?;
        let dns_mode = if raw.dns.enable {
            raw.dns.enhanced_mode
        } else {
            DnsMode::Normal
        };
        validate_fakeip_ranges(raw)?;
        let fakeip_v4 = fakeip_pool(raw, cache.as_ref(), false)?;
        let fakeip_v6 = fakeip_pool(raw, cache.as_ref(), true)?;
        // parseDNS validates fallback filters only after policy and FakeIP.
        let fallback =
            crate::dns_config::fallback(fallback_nameservers, raw, &geo.sites, &geo.ips)?;
        let fallback = if raw.dns.enable {
            Arc::new(fallback)
        } else {
            Arc::default()
        };
        let dialer = Self::dialer_for(raw);
        let dns = ResolverConfig {
            mode: dns_mode,
            ipv6: raw.ipv6 && (!raw.dns.enable || raw.dns.ipv6),
            bootstrap_ipv6: raw.ipv6,
            prefer_h3: raw.dns.prefer_h3,
            tcp_concurrent: raw.tcp_concurrent,
            nameservers,
            fallback,
            default_nameservers,
            policy: Arc::new(policy),
            hosts: Arc::new(hosts),
            use_hosts: raw.dns.use_hosts,
            fakeip_v4,
            fakeip_v6,
            fakeip_filter,
            fakeip_disable_mapping: raw.dns.fake_ip_disable_mapping,
            fakeip_ttl: raw.dns.fake_ip_ttl,
            cache_max_size: raw.dns.cache_max_size,
            cache_algorithm: match raw.dns.cache_algorithm.as_str() {
                "arc" => CacheAlgorithm::Arc,
                _ => CacheAlgorithm::Lru,
            },
            tls_options: crate::dns_config::tls_options(raw),
            dial_options: dialer.default_options().clone(),
            ..Default::default()
        };
        let resolver = if raw.dns.enable {
            DnsResolver::new(dns)
                .with_proxy_server(proxy_nameservers, proxy_policy)
                .with_direct(direct_nameservers, raw.dns.direct_nameserver_follow_policy)
        } else {
            DnsResolver::new_system_default(dns)
        };
        let resolver = Arc::new(resolver);
        let mut tunnel = Self::with_registry(
            mode,
            resolver,
            dialer,
            stats,
            cache,
            registry,
            geo.settings.http.clone(),
        );
        tunnel
            .proxy_dialer
            .unified_delay
            .store(raw.unified_delay, Ordering::Release);
        tunnel
            .find_process_mode
            .store(raw.find_process_mode as u8, Ordering::Release);
        tunnel.geo = Some(geo.clone());
        tunnel
            .proxy_dialer
            .custom_trust_certificates
            .get_or_init(|| raw.tls.custom_certificates.clone());
        tunnel.sniffer = Sniffer::new(&raw.sniffer, &geo, &rule_providers)?;
        tunnel.rule_providers = rule_providers;
        tunnel.rule_provider_updates = rule_provider_updates;
        #[cfg(feature = "embed")]
        {
            if let Some((previous, _)) = previous {
                tunnel.previous_providers = Arc::downgrade(&previous.provider_tasks);
            }
            tunnel.dns_rule_providers = crate::dns_config::dns_rule_providers(&raw.dns);
            tunnel.rule_load_order = providers::rule_load_order(
                &tunnel.dns_rule_providers,
                &tunnel.rule_providers,
                &rules,
            );
        }
        tunnel.sub_rules = sub_rules.cloned().unwrap_or_default();
        tunnel.enrollment_routes = validated
            .into_iter()
            .flat_map(|config| &config.named_proxy)
            .filter_map(|proxy| {
                let mirror = proxy.tlsmirror.as_ref()?;
                mirror.connection_enrolment.as_ref()?;
                let key = mirror.carrier.primary_key().ok()?;
                let host = enrollment::server_host(&enrollment::server_identifier(&key));
                Some((proxy.listener.name.clone(), (host, key)))
            })
            .collect();
        tunnel.set_sniffer_enabled(raw.sniffer.enable);

        let wrapped = rules
            .into_iter()
            .map(|rule| Arc::new(RuleWrapper::new(rule)))
            .collect();
        tunnel.rules = RwLock::new(Arc::new(CompiledRuleTable::compile(
            wrapped,
            previous_rules.as_deref(),
        )));
        let tunnel = Arc::new(tunnel);
        if let Some(trace_config) = trace_config {
            tunnel.stats().traces().reconfigure_on_reload(trace_config);
        }
        if raw.dns.enable {
            tunnel
                .resolver
                .set_upstream_router(Arc::new(DnsRoute(Arc::downgrade(&tunnel))));
        }
        geo.attach(&tunnel);
        Ok(tunnel)
    }

    /// Retains databases activated by prior configurations of the same daemon.
    pub fn inherit_geodata_usage(&self, previous: &Self) {
        if let (Some(geo), Some(previous)) = (&self.geo, &previous.geo) {
            geo.inherit_usage(previous);
        }
    }

    /// Keeps queued ingress packets and their partitions through daemon reload.
    pub fn inherit_udp_dispatcher(&self, previous: &Self) {
        assert!(
            self.udp_dispatcher
                .set(previous.udp_dispatcher().clone())
                .is_ok()
        );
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

    fn dialer_for(raw: &RawConfig) -> Arc<Dialer> {
        let mark = raw.effective_routing_mark() as u32;
        let options = DialOptions {
            interface_name: (!raw.interface_name.is_empty()).then(|| raw.interface_name.clone()),
            routing_mark: (mark != 0).then_some(mark),
            disable_keepalive: raw.disable_keep_alive,
            keepalive_idle: raw.keep_alive_idle,
            keepalive_interval: raw.keep_alive_interval,
            ..Default::default()
        };
        Arc::new(Dialer::new(options).with_tcp_concurrent(raw.tcp_concurrent))
    }

    /// 只接受同一配置的 hosts、主上游、IPv6、并发拨号、统一延迟、UA 和 Geo 加载策略。
    /// 宿主串行完成准备和提交；规则、策略、地址池范围或其他结构变化须完整重载。
    #[cfg(feature = "embed")]
    pub fn prepare_runtime_update(
        self: &Arc<Self>,
        raw: &RawConfig,
    ) -> Result<RuntimeUpdate, String> {
        let hosts = crate::hosts_config::parse_hosts(raw, |_| {})?;
        let servers = crate::dns_config::primary_nameservers(&raw.dns)?;
        raw.dns.validate_fake_ip_prefixes()?;
        validate_fakeip_ranges(raw)?;
        // 初次启动时 IPv6 可能关闭，首次打开才有 IPv6 地址段可供建池。
        let pool = if self.resolver.has_fakeip_v6_pool() {
            None
        } else {
            fakeip_pool(raw, self.cache.as_ref(), true)?
        };
        Ok(RuntimeUpdate {
            tunnel: self.clone(),
            dns: self.resolver.prepare_runtime_update(hosts, servers, pool),
            ipv6: raw.ipv6 && (!raw.dns.enable || raw.dns.ipv6),
            bootstrap_ipv6: raw.ipv6,
            tcp_concurrent: raw.tcp_concurrent,
            unified_delay: raw.unified_delay,
            dialer: Self::dialer_for(raw),
            http: (self.provider_http.load().agent != raw.global_ua)
                .then(|| Arc::new(HttpSettings::from(raw))),
            loader: mahoro_rules::geodata::loader::LoaderKind::parse(&raw.geodata_loader),
        })
    }

    /// Applies hot settings without discarding the live rules, proxy selections, or DNS cache.
    pub fn apply_runtime_settings(&self, raw: &RawConfig) {
        self.set_mode(raw.mode);
        self.proxy_dialer
            .unified_delay
            .store(raw.unified_delay, Ordering::Release);
        self.find_process_mode
            .store(raw.find_process_mode as u8, Ordering::Release);
        self.set_sniffer_enabled(raw.sniffer.enable);
        self.resolver
            .set_ipv6(raw.ipv6 && (!raw.dns.enable || raw.dns.ipv6));
        self.resolver.set_bootstrap_ipv6(raw.ipv6);
        self.resolver.set_tcp_concurrent(raw.tcp_concurrent);
        let dialer = Self::dialer_for(raw);
        self.resolver
            .set_dial_options(dialer.default_options().clone());
        *self
            .dialer
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = dialer;
    }

    #[must_use]
    pub fn proxy_providers(&self) -> &ProxyProviders {
        &self.proxy_providers
    }

    pub async fn refresh_proxy_provider(
        self: &Arc<Self>,
        provider: &ProxyProvider,
    ) -> Result<(), String> {
        provider.update_with_changed(self).await.map(|_| ())
    }

    /// Prepares inline and fallback rules evaluated during configuration testing and startup.
    pub async fn prepare_rule_provider_payloads(&self) {
        for (name, provider) in &self.rule_providers {
            if let Err(error) = provider.prepare_payload().await {
                eprintln!("prepare rule provider {name} payload: {error}");
            }
        }
    }

    #[must_use]
    pub fn rule_providers(&self) -> &RuleProviders {
        &self.rule_providers
    }

    /// Subscribes to successful replacements of the rule provider contents.
    #[must_use]
    pub fn rule_provider_updates(&self) -> watch::Receiver<()> {
        self.rule_provider_updates.subscribe()
    }

    pub async fn refresh_rule_provider(
        self: &Arc<Self>,
        provider: &RuleProvider,
    ) -> Result<(), String> {
        provider.update_with_changed(self).await.map(|_| ())
    }

    fn schedule_proxy_health_check(
        self: &Arc<Self>,
        provider: &Arc<ProxyProvider>,
        interval: Duration,
    ) {
        let tunnel = Arc::downgrade(self);
        let mut updates = provider.health_updates();
        let provider = Arc::downgrade(provider);
        self.provider_tasks.spawn(async move {
            let start = tokio::time::Instant::now() + interval;
            let mut ticker = tokio::time::interval_at(start, interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut changed = true;
            loop {
                {
                    let (Some(tunnel), Some(provider)) = (tunnel.upgrade(), provider.upgrade())
                    else {
                        break;
                    };
                    if changed || provider.recently_used(interval) {
                        provider
                            .automatic_health_check(&tunnel.dial_context())
                            .await;
                    }
                }
                tokio::select! {
                    _ = ticker.tick() => changed = false,
                    result = updates.changed() => {
                        if result.is_err() {
                            break;
                        }
                        changed = true;
                    },
                }
            }
        });
    }

    fn schedule_provider_refresh<P: Send + Sync + 'static>(
        self: &Arc<Self>,
        provider: &Arc<P>,
        initial: (Duration, bool),
        name: String,
        next_refresh_delay: fn(&P) -> Option<Duration>,
        update: impl for<'a> Fn(&'a Arc<Tunnel>, &'a P) -> BoxFuture<'a, Result<bool, String>>
        + Send
        + 'static,
    ) {
        let tunnel = Arc::downgrade(self);
        let provider = Arc::downgrade(provider);
        self.provider_tasks.spawn(async move {
            let (mut delay, mut stale_cache) = initial;
            loop {
                tokio::time::sleep(delay).await;
                let (Some(tunnel), Some(provider)) = (tunnel.upgrade(), provider.upgrade()) else {
                    break;
                };
                let force = std::mem::take(&mut stale_cache);
                if force {
                    runtime_log!(
                        tunnel.proxy_dialer,
                        LogLevel::Warning,
                        "[Provider] {name} not updated for a long time, force refresh",
                    );
                }
                let result = update(&tunnel, &provider).await;
                report_update(&tunnel.proxy_dialer, &name, result);
                if force && !cfg!(feature = "embed") {
                    // The initial timer was already due when the stale cache forced a refresh.
                    delay = Duration::ZERO;
                    continue;
                }
                let Some(next) = next_refresh_delay(&provider) else {
                    break;
                };
                delay = next;
            }
        });
    }

    pub fn stop_provider_updates(&self) {
        self.provider_tasks.stop();
    }

    /// 等待这一代的监听、下载与定时任务全部退出。停止后不可重新启动。
    #[cfg(feature = "embed")]
    pub async fn shutdown_providers(&self) {
        self.provider_tasks.shutdown().await;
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
        packets: &mut mpsc::Receiver<UdpPacket<R>>,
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
        if let Ok(mut guard) = self.rules.write() {
            *guard = compiled;
        }
    }

    /// Replaces the active proxy registry atomically.
    pub fn update_proxies(&self, proxies: IndexMap<String, Arc<dyn ProxyAdapter>>) {
        if let Ok(mut guard) = self.proxy_dialer.proxies.write() {
            *guard = proxies;
        }
    }

    /// Registers a single proxy or group by name.
    pub fn insert_proxy(&self, adapter: Arc<dyn ProxyAdapter>) {
        if let Ok(mut guard) = self.proxy_dialer.proxies.write() {
            guard.insert(adapter.name().to_string(), adapter);
        }
    }

    /// Looks up a proxy or group by name.
    #[must_use]
    pub fn get_proxy(&self, name: &str) -> Option<Arc<dyn ProxyAdapter>> {
        self.proxy_dialer.proxies.read().ok()?.get(name).cloned()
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
        self.proxy_dialer
            .proxies
            .read()
            .map(|proxies| proxies.clone())
            .unwrap_or_default()
    }

    /// Applies and persists a selection without rechecking the member.
    pub fn select_proxy(&self, group_name: &str, proxy_name: &str) -> Result<(), String> {
        let group = self
            .get_proxy(group_name)
            .ok_or_else(|| format!("proxy group `{group_name}` not found"))?;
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
        let probe = group.select_with_probe(proxy_name, &self.dial_context())?;
        self.persist_selection(group_name, proxy_name);
        if let Some(probe) = probe {
            // The check belongs to the daemon even if the control request disconnects.
            let _ = tokio::spawn(probe).await;
        }
        Ok(())
    }

    fn persist_selection(&self, group_name: &str, proxy_name: &str) {
        if let Some(cache) = &self.cache {
            let _ = cache.set_selected(group_name, proxy_name);
        }
    }

    /// Returns snapshots of all compiled rules (`GET /rules`).
    #[must_use]
    pub fn rules_info(&self) -> Vec<RuleInfo> {
        let Ok(guard) = self.rules.read() else {
            return Vec::new();
        };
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
        if let Ok(guard) = self.rules.read() {
            guard.set_rules_disabled(updates);
        }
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

    #[cfg(feature = "mitm")]
    pub(crate) fn log_warning(&self, message: String) {
        mahoro_outbound::adapter::ProxyDialer::log(
            self.proxy_dialer.as_ref(),
            LogLevel::Warning,
            message,
        );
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

    pub(crate) fn log_dial_error(
        &self,
        route: &MatchOutcome,
        metadata: &Metadata,
        error: &io::Error,
    ) {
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

    /// Dials a daemon-owned UDP service, optionally through a tracked named outbound.
    pub async fn dial_service_udp(
        &self,
        name: &str,
        mut metadata: Metadata,
    ) -> io::Result<(Box<dyn DatagramSocket>, SocketAddr)> {
        let context = self.dial_context();
        if name.is_empty() {
            DnsRoute::resolve_destination(&mut metadata, &context.resolver).await?;
            let dial = DirectAdapter::new()
                .dial_datagram(&metadata, &context)
                .await?;
            return Ok((dial.socket, dial.destination));
        }
        let proxy = self.get_proxy(name).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("proxyName[{name}] not found"),
            )
        })?;
        if !proxy.support_udp() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("proxy adapter [{name}] UDP is not supported"),
            ));
        }
        let dial = proxy.dial_datagram(&metadata, &context).await?;
        let target = dial.destination;
        Ok((self.stats().track_datagram(dial, metadata, None), target))
    }

    /// Evaluates routing mode & rules against `metadata` and resolves the target [`ProxyAdapter`].
    pub async fn match_proxy(&self, metadata: &mut Metadata) -> MatchOutcome {
        Self::apply_dns_mapping(&self.resolver, metadata);
        self.match_proxy_for_destination(metadata, None).await
    }

    pub(crate) async fn match_inbound(&self, metadata: &mut Metadata) -> io::Result<MatchOutcome> {
        self.route_inbound(metadata, None).await
    }

    async fn route_inbound(
        &self,
        metadata: &mut Metadata,
        probe: Option<&mut RuleProbe>,
    ) -> io::Result<MatchOutcome> {
        if !metadata.special_proxy.is_empty() {
            let adapter = self.get_proxy(&metadata.special_proxy).ok_or_else(|| {
                io::Error::other(format!("proxy {} not found", metadata.special_proxy))
            })?;
            if probe.is_none() {
                mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                    mode: "special_proxy",
                    rule_index: None,
                    sub_rule: None,
                    rule_type: None,
                    rule_payload: None,
                    target: adapter.name().to_owned(),
                    action: "match",
                });
            }
            return Ok(MatchOutcome {
                adapter,
                rule_name: String::new(),
                rule_payload: String::new(),
            });
        }
        Ok(self.match_proxy_for_destination(metadata, probe).await)
    }

    async fn match_proxy_for_destination(
        &self,
        metadata: &mut Metadata,
        mut probe: Option<&mut RuleProbe>,
    ) -> MatchOutcome {
        if !metadata.host.is_empty()
            && let Some(destination) = self.resolver.host_override(&metadata.host)
            && destination.ip().is_some()
        {
            let override_ip = destination.ip().map(|ip| ip.to_canonical());
            set_hosts_destination(metadata, destination);
            if probe.is_some() {
                metadata.dns_mode = DnsMode::Hosts;
            } else {
                mahoro_common::conn_trace::record_with(|| TraceStage::Hosts {
                    outcome: "override",
                    host: Some(metadata.host.clone()),
                    dst_ip: override_ip.map(|ip| ip.to_string()),
                });
            }
        }
        let process_mode = self.find_process_mode.load(Ordering::Acquire);
        let mut process_pending = (mahoro_net::process::SUPPORTED
            || cfg!(feature = "android-cmfa"))
            && metadata.inbound_type != InboundType::Inner
            && process_mode != FindProcessMode::Off as u8;
        if process_pending && process_mode == FindProcessMode::Always as u8 {
            find_process(metadata).await;
            process_pending = false;
        }
        let direct = || {
            self.get_proxy("DIRECT")
                .unwrap_or_else(|| Arc::new(DirectAdapter::new()))
        };

        match probe
            .as_ref()
            .map_or_else(|| self.mode(), |probe| probe.mode)
        {
            TunnelMode::Direct => {
                let adapter = direct();
                if probe.is_none() {
                    mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                        mode: "direct",
                        rule_index: None,
                        sub_rule: None,
                        rule_type: None,
                        rule_payload: None,
                        target: adapter.name().to_owned(),
                        action: "match",
                    });
                }
                MatchOutcome {
                    adapter,
                    rule_name: String::new(),
                    rule_payload: String::new(),
                }
            }
            TunnelMode::Global => {
                let global = self.get_proxy("GLOBAL").unwrap_or_else(direct);
                if probe.is_none() {
                    mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                        mode: "global",
                        rule_index: None,
                        sub_rule: None,
                        rule_type: None,
                        rule_payload: None,
                        target: global.name().to_owned(),
                        action: "match",
                    });
                }
                MatchOutcome {
                    adapter: global,
                    rule_name: String::new(),
                    rule_payload: String::new(),
                }
            }
            TunnelMode::Rule => {
                let mut rematched = HashSet::new();
                loop {
                    let sub_rules = self.sub_rules.get(&metadata.special_rules);
                    if let Some(probe) = probe.as_deref_mut() {
                        probe.index = 0;
                        probe.total = sub_rules.map(Vec::len);
                    }
                    let matched = if let Some(rules) = sub_rules {
                        self.match_rule_list(
                            metadata,
                            rules
                                .iter()
                                .enumerate()
                                .map(|(index, rule)| (index, rule, None)),
                            &mut process_pending,
                            probe.as_deref_mut(),
                        )
                        .await
                    } else {
                        let table = self
                            .rules
                            .read()
                            .map(|rules| Arc::clone(&rules))
                            .unwrap_or_default();
                        self.match_compiled_rules(
                            metadata,
                            &table,
                            &mut process_pending,
                            probe.as_deref_mut(),
                        )
                        .await
                    };
                    let Some(matched) = matched else {
                        let adapter = direct();
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: None,
                                sub_rule: (!metadata.special_rules.is_empty())
                                    .then(|| metadata.special_rules.clone()),
                                rule_type: None,
                                rule_payload: None,
                                target: adapter.name().to_owned(),
                                action: "default_direct",
                            });
                        }
                        return MatchOutcome {
                            adapter,
                            rule_name: String::new(),
                            rule_payload: String::new(),
                        };
                    };
                    let Some(target) = matched.adapter.rematch_target() else {
                        return matched;
                    };
                    if !rematched.insert(matched.adapter.name().to_owned()) {
                        return matched;
                    }
                    if let Some(name) = &target.name {
                        metadata.rematch_name.clone_from(name);
                    }
                    if let Some(sub_rule) = &target.sub_rule {
                        metadata.special_rules.clone_from(sub_rule);
                    }
                }
            }
        }
    }

    async fn resolve_rule_host(&self, host: &str) -> Option<IpAddr> {
        with_query_initiator(QueryInitiator::Rule, self.resolver.resolve_real_ip(host))
            .await
            .ok()
            .and_then(|result| result.choose_ip(IpFamily::V4))
    }

    async fn match_compiled_rules(
        &self,
        metadata: &mut Metadata,
        table: &CompiledRuleTable,
        process_pending: &mut bool,
        mut probe: Option<&mut RuleProbe>,
    ) -> Option<MatchOutcome> {
        let rules = table.rules();
        if let Some(probe) = probe.as_deref_mut() {
            probe.total = Some(rules.len());
        }
        if rules.is_empty() {
            return None;
        }
        if !table.is_indexed() {
            return self
                .match_rule_list(
                    metadata,
                    rules
                        .iter()
                        .enumerate()
                        .filter(|(_, rule)| !rule.is_disabled())
                        .map(|(index, rule)| (index, rule.unwrap_inner(), Some(rule.as_ref()))),
                    process_pending,
                    probe,
                )
                .await;
        }

        let now = probe.is_none().then(now_unix_secs);
        let fallback = table.fallback();
        let mut resolution = None;
        let mut start_idx = 0usize;
        let mut fb_pos = 0usize;

        let record_misses = |from: usize, to: usize| {
            let Some(now) = now else { return };
            if from == 0 {
                table.record_prefix_misses(to, now);
            } else {
                for rule in &rules[from..to] {
                    if !rule.is_disabled() {
                        rule.add_misses(1, now);
                    }
                }
            }
        };

        while start_idx < rules.len() {
            let mut best_indexed = table.first_indexed_match(metadata, start_idx);
            while fb_pos < fallback.len() && fallback[fb_pos] < start_idx {
                fb_pos += 1;
            }

            let mut winner: Option<(usize, String)> = None;
            while let Some(&idx) = fallback.get(fb_pos) {
                if best_indexed.is_some_and(|best| idx >= best) {
                    break;
                }
                fb_pos += 1;
                let wrapper = &rules[idx];
                if wrapper.is_disabled() {
                    continue;
                }
                let had_dst_ip = metadata.dst_ip.is_some();
                let (matched, adapter_name) = loop {
                    let (matched, adapter, lookup) = self.evaluate_rule(
                        wrapper.unwrap_inner(),
                        metadata,
                        resolution,
                        *process_pending,
                    );
                    match lookup {
                        Some(RuleLookup::Destination) => {
                            resolution = Some(self.resolve_rule_host(&metadata.host).await);
                        }
                        Some(RuleLookup::Process) => {
                            *process_pending = false;
                            find_process(metadata).await;
                        }
                        None => break (matched, adapter),
                    }
                };
                if matched {
                    winner = Some((idx, adapter_name));
                    break;
                }
                if !had_dst_ip
                    && let Some(ip) = metadata.dst_ip
                    && let Some(ip_hit) = table.first_dst_ip_match(ip, idx + 1)
                {
                    best_indexed = Some(best_indexed.map_or(ip_hit, |prev| prev.min(ip_hit)));
                }
            }

            let (win_idx, adapter_name) = if let Some((idx, name)) = &winner {
                (*idx, name.as_str())
            } else if let Some(idx) = best_indexed {
                (idx, rules[idx].adapter())
            } else {
                record_misses(start_idx, rules.len());
                return None;
            };

            record_misses(start_idx, win_idx);
            if let Some(now) = now {
                rules[win_idx].record_hit_at(now);
            }

            if let Some(adapter) = self.get_proxy(adapter_name) {
                let rule = rules[win_idx].unwrap_inner();
                let adapter = match find_proxy_in_chain(
                    Arc::clone(&adapter),
                    metadata,
                    &[ProxyType::Pass, ProxyType::Rematch],
                ) {
                    Some(action) if action.proxy_type() == ProxyType::Pass => {
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: Some(win_idx),
                                sub_rule: None,
                                rule_type: Some(rule.rule_type().as_str().to_owned()),
                                rule_payload: Some(rule.payload().to_owned()),
                                target: adapter_name.to_owned(),
                                action: "pass",
                            });
                        }
                        start_idx = win_idx + 1;
                        continue;
                    }
                    Some(action) => {
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: Some(win_idx),
                                sub_rule: None,
                                rule_type: Some(rule.rule_type().as_str().to_owned()),
                                rule_payload: Some(rule.payload().to_owned()),
                                target: action.name().to_owned(),
                                action: "rematch",
                            });
                        }
                        action
                    }
                    None if metadata.network == Network::Udp && !adapter.support_udp() => {
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: Some(win_idx),
                                sub_rule: None,
                                rule_type: Some(rule.rule_type().as_str().to_owned()),
                                rule_payload: Some(rule.payload().to_owned()),
                                target: adapter_name.to_owned(),
                                action: "udp_unsupported_skip",
                            });
                        }
                        start_idx = win_idx + 1;
                        continue;
                    }
                    None => {
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: Some(win_idx),
                                sub_rule: None,
                                rule_type: Some(rule.rule_type().as_str().to_owned()),
                                rule_payload: Some(rule.payload().to_owned()),
                                target: adapter.name().to_owned(),
                                action: "match",
                            });
                        }
                        adapter
                    }
                };
                if let Some(probe) = probe {
                    probe.index = win_idx + 1;
                }
                return Some(MatchOutcome {
                    adapter,
                    rule_name: rule.rule_type().as_str().to_string(),
                    rule_payload: rule.payload().to_string(),
                });
            }

            start_idx = win_idx + 1;
        }
        None
    }

    async fn match_rule_list<'a>(
        &self,
        metadata: &mut Metadata,
        rules: impl Iterator<Item = (usize, &'a RuleRef, Option<&'a RuleWrapper>)>,
        process_pending: &mut bool,
        probe: Option<&mut RuleProbe>,
    ) -> Option<MatchOutcome> {
        let now = probe.is_none().then(now_unix_secs);
        let mut resolution = None;
        for (index, rule, wrapper) in rules {
            let (matched, adapter_name) = loop {
                let (matched, adapter, lookup) =
                    self.evaluate_rule(rule, metadata, resolution, *process_pending);
                match lookup {
                    Some(RuleLookup::Destination) => {
                        resolution = Some(self.resolve_rule_host(&metadata.host).await);
                    }
                    Some(RuleLookup::Process) => {
                        *process_pending = false;
                        find_process(metadata).await;
                    }
                    None => break (matched, adapter),
                }
            };
            if let (Some(wrapper), Some(now)) = (wrapper, now) {
                wrapper.record_match_at(matched, now);
            }
            if matched && let Some(adapter) = self.get_proxy(&adapter_name) {
                let sub_rule_name =
                    (!metadata.special_rules.is_empty()).then_some(metadata.special_rules.as_str());
                let adapter = match find_proxy_in_chain(
                    Arc::clone(&adapter),
                    metadata,
                    &[ProxyType::Pass, ProxyType::Rematch],
                ) {
                    Some(action) if action.proxy_type() == ProxyType::Pass => {
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: Some(index),
                                sub_rule: sub_rule_name.map(str::to_owned),
                                rule_type: Some(rule.rule_type().as_str().to_owned()),
                                rule_payload: Some(rule.payload().to_owned()),
                                target: adapter_name.clone(),
                                action: "pass",
                            });
                        }
                        continue;
                    }
                    Some(action) => {
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: Some(index),
                                sub_rule: sub_rule_name.map(str::to_owned),
                                rule_type: Some(rule.rule_type().as_str().to_owned()),
                                rule_payload: Some(rule.payload().to_owned()),
                                target: action.name().to_owned(),
                                action: "rematch",
                            });
                        }
                        action
                    }
                    None if metadata.network == Network::Udp && !adapter.support_udp() => {
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: Some(index),
                                sub_rule: sub_rule_name.map(str::to_owned),
                                rule_type: Some(rule.rule_type().as_str().to_owned()),
                                rule_payload: Some(rule.payload().to_owned()),
                                target: adapter_name.clone(),
                                action: "udp_unsupported_skip",
                            });
                        }
                        continue;
                    }
                    None => {
                        if probe.is_none() {
                            mahoro_common::conn_trace::record_with(|| TraceStage::RuleMatch {
                                mode: "rule",
                                rule_index: Some(index),
                                sub_rule: sub_rule_name.map(str::to_owned),
                                rule_type: Some(rule.rule_type().as_str().to_owned()),
                                rule_payload: Some(rule.payload().to_owned()),
                                target: adapter.name().to_owned(),
                                action: "match",
                            });
                        }
                        adapter
                    }
                };
                if let Some(probe) = probe {
                    probe.index = index + 1;
                }
                return Some(MatchOutcome {
                    adapter,
                    rule_name: rule.rule_type().as_str().to_string(),
                    rule_payload: rule.payload().to_string(),
                });
            }
        }
        None
    }

    pub(crate) fn apply_dns_mapping(resolver: &DnsResolver, metadata: &mut Metadata) {
        if !metadata.host.is_empty() {
            if let Some(alias) = resolver.host_alias(&metadata.host) {
                metadata.host = alias;
                mahoro_common::conn_trace::record_with(|| TraceStage::Hosts {
                    outcome: "alias",
                    host: Some(metadata.host.clone()),
                    dst_ip: None,
                });
                if let Some(flow) = mahoro_common::conn_trace::current() {
                    flow.update_destination(&metadata.host, metadata.dst_ip, metadata.dst_port);
                }
            }
            return;
        }
        if let Some(dst_ip) = metadata.dst_ip
            && let Some(host) = resolver.mapped_host(dst_ip)
        {
            metadata.host = host;
            if resolver.is_fakeip(dst_ip) {
                metadata.dns_mode = DnsMode::FakeIp;
                metadata.dst_ip = None;
                metadata.dst_ip_scope = None;
                mahoro_common::conn_trace::record_with(|| TraceStage::FakeIp {
                    outcome: "hit",
                    host: Some(metadata.host.clone()),
                    dns_mode: Some("fake-ip"),
                });
                if let Some(flow) = mahoro_common::conn_trace::current() {
                    flow.update_destination(&metadata.host, metadata.dst_ip, metadata.dst_port);
                }
            } else {
                metadata.dns_mode = DnsMode::Mapping;
                mahoro_common::conn_trace::record_with(|| TraceStage::FakeIp {
                    outcome: "mapping",
                    host: Some(metadata.host.clone()),
                    dns_mode: Some("redir-host"),
                });
                match resolver.host_override(&metadata.host) {
                    Some(HostValue::Domain(host)) => {
                        metadata.host = host;
                        mahoro_common::conn_trace::record_with(|| TraceStage::Hosts {
                            outcome: "alias",
                            host: Some(metadata.host.clone()),
                            dst_ip: None,
                        });
                    }
                    Some(destination) => {
                        let override_ip = destination.ip().map(|ip| ip.to_canonical());
                        set_hosts_destination(metadata, destination);
                        mahoro_common::conn_trace::record_with(|| TraceStage::Hosts {
                            outcome: "override",
                            host: Some(metadata.host.clone()),
                            dst_ip: override_ip.map(|ip| ip.to_string()),
                        });
                    }
                    None => {}
                }
                if let Some(flow) = mahoro_common::conn_trace::current() {
                    flow.update_destination(&metadata.host, metadata.dst_ip, metadata.dst_port);
                }
            }
        }
    }

    fn evaluate_rule(
        &self,
        rule: &RuleRef,
        metadata: &mut Metadata,
        resolution: Option<Option<IpAddr>>,
        process_pending: bool,
    ) -> (bool, String, Option<RuleLookup>) {
        let deferred = RefCell::new(None);
        let defer = |lookup, metadata: &Metadata| {
            deferred
                .borrow_mut()
                .get_or_insert_with(|| (lookup, metadata.clone()));
        };
        let mut resolve_ip = |metadata: &mut Metadata| {
            if metadata.dst_ip.is_none() && !metadata.host.is_empty() {
                match resolution {
                    Some(ip) => metadata.dst_ip = ip,
                    None => defer(RuleLookup::Destination, metadata),
                }
            }
        };
        let mut resolve_process = |metadata: &mut Metadata| defer(RuleLookup::Process, metadata);
        let match_rule_set =
            |name: &str, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>| {
                self.rule_providers
                    .get(name)
                    .is_some_and(|provider| provider.matches(metadata, helper))
            };
        let mut helper = RuleMatchHelper {
            resolve_ip: Some(&mut resolve_ip),
            check_pass_rule: Some(&|name, metadata| {
                self.get_proxy(name).is_some_and(|proxy| {
                    find_proxy_in_chain(proxy, metadata, &[ProxyType::PassRule]).is_some()
                })
            }),
            match_rule_set: Some(&match_rule_set),
            match_geosite: Some(&|site, domain| {
                self.geo
                    .as_ref()
                    .is_some_and(|geo| geo.sites.matches(site, domain))
            }),
            match_geoip: Some(&|country, metadata, source| {
                self.geo
                    .as_ref()
                    .is_some_and(|geo| geo.ips.matches(country, metadata, source))
            }),
            match_asn: Some(&|asn, metadata, source| {
                self.geo
                    .as_ref()
                    .is_some_and(|geo| geo.asns.matches(asn, metadata, source))
            }),
            find_process: process_pending
                .then_some(&mut resolve_process as &mut dyn FnMut(&mut Metadata)),
            sub_rules: Some(&self.sub_rules),
        };
        let (matched, adapter) = rule.matches(metadata, &mut helper);
        let lookup = deferred.into_inner().map(|(lookup, before_lookup)| {
            // A logical rule may keep evaluating with incomplete metadata. Run
            // it again after the first lookup from the state it requested.
            *metadata = before_lookup;
            lookup
        });
        (matched, adapter, lookup)
    }

    pub(crate) fn hosts_dial_target(&self, metadata: &mut Metadata) -> Option<Metadata> {
        if !metadata.host.is_empty()
            && let Some(destination) = self.resolver.host_override(&metadata.host)
            && let Some(ip) = destination.ip()
            && !self.resolver.is_fakeip(ip)
        {
            metadata.dns_mode = DnsMode::Hosts;
            set_hosts_destination(metadata, destination);
            mahoro_common::conn_trace::record_with(|| TraceStage::Hosts {
                outcome: "override",
                host: Some(metadata.host.clone()),
                dst_ip: Some(ip.to_canonical().to_string()),
            });
            return Some(metadata.pure());
        }
        None
    }

    /// Handles an accepted inbound TCP connection: optional SNI sniffing, rule matching,
    /// outbound dialing, live statistics registration, and cancellable bidirectional relay.
    pub async fn handle_tcp<S>(&self, mut inbound: S, metadata: Metadata) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        self.forward_inbound(metadata.inbound_type, async move {
            self.handle_tcp_inner(InboundStream::Dyn(&mut inbound), metadata)
                .await
        })
        .await
    }

    /// Handles an accepted raw [`TcpStream`], enabling zero-copy kernel `splice(2)` when
    /// relaying to a direct TCP outbound on Linux/Android.
    pub async fn handle_tcp_stream(
        &self,
        inbound: TcpStream,
        metadata: Metadata,
    ) -> io::Result<()> {
        self.forward_inbound(
            metadata.inbound_type,
            self.handle_tcp_inner(InboundStream::Tcp(inbound), metadata),
        )
        .await
    }

    async fn handle_tcp_inner(
        &self,
        inbound: InboundStream<'_>,
        metadata: Metadata,
    ) -> io::Result<()> {
        if metadata.inbound_type == InboundType::Vmess
            && metadata.network == Network::Tcp
            && metadata.dst_port == 80
            && let Some((host, key)) = self.enrollment_routes.get(&metadata.in_name)
            && metadata.host.eq_ignore_ascii_case(host)
        {
            return enrollment::serve(inbound, enrollment::Registry::shared(), *key).await;
        }
        #[cfg(not(feature = "embed"))]
        if !self.allows_inbound(metadata.inbound_type) {
            return Ok(());
        }
        if self.stats().traces().is_enabled() {
            let trace_id = uuid::Uuid::new_v4();
            if let Some(guard) = self.stats().traces().begin_flow(|| FlowMetadataInit {
                id: trace_id.to_string(),
                network: metadata.network.as_str().to_owned(),
                inbound_type: metadata.inbound_type.as_str().to_owned(),
                inbound_name: metadata.in_name.clone(),
                source: metadata
                    .src_ip
                    .map(|ip| SocketAddr::new(ip, metadata.src_port)),
                host: metadata.host.clone(),
                dst_ip: metadata.dst_ip,
                dst_port: metadata.dst_port,
            }) {
                let flow = guard.trace();
                return mahoro_common::conn_trace::scope(
                    flow,
                    self.handle_tcp_traced(inbound, metadata, Some(trace_id), Some(guard)),
                )
                .await;
            }
        }
        self.handle_tcp_traced(inbound, metadata, None, None).await
    }

    async fn handle_tcp_traced(
        &self,
        mut inbound: InboundStream<'_>,
        mut metadata: Metadata,
        trace_id: Option<uuid::Uuid>,
        trace_guard: Option<FlowTraceGuard>,
    ) -> io::Result<()> {
        Self::apply_dns_mapping(&self.resolver, &mut metadata);
        let missing_fakeip = metadata.host.is_empty()
            && metadata
                .dst_ip
                .is_some_and(|ip| self.resolver.is_fakeip(ip));
        #[cfg(feature = "mitm")]
        let (mut sniffed_prefix, sniffed) = if self.sniffer_enabled.load(Ordering::Acquire) {
            self.sniffer
                .sniff_tcp(&mut inbound, &mut metadata, self.geo.as_deref())
                .await
        } else {
            (None, false)
        };
        #[cfg(not(feature = "mitm"))]
        let (sniffed_prefix, sniffed) = if self.sniffer_enabled.load(Ordering::Acquire) {
            self.sniffer
                .sniff_tcp(&mut inbound, &mut metadata, self.geo.as_deref())
                .await
        } else {
            (None, false)
        };
        if missing_fakeip && !sniffed {
            if let Some(guard) = trace_guard {
                guard.record(TraceStage::FakeIp {
                    outcome: "missing",
                    host: None,
                    dns_mode: Some("fake-ip"),
                });
                guard.finish(
                    FlowStatus::Failed,
                    "fakeip_missing",
                    Some("fake DNS record missing"),
                    0,
                    0,
                );
            }
            return Err(io::Error::other("fake DNS record missing"));
        }

        #[cfg(feature = "mitm")]
        if !metadata.skip_mitm
            && let Some(runtime) = self.mitm_runtime()
            && runtime.should_intercept(
                metadata.src_ip,
                metadata.rule_host(),
                metadata.dst_ip,
                metadata.dst_port,
            )
        {
            return handle_tcp_mitm(
                runtime,
                inbound,
                metadata,
                sniffed_prefix.unwrap_or_default(),
                trace_guard,
            )
            .await;
        }

        #[cfg(feature = "mitm")]
        if !metadata.skip_mitm
            && let Some(http_rt) = self.http_engine_runtime()
            && http_rt.should_intercept(metadata.rule_host(), metadata.dst_ip, metadata.dst_port)
        {
            match peek_plaintext_http1(&mut inbound, sniffed_prefix.take().unwrap_or_default())
                .await
            {
                PlaintextPeek::Http1(prefix) => {
                    return handle_tcp_http_engine(http_rt, inbound, metadata, prefix, trace_guard)
                        .await;
                }
                PlaintextPeek::Passthrough(prefix) => {
                    sniffed_prefix = (!prefix.is_empty()).then_some(prefix);
                }
            }
        }

        let mut prefix = sniffed_prefix;
        let (dial, matched, initial_upload) = {
            // Drive a single bounded read alongside routing and each dial. Only an
            // early handshake must wait for it; a normal dial cancels it on drop.
            let mut read = std::pin::pin!(inbound.first_payload());
            let matched =
                match prefetch_during(&mut read, &mut prefix, self.match_inbound(&mut metadata))
                    .await
                {
                    Ok(matched) => matched,
                    Err(error) => {
                        if let Some(guard) = trace_guard {
                            guard.finish(
                                FlowStatus::Failed,
                                "route_failed",
                                Some(&error.to_string()),
                                0,
                                0,
                            );
                        }
                        return Err(error);
                    }
                };
            let ctx = self.dial_context();
            let hosts_target = self.hosts_dial_target(&mut metadata);
            let mut initial_upload = 0;
            let mut retry = DialRetry::new();
            let mut attempt_num = 0u32;
            loop {
                attempt_num = attempt_num.saturating_add(1);
                let attempt_start = trace_guard.is_some().then(std::time::Instant::now);
                let establish = async {
                    let connect = matched
                        .adapter
                        .dial_tracked(hosts_target.as_ref().unwrap_or(&metadata), &ctx);
                    let mut dial = prefetch_during(&mut read, &mut prefix, connect).await?;
                    if dial.stream.as_ref().needs_handshake() {
                        let payload = match prefix.as_deref() {
                            Some(payload) => payload,
                            None => prefix.insert(read.as_mut().await).as_slice(),
                        };
                        if payload.is_empty() {
                            let _ = dial.stream.write(&[]).await?;
                        } else {
                            dial.stream.write_all(payload).await?;
                        }
                        dial.stream.flush().await?;
                        initial_upload = payload.len() as i64;
                        // Preserve the prefix across failed writes, but never replay
                        // bytes already accepted by the winning handshake.
                        prefix = None;
                    }
                    Ok(dial)
                };
                let attempt = retry
                    .attempt(establish, |error| {
                        self.log_dial_error(&matched, &metadata, error);
                        if let (Some(guard), Some(start)) = (trace_guard.as_ref(), attempt_start) {
                            let outcome = if error.kind() == io::ErrorKind::TimedOut {
                                "timeout"
                            } else {
                                "error"
                            };
                            guard.record(TraceStage::DialAttempt {
                                attempt: attempt_num,
                                adapter: matched.adapter.name().to_owned(),
                                network: "tcp",
                                outcome,
                                duration_us: start.elapsed().as_micros() as u64,
                                chain: Vec::new(),
                                remote_dst: None,
                                error: Some(error.to_string()),
                            });
                        }
                    })
                    .await;
                #[cfg(feature = "embed")]
                if let Err(error) = &attempt
                    && self.allows_inbound(metadata.inbound_type)
                {
                    self.stats().notify_dial_failure(&matched, &metadata, error);
                }
                match attempt {
                    Ok(Some(dial)) => {
                        if let (Some(guard), Some(start)) = (trace_guard.as_ref(), attempt_start) {
                            guard.record(TraceStage::DialAttempt {
                                attempt: attempt_num,
                                adapter: matched.adapter.name().to_owned(),
                                network: "tcp",
                                outcome: "ok",
                                duration_us: start.elapsed().as_micros() as u64,
                                chain: dial.chain.clone(),
                                remote_dst: dial
                                    .stream
                                    .as_ref()
                                    .remote_ip()
                                    .map(|ip| ip.to_string()),
                                error: None,
                            });
                        }
                        break (dial, matched, initial_upload);
                    }
                    Ok(None) => {}
                    Err(error) => {
                        if let Some(guard) = trace_guard {
                            guard.finish(
                                FlowStatus::Failed,
                                "dial_failed",
                                Some(&error.to_string()),
                                0,
                                0,
                            );
                        }
                        return Err(error);
                    }
                }
            }
        };
        let relay_prefix = prefix.unwrap_or_default();
        let mut outbound = dial.stream;
        if let Some(ip) = outbound.as_ref().remote_ip() {
            metadata.remote_dst = ip.to_string();
        }
        if let Some(guard) = trace_guard.as_ref() {
            guard.mark_tracker_attached(&dial.chain);
        }

        let tracker_params = NewTrackerParams {
            metadata,
            chains: dial.chain,
            provider_chains: dial.provider_chain,
            rule: matched.rule_name,
            rule_payload: matched.rule_payload,
            initial_upload,
            initial_download: 0,
            push_to_manager: true,
        };
        let tracker = match trace_id {
            Some(id) => self.stats().track_with_id(id, tracker_params),
            None => self.stats().track(tracker_params),
        };
        let _close_tracker = CloseTrackerOnDrop(&tracker);

        if outbound.as_ref().is_terminal() {
            // Closing the terminal outbound removes its tracker. Its independent
            // read side still delivers EOF to the client, after the REJECT-DROP delay.
            let (mut reader, mut writer) = tokio::io::split(inbound);
            tokio::join!(
                async {
                    if relay_prefix.is_empty() {
                        let mut buffer = PooledBuffer::new(RELAY_BUF_SIZE);
                        let _ = reader.read(&mut buffer).await;
                    }
                    tracker.close();
                },
                async {
                    let _ = outbound.read(&mut [0]).await;
                    let _ = writer.shutdown().await;
                },
            );
            if let Some(guard) = trace_guard {
                let (up, down) = tracker.transfer_totals();
                guard.finish(FlowStatus::Rejected, "rejected", None, up, down);
            }
            return Ok(());
        }

        let cancel = Arc::new(Notify::new());
        let cancel_hook = Arc::clone(&cancel);
        tracker.set_on_close(move || {
            cancel_hook.notify_one();
        });

        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let (Some(in_tcp), Some(target)) =
            (inbound.as_tcp(), outbound.as_ref().tcp_splice_target())
        {
            use mahoro_outbound::adapter::TcpSpliceTarget;
            let (out_tcp, strip_header) = match target {
                TcpSpliceTarget::Raw(tcp) => (tcp, false),
                TcpSpliceTarget::VlessResponseHeader(tcp) => (tcp, true),
            };
            let trace_ref = trace_guard.as_ref().map(FlowTraceGuard::trace);
            let first_reply = std::sync::atomic::AtomicBool::new(false);
            let result = mahoro_net::splice::splice_bidirectional_with_download_prelude(
                in_tcp,
                out_tcp,
                &relay_prefix,
                async {
                    if strip_header {
                        mahoro_transport::vless::consume_tcp_response_header(out_tcp).await?;
                    }
                    Ok(())
                },
                |n| tracker.record_upload(n as i64),
                |n| {
                    tracker.record_download(n as i64);
                    if n > 0
                        && let Some(flow) = &trace_ref
                        && !first_reply.swap(true, Ordering::AcqRel)
                    {
                        flow.record_stage(TraceStage::FirstReply { bytes: n });
                    }
                },
                &cancel,
            )
            .await;
            if let Some(guard) = trace_guard {
                let (up, down) = tracker.transfer_totals();
                if tracker.is_closed() {
                    guard.finish(FlowStatus::Closed, "api_close", None, up, down);
                } else {
                    match &result {
                        Ok(()) => guard.finish(FlowStatus::Closed, "eof", None, up, down),
                        Err(error) => guard.finish(
                            FlowStatus::Failed,
                            "io_error",
                            Some(&error.to_string()),
                            up,
                            down,
                        ),
                    }
                }
            }
            return result;
        }

        let trace_ref = trace_guard.as_ref().map(FlowTraceGuard::trace);
        let result = relay_bidirectional(
            inbound,
            outbound,
            relay_prefix,
            &tracker,
            &cancel,
            trace_ref.as_ref(),
        )
        .await;
        if let Some(guard) = trace_guard {
            let (up, down) = tracker.transfer_totals();
            if tracker.is_closed() {
                guard.finish(FlowStatus::Closed, "api_close", None, up, down);
            } else {
                match &result {
                    Ok(()) => guard.finish(FlowStatus::Closed, "eof", None, up, down),
                    Err(error) => guard.finish(
                        FlowStatus::Failed,
                        "io_error",
                        Some(&error.to_string()),
                        up,
                        down,
                    ),
                }
            }
        }
        result
    }

    /// Attaches or clears the active pre-dial MITM Interception runtime on this tunnel.
    #[cfg(feature = "mitm")]
    pub fn set_mitm_runtime(&self, runtime: Option<Arc<crate::mitm::MitmRuntime>>) {
        *self
            .mitm
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = runtime;
    }

    /// Returns a cloned handle to the active MITM Interception runtime, if enabled.
    #[cfg(feature = "mitm")]
    #[must_use]
    pub fn mitm_runtime(&self) -> Option<Arc<crate::mitm::MitmRuntime>> {
        self.mitm
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Attaches or clears the active plaintext HTTP Engine runtime (`http-engine:`) on this tunnel.
    #[cfg(feature = "mitm")]
    pub fn set_http_engine_runtime(&self, runtime: Option<Arc<crate::mitm::HttpEngineRuntime>>) {
        *self
            .http_engine
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = runtime;
    }

    /// Returns a cloned handle to the active plaintext HTTP Engine runtime, if enabled.
    #[cfg(feature = "mitm")]
    #[must_use]
    pub fn http_engine_runtime(&self) -> Option<Arc<crate::mitm::HttpEngineRuntime>> {
        self.http_engine
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Attaches or clears the compiled M2 Map Local and Rewrite rules on this tunnel.
    #[cfg(feature = "mitm")]
    pub fn set_mitm_rules(&self, rules: Option<Arc<crate::mitm::MitmRules>>) {
        *self
            .mitm_rules
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = rules;
    }

    /// Returns a cloned handle to the compiled M2 Map Local and Rewrite rules, if any.
    #[cfg(feature = "mitm")]
    #[must_use]
    pub fn mitm_rules(&self) -> Option<Arc<crate::mitm::MitmRules>> {
        self.mitm_rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Attaches or clears the active bounded traffic [`CaptureStore`] on this tunnel.
    #[cfg(feature = "mitm")]
    pub fn set_capture_store(&self, store: Option<Arc<crate::mitm::CaptureStore>>) {
        *self
            .capture
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = store;
    }

    /// Returns a cloned handle to the active bounded traffic [`CaptureStore`], if enabled.
    #[cfg(feature = "mitm")]
    #[must_use]
    pub fn capture_store(&self) -> Option<Arc<crate::mitm::CaptureStore>> {
        self.capture
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Attaches or clears the active [`ScriptManager`] on this tunnel, shutting down any
    /// previously attached scheduler cleanly.
    #[cfg(feature = "mitm-script")]
    pub fn set_script_manager(&self, manager: Option<Arc<crate::script::ScriptManager>>) {
        let prev = std::mem::replace(
            &mut *self
                .script_manager
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            manager,
        );
        if let Some(old) = prev {
            old.shutdown();
        }
    }

    /// Returns a cloned handle to the active [`ScriptManager`], if configured.
    #[cfg(feature = "mitm-script")]
    #[must_use]
    pub fn script_manager(&self) -> Option<Arc<crate::script::ScriptManager>> {
        self.script_manager
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Attaches or clears the active [`ModuleRegistry`] on this tunnel.
    #[cfg(feature = "mitm-script")]
    pub fn set_module_registry(&self, registry: Option<Arc<crate::script::ModuleRegistry>>) {
        *self
            .module_registry
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = registry;
    }

    /// Returns a cloned handle to the active [`ModuleRegistry`], if configured.
    #[cfg(feature = "mitm-script")]
    #[must_use]
    pub fn module_registry(&self) -> Option<Arc<crate::script::ModuleRegistry>> {
        self.module_registry
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replaces the previously installed module routing-rule prefix ahead of the base rule table.
    ///
    /// Passing an empty slice removes any previously installed module rules without touching
    /// native config rules, preventing accumulation or stale rules on module toggles/refreshes.
    #[cfg(feature = "mitm-script")]
    pub fn replace_module_rule_lines(&self, lines: &[String]) {
        let mut prefix_len = self
            .module_rules_prefix_len
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut next_rules = Vec::with_capacity(lines.len());
        for line in lines {
            if let Ok(rule) = parse_rule_line(line, None) {
                next_rules.push(Arc::new(RuleWrapper::new(rule)));
            }
        }
        let new_prefix_len = next_rules.len();
        if *prefix_len == 0 && new_prefix_len == 0 {
            return;
        }
        let existing = self
            .rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let all_existing = existing.rules();
        let strip = (*prefix_len).min(all_existing.len());
        next_rules.extend(all_existing[strip..].iter().cloned());
        let compiled = Arc::new(CompiledRuleTable::new(next_rules));
        if let Ok(mut guard) = self.rules.write() {
            *guard = compiled;
        }
        *prefix_len = new_prefix_len;
    }

    /// Replaces the dynamic module host override overlay on the live [`DnsResolver`].
    ///
    /// Passing an empty map clears any previously installed module host mappings.
    #[cfg(feature = "mitm-script")]
    pub fn replace_module_hosts(&self, hosts: &std::collections::BTreeMap<String, String>) {
        let entries = hosts.iter().filter_map(|(pattern, raw_val)| {
            let values: Vec<mahoro_dns::hosts::HostValue> = raw_val
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(mahoro_dns::hosts::HostValue::parse)
                .collect();
            (!values.is_empty()).then(|| (pattern.clone(), values))
        });
        self.resolver.set_module_hosts(entries);
    }

    /// Routes and dials an upstream TCP connection with `skip_mitm = true`, optionally
    /// targeting a specific named outbound adapter/group instead of normal rule matching.
    #[cfg(feature = "mitm")]
    pub(crate) async fn dial_mitm_upstream_via(
        &self,
        mut metadata: Metadata,
        proxy_override: Option<&str>,
    ) -> io::Result<mahoro_outbound::adapter::BoxedStream> {
        metadata.skip_mitm = true;
        if !self.allows_inbound(metadata.inbound_type) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "tunnel forwarding is paused",
            ));
        }
        Self::apply_dns_mapping(&self.resolver, &mut metadata);
        let missing_fakeip = metadata.host.is_empty()
            && metadata
                .dst_ip
                .is_some_and(|ip| self.resolver.is_fakeip(ip));
        if missing_fakeip {
            return Err(io::Error::other("fake DNS record missing"));
        }
        let matched = if let Some(name) = proxy_override.map(str::trim).filter(|s| !s.is_empty()) {
            let adapter = self.proxies_snapshot().get(name).cloned().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("unknown proxy adapter: {name}"),
                )
            })?;
            MatchOutcome {
                adapter,
                rule_name: "ReplayProxy".to_owned(),
                rule_payload: name.to_owned(),
            }
        } else {
            self.match_inbound(&mut metadata).await?
        };
        let ctx = self.dial_context();
        let hosts_target = self.hosts_dial_target(&mut metadata);
        let mut retry = DialRetry::new();
        let mut attempt_num = 0u32;
        let dial = loop {
            attempt_num = attempt_num.saturating_add(1);
            let attempt_start =
                mahoro_common::conn_trace::is_active().then(std::time::Instant::now);
            let target = hosts_target.as_ref().unwrap_or(&metadata);
            let establish = matched.adapter.dial_tracked(target, &ctx);
            if let Some(dial) = retry
                .attempt(establish, |error| {
                    self.log_warning(format!(
                        "[MITM] dial {} ({}) failed: {error}",
                        matched.adapter.name(),
                        metadata.remote_address()
                    ));
                    if let Some(start) = attempt_start {
                        let outcome = if error.kind() == io::ErrorKind::TimedOut {
                            "timeout"
                        } else {
                            "error"
                        };
                        mahoro_common::conn_trace::record_with(|| TraceStage::DialAttempt {
                            attempt: attempt_num,
                            adapter: matched.adapter.name().to_owned(),
                            network: "tcp",
                            outcome,
                            duration_us: start.elapsed().as_micros() as u64,
                            chain: Vec::new(),
                            remote_dst: None,
                            error: Some(error.to_string()),
                        });
                    }
                })
                .await?
            {
                if let Some(start) = attempt_start {
                    let chain = dial.chain.clone();
                    let remote_dst = dial.stream.as_ref().remote_ip().map(|ip| ip.to_string());
                    mahoro_common::conn_trace::record_with(|| TraceStage::DialAttempt {
                        attempt: attempt_num,
                        adapter: matched.adapter.name().to_owned(),
                        network: "tcp",
                        outcome: "ok",
                        duration_us: start.elapsed().as_micros() as u64,
                        chain,
                        remote_dst,
                        error: None,
                    });
                }
                break dial;
            }
        };
        if dial.stream.as_ref().is_terminal() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("connection rejected by {}", matched.adapter.name()),
            ));
        }
        Ok(self.stats().track_stream(dial, metadata, Some(matched)))
    }
}

#[cfg(feature = "mitm")]
async fn handle_tcp_mitm(
    runtime: Arc<crate::mitm::MitmRuntime>,
    inbound: InboundStream<'_>,
    metadata: Metadata,
    prefix: Vec<u8>,
    trace_guard: Option<FlowTraceGuard>,
) -> io::Result<()> {
    let target_host = if !metadata.host.is_empty() {
        metadata.host.clone()
    } else {
        metadata.sniff_host.clone()
    };
    let sni = (!metadata.sniff_host.is_empty()).then(|| metadata.sniff_host.clone());
    let connection_id = runtime.engine.next_connection_id();
    let _trace_reg = trace_guard
        .as_ref()
        .map(|guard| runtime.register_trace(connection_id, guard.trace()));
    let routing_context = Some(mahoro_mitm::upstream::RoutingContext::new(
        crate::mitm::MitmRoutingContext {
            metadata: metadata.clone(),
            trace: trace_guard.as_ref().map(FlowTraceGuard::trace),
        },
    ));
    let ctx = mahoro_mitm::http_engine::ConnectionContext {
        connection_id,
        client_addr: metadata
            .src_ip
            .map(|ip| SocketAddr::new(ip, metadata.src_port)),
        target_host,
        dst_ip: metadata.dst_ip,
        target_port: metadata.dst_port,
        is_tls: true,
        sni,
        routing_context,
    };
    let result = match inbound {
        InboundStream::Tcp(tcp) => {
            if prefix.is_empty() {
                runtime.engine.handle_tls(tcp, ctx).await
            } else {
                runtime
                    .engine
                    .handle_tls(mahoro_mitm::engine::PrefixedStream::new(prefix, tcp), ctx)
                    .await
            }
        }
        InboundStream::Dyn(stream) => {
            // `MitmEngine::handle_tls` requires a `'static` stream while `Tunnel::handle_tcp`
            // accepts borrowed streams. Bridge via a duplex pipe and drain outbound bytes/alerts
            // before cancelling the inbound pump.
            let (mitm_io, bridge_io) = tokio::io::duplex(64 * 1024);
            let (mut in_read, mut in_write) = tokio::io::split(stream);
            let (mut br_read, mut br_write) = tokio::io::split(bridge_io);
            let mitm_and_drain = async {
                let (res, ()) = tokio::join!(
                    async move {
                        if prefix.is_empty() {
                            runtime.engine.handle_tls(mitm_io, ctx).await
                        } else {
                            runtime
                                .engine
                                .handle_tls(
                                    mahoro_mitm::engine::PrefixedStream::new(prefix, mitm_io),
                                    ctx,
                                )
                                .await
                        }
                    },
                    async {
                        let _ = tokio::io::copy(&mut br_read, &mut in_write).await;
                        let _ = in_write.shutdown().await;
                    },
                );
                res
            };
            tokio::select! {
                res = mitm_and_drain => res,
                () = async {
                    let _ = tokio::io::copy(&mut in_read, &mut br_write).await;
                    let _ = br_write.shutdown().await;
                    std::future::pending::<()>().await;
                } => unreachable!(),
            }
        }
    };
    let result = result.map_err(io::Error::other);
    if let Some(guard) = trace_guard {
        match &result {
            Ok(()) => guard.finish(FlowStatus::Closed, "eof", None, 0, 0),
            Err(error) => guard.finish(
                FlowStatus::Failed,
                "mitm_error",
                Some(&error.to_string()),
                0,
                0,
            ),
        }
    }
    result
}

#[cfg(feature = "mitm")]
enum PlaintextPeek {
    Http1(Vec<u8>),
    Passthrough(Vec<u8>),
}

#[cfg(feature = "mitm")]
async fn peek_plaintext_http1(
    inbound: &mut InboundStream<'_>,
    mut prefix: Vec<u8>,
) -> PlaintextPeek {
    use mahoro_mitm::engine::{
        Http1PrefixMatch, MAX_HTTP1_METHOD_PREFIX_LEN, classify_http1_prefix,
    };

    let mut scratch = [0u8; 64];
    loop {
        match classify_http1_prefix(&prefix) {
            Http1PrefixMatch::Match => return PlaintextPeek::Http1(prefix),
            Http1PrefixMatch::NotHttp1 => return PlaintextPeek::Passthrough(prefix),
            Http1PrefixMatch::NeedMore => {
                if prefix.len() >= MAX_HTTP1_METHOD_PREFIX_LEN {
                    return PlaintextPeek::Passthrough(prefix);
                }
                match tokio::time::timeout(FIRST_PAYLOAD_TIMEOUT, inbound.read(&mut scratch)).await
                {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return PlaintextPeek::Passthrough(prefix),
                    Ok(Ok(n)) => prefix.extend_from_slice(&scratch[..n]),
                }
            }
        }
    }
}

#[cfg(feature = "mitm")]
async fn handle_tcp_http_engine(
    runtime: Arc<crate::mitm::HttpEngineRuntime>,
    inbound: InboundStream<'_>,
    metadata: Metadata,
    prefix: Vec<u8>,
    trace_guard: Option<FlowTraceGuard>,
) -> io::Result<()> {
    let target_host = if !metadata.host.is_empty() {
        metadata.host.clone()
    } else {
        metadata.sniff_host.clone()
    };
    let connection_id = runtime.next_connection_id();
    let _trace_reg = trace_guard.as_ref().map(|guard| {
        guard.record(TraceStage::MitmIntercept {
            mode: "http_engine",
            alpn: Some("http/1.1".to_owned()),
            handshake_ok: None,
            pinning_alert: None,
            error: None,
        });
        runtime.register_trace(connection_id, guard.trace())
    });
    let routing_context = Some(mahoro_mitm::upstream::RoutingContext::new(
        crate::mitm::MitmRoutingContext {
            metadata: metadata.clone(),
            trace: trace_guard.as_ref().map(FlowTraceGuard::trace),
        },
    ));
    let ctx = mahoro_mitm::http_engine::ConnectionContext {
        connection_id,
        client_addr: metadata
            .src_ip
            .map(|ip| SocketAddr::new(ip, metadata.src_port)),
        target_host,
        dst_ip: metadata.dst_ip,
        target_port: metadata.dst_port,
        is_tls: false,
        sni: None,
        routing_context,
    };
    let result = match inbound {
        InboundStream::Tcp(tcp) => {
            if prefix.is_empty() {
                runtime.http_engine.serve_http1(tcp, ctx).await
            } else {
                runtime
                    .http_engine
                    .serve_http1(mahoro_mitm::engine::PrefixedStream::new(prefix, tcp), ctx)
                    .await
            }
        }
        InboundStream::Dyn(stream) => {
            let (http_io, bridge_io) = tokio::io::duplex(64 * 1024);
            let (mut in_read, mut in_write) = tokio::io::split(stream);
            let (mut br_read, mut br_write) = tokio::io::split(bridge_io);
            let serve_and_drain = async {
                let (res, ()) = tokio::join!(
                    async move {
                        if prefix.is_empty() {
                            runtime.http_engine.serve_http1(http_io, ctx).await
                        } else {
                            runtime
                                .http_engine
                                .serve_http1(
                                    mahoro_mitm::engine::PrefixedStream::new(prefix, http_io),
                                    ctx,
                                )
                                .await
                        }
                    },
                    async {
                        let _ = tokio::io::copy(&mut br_read, &mut in_write).await;
                        let _ = in_write.shutdown().await;
                    },
                );
                res
            };
            tokio::select! {
                res = serve_and_drain => res,
                () = async {
                    let _ = tokio::io::copy(&mut in_read, &mut br_write).await;
                    let _ = br_write.shutdown().await;
                    std::future::pending::<()>().await;
                } => unreachable!(),
            }
        }
    };
    let result = result.map_err(io::Error::other);
    if let Some(guard) = trace_guard {
        match &result {
            Ok(()) => guard.finish(FlowStatus::Closed, "eof", None, 0, 0),
            Err(error) => guard.finish(
                FlowStatus::Failed,
                "mitm_error",
                Some(&error.to_string()),
                0,
                0,
            ),
        }
    }
    result
}

trait DynInboundStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> DynInboundStream for T {}

enum InboundStream<'a> {
    Tcp(TcpStream),
    Dyn(&'a mut dyn DynInboundStream),
}

async fn prefetch_during<T>(
    read: &mut (impl Future<Output = Vec<u8>> + Unpin),
    prefix: &mut Option<Vec<u8>>,
    operation: impl Future<Output = T>,
) -> T {
    if prefix.is_some() {
        return operation.await;
    }
    tokio::pin!(operation);
    tokio::select! {
        biased;
        bytes = read => {
            *prefix = Some(bytes);
            operation.await
        }
        result = &mut operation => result,
    }
}

impl InboundStream<'_> {
    async fn first_payload(&mut self) -> Vec<u8> {
        tokio::time::timeout(FIRST_PAYLOAD_TIMEOUT, async {
            if let Self::Tcp(stream) = self
                && stream.readable().await.is_err()
            {
                return Vec::new();
            }
            let mut prefix = Vec::with_capacity(FIRST_PAYLOAD_LIMIT);
            let _ = self
                .take(FIRST_PAYLOAD_LIMIT as u64)
                .read_buf(&mut prefix)
                .await;
            prefix
        })
        .await
        .unwrap_or_default()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn as_tcp(&self) -> Option<&TcpStream> {
        match self {
            Self::Tcp(stream) => Some(stream),
            Self::Dyn(_) => None,
        }
    }
}

impl AsyncRead for InboundStream<'_> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            Self::Dyn(stream) => std::pin::Pin::new(&mut **stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for InboundStream<'_> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            Self::Dyn(stream) => std::pin::Pin::new(&mut **stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            Self::Dyn(stream) => std::pin::Pin::new(&mut **stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            Self::Dyn(stream) => std::pin::Pin::new(&mut **stream).poll_shutdown(cx),
        }
    }
}

#[derive(Debug)]
struct DnsRoute(Weak<Tunnel>);

impl DnsRoute {
    fn tunnel(&self) -> io::Result<Arc<Tunnel>> {
        self.0
            .upgrade()
            .ok_or_else(|| io::Error::other("DNS tunnel has retired"))
    }

    async fn outbound(
        tunnel: &Tunnel,
        route: &str,
        metadata: &mut Metadata,
    ) -> (Option<Arc<dyn ProxyAdapter>>, DialContext) {
        let mut context = tunnel.dial_context();
        if route == RESPECT_RULES_TAG {
            let matched = tunnel.match_proxy_for_destination(metadata, None).await;
            return (Some(matched.adapter), context);
        }
        if let Some(proxy) = tunnel.get_proxy(route) {
            return (Some(proxy), context);
        }

        let mut options = context.dialer.default_options().clone();
        options.interface_name = Some(route.to_owned());
        context.dialer = Arc::new(Dialer::new(options));
        (None, context)
    }

    fn metadata(host: &str, port: u16, ip: Option<IpAddr>, network: Network) -> Metadata {
        let literal = host.parse::<IpAddr>().ok();
        Metadata {
            inbound_type: InboundType::Inner,
            network,
            host: if literal.is_some() {
                String::new()
            } else {
                host.to_owned()
            },
            dst_ip: literal.map(|ip| ip.to_canonical()).or(ip),
            dst_port: port,
            ..Default::default()
        }
    }

    async fn resolve_destination(
        metadata: &mut Metadata,
        resolver: &DnsResolver,
    ) -> io::Result<()> {
        if metadata.dst_ip.is_none() {
            let addr = resolver
                .bootstrap_addr(&metadata.host, metadata.dst_port)
                .await
                .map_err(io::Error::other)?;
            metadata.dst_ip = Some(addr.ip());
        }
        Ok(())
    }

    async fn dial_proxy_datagram(
        tunnel: &Tunnel,
        proxy: &dyn ProxyAdapter,
        context: &DialContext,
        metadata: Metadata,
    ) -> io::Result<DnsRouteDatagram> {
        if !proxy.support_udp() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("proxy adapter [{}] UDP is not supported", proxy.name()),
            ));
        }
        let datagram = proxy.dial_datagram(&metadata, context).await?;
        let peer = datagram.destination;
        let socket = tunnel.stats().track_datagram(datagram, metadata, None);
        Ok(DnsRouteDatagram { socket, peer })
    }
    fn exchange_overlay<'a>(
        &'a self,
        name: &'a str,
        request: &'a Message,
        proxy_type: ProxyType,
    ) -> DnsIo<'a, Message> {
        Box::pin(async move {
            let tunnel = self.tunnel()?;
            let proxy = tunnel
                .proxy_providers()
                .values()
                .rev()
                .find_map(|provider| provider.find_proxy(name, proxy_type))
                .or_else(|| {
                    tunnel
                        .get_proxy(name)
                        .filter(|proxy| proxy.proxy_type() == proxy_type)
                })
                .ok_or_else(|| {
                    io::Error::other(format!(
                        "proxy {name:?} does not provide {} DNS",
                        proxy_type.as_str()
                    ))
                })?;
            proxy.exchange_dns(request, &tunnel.dial_context()).await
        })
    }
}

impl UpstreamRouter for DnsRoute {
    fn exchange_easytier<'a>(&'a self, name: &'a str, request: &'a Message) -> DnsIo<'a, Message> {
        self.exchange_overlay(name, request, ProxyType::EasyTier)
    }

    fn exchange_tailscale<'a>(&'a self, name: &'a str, request: &'a Message) -> DnsIo<'a, Message> {
        self.exchange_overlay(name, request, ProxyType::Tailscale)
    }

    fn connect<'a>(
        &'a self,
        route: &'a str,
        host: &'a str,
        port: u16,
        ip: Option<IpAddr>,
    ) -> DnsIo<'a, Box<dyn DnsStream>> {
        Box::pin(async move {
            let tunnel = self.tunnel()?;
            let mut metadata = Self::metadata(host, port, ip, Network::Tcp);
            if route == RESPECT_RULES_TAG {
                Self::resolve_destination(&mut metadata, &tunnel.resolver).await?;
            }
            let (proxy, context) = Self::outbound(&tunnel, route, &mut metadata).await;
            let Some(proxy) = proxy else {
                let addrs = match metadata.dst_ip {
                    Some(ip) => vec![SocketAddr::new(ip, port)],
                    None => context
                        .resolver
                        .bootstrap_addrs(host, port)
                        .await
                        .map_err(io::Error::other)?,
                };
                let stream = context.dialer.dial_tcp_dual_stack(&addrs, None).await?;
                return Ok(Box::new(stream) as Box<dyn DnsStream>);
            };
            if proxy.is_l3_protocol(&metadata) {
                Self::resolve_destination(&mut metadata, &context.resolver).await?;
                metadata.host.clear();
            }
            let stream = proxy.dial_tracked(&metadata, &context).await?;
            Ok(Box::new(tunnel.stats().track_stream(stream, metadata, None)) as Box<dyn DnsStream>)
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        route: &'a str,
        host: &'a str,
        addr: SocketAddr,
    ) -> DnsIo<'a, Box<dyn DnsDatagram>> {
        Box::pin(async move {
            let tunnel = self.tunnel()?;
            let mut metadata = Self::metadata(host, addr.port(), Some(addr.ip()), Network::Udp);
            let (proxy, context) = Self::outbound(&tunnel, route, &mut metadata).await;
            let proxy = proxy.unwrap_or_else(|| Arc::new(DirectAdapter::new()));
            let socket =
                Self::dial_proxy_datagram(&tunnel, proxy.as_ref(), &context, metadata).await?;
            Ok(Box::new(socket) as Box<dyn DnsDatagram>)
        })
    }

    fn exchange_datagram<'a>(
        &'a self,
        route: &'a str,
        host: &'a str,
        addr: SocketAddr,
        query: &'a [u8],
    ) -> DnsIo<'a, Vec<u8>> {
        Box::pin(async move {
            let tunnel = self.tunnel()?;
            let mut metadata = Self::metadata(host, addr.port(), Some(addr.ip()), Network::Udp);
            let (proxy, context) = Self::outbound(&tunnel, route, &mut metadata).await;
            let mut reply = vec![0; 4096];
            let size = if let Some(proxy) = proxy {
                let socket =
                    Self::dial_proxy_datagram(&tunnel, proxy.as_ref(), &context, metadata).await?;
                socket.send(query).await?;
                socket.recv(&mut reply).await?
            } else {
                // A plain DNS query bound to an interface uses the connected dial policy.
                let socket = context.dialer.connect_udp(addr, None).await?;
                socket.send(query).await?;
                socket.recv(&mut reply).await?
            };
            reply.truncate(size);
            Ok(reply)
        })
    }
}

struct DnsRouteDatagram {
    socket: Box<dyn DatagramSocket>,
    peer: SocketAddr,
}

impl DnsDatagram for DnsRouteDatagram {
    fn peer(&self) -> SocketAddr {
        self.peer
    }

    fn send<'a>(&'a self, packet: &'a [u8]) -> DnsIo<'a, ()> {
        Box::pin(async move {
            self.socket.send_to(packet, self.peer).await?;
            Ok(())
        })
    }

    fn recv<'a>(&'a self, packet: &'a mut [u8]) -> DnsIo<'a, usize> {
        Box::pin(async move {
            loop {
                let (size, peer) = self.socket.recv_from(packet).await?;
                if peer == self.peer {
                    return Ok(size);
                }
            }
        })
    }
}

struct CopyDir {
    buf: PooledBuffer,
    prefix: Vec<u8>,
    prefix_pos: usize,
    pos: usize,
    cap: usize,
    read_done: bool,
    read_error: Option<io::Error>,
    need_flush: bool,
}

impl CopyDir {
    fn new(prefix: Vec<u8>) -> Self {
        Self {
            buf: PooledBuffer::new(0),
            prefix,
            prefix_pos: 0,
            pos: 0,
            cap: 0,
            read_done: false,
            read_error: None,
            need_flush: false,
        }
    }

    fn poll_copy<R, W>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        rd: &mut R,
        wr: &mut W,
        transferred: &mut usize,
        mut bulk: impl FnMut(
            &mut R,
            &mut W,
            &mut std::task::Context<'_>,
            &mut [u8],
        ) -> Option<std::task::Poll<io::Result<usize>>>,
    ) -> std::task::Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        use std::pin::Pin;
        use std::task::{Poll, ready};

        const MAX_ITERS_PER_POLL: usize = 16;
        let mut iters = 0usize;

        while self.prefix_pos < self.prefix.len() {
            let n = ready!(Pin::new(&mut *wr).poll_write(cx, &self.prefix[self.prefix_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write zero byte into writer",
                )));
            }
            self.prefix_pos += n;
            *transferred += n;
            self.need_flush = true;
        }
        if !self.prefix.is_empty() {
            self.prefix = Vec::new();
            self.prefix_pos = 0;
        }

        loop {
            while self.pos < self.cap {
                let n = ready!(Pin::new(&mut *wr).poll_write(cx, &self.buf[self.pos..self.cap]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte into writer",
                    )));
                }
                self.pos += n;
                *transferred += n;
                self.need_flush = true;
            }
            // Don't reserve two full relay windows for idle or one-way streams.
            // Grow only after forwarding a full initial read, never mid-write.
            if self.cap != 0 && self.cap == self.buf.len() && self.cap < RELAY_BUF_SIZE {
                self.buf = PooledBuffer::new(RELAY_BUF_SIZE);
            }
            self.pos = 0;
            self.cap = 0;

            if self.read_done {
                if self.need_flush {
                    ready!(Pin::new(&mut *wr).poll_flush(cx))?;
                    self.need_flush = false;
                }
                if let Some(error) = self.read_error.take() {
                    return Poll::Ready(Err(error));
                }
                let _ = ready!(Pin::new(&mut *wr).poll_shutdown(cx));
                return Poll::Ready(Ok(()));
            }

            if iters >= MAX_ITERS_PER_POLL {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }

            if let Some(result) = bulk(rd, wr, cx, &mut self.buf) {
                match result {
                    Poll::Ready(Ok(0)) => self.read_done = true,
                    Poll::Ready(Ok(n)) => {
                        *transferred += n;
                        self.need_flush = true;
                        iters += 1;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => {
                        if self.need_flush {
                            ready!(Pin::new(&mut *wr).poll_flush(cx))?;
                            self.need_flush = false;
                        }
                        return Poll::Pending;
                    }
                }
                continue;
            }

            // Borrowed plaintext needs no second window, even for the first read.
            if self.buf.is_empty() {
                self.buf = PooledBuffer::new(FIRST_PAYLOAD_LIMIT);
            }
            // Framed readers may expose one record at a time.
            // Batch ready bulk records, never wait for another one or split
            // a 16 KiB record just to fill the tail of the relay window.
            loop {
                iters += 1;
                let mut read_buf = ReadBuf::new(&mut self.buf[self.cap..]);
                match Pin::new(&mut *rd).poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => {
                        let n = read_buf.filled().len();
                        self.cap += n;
                        self.read_done = n == 0;
                        if n < FIRST_PAYLOAD_LIMIT
                            || read_buf.remaining() < 16 * 1024
                            || iters == MAX_ITERS_PER_POLL
                        {
                            break;
                        }
                    }
                    Poll::Ready(Err(err)) => {
                        // Deliver verified records preceding a failed one, even
                        // if the writer has to suspend halfway through the batch.
                        self.read_error = Some(err);
                        self.read_done = true;
                        break;
                    }
                    Poll::Pending if self.cap != 0 => break,
                    Poll::Pending => {
                        if self.need_flush {
                            ready!(Pin::new(&mut *wr).poll_flush(cx))?;
                            self.need_flush = false;
                        }
                        return Poll::Pending;
                    }
                }
            }
        }
    }
}

/// Forward the reader's own plaintext slice. Leave any unwritten suffix in
/// the reader, including when a full socket returns Pending.
fn poll_buffered_write(
    cx: &mut std::task::Context<'_>,
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
) -> std::task::Poll<io::Result<usize>> {
    use std::pin::Pin;
    use std::task::{Poll, ready};

    let bytes = ready!(Pin::new(&mut *reader).poll_fill_buf(cx))?;
    if bytes.is_empty() {
        return Poll::Ready(Ok(0));
    }
    let n = ready!(Pin::new(writer).poll_write(cx, bytes))?;
    if n == 0 {
        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
    }
    Pin::new(reader).consume(n);
    Poll::Ready(Ok(n))
}

/// Bidirectional stream relay tracking upload/download bytes and supporting API force-close.
async fn relay_bidirectional(
    mut a: InboundStream<'_>,
    mut b: mahoro_outbound::adapter::BoxedStream,
    prefix: Vec<u8>,
    tracker: &ConnectionTracker,
    cancel: &Notify,
    trace: Option<&FlowTrace>,
) -> io::Result<()> {
    use mahoro_outbound::adapter::{BoxedStream, relay_transport};
    use mahoro_tls::client::TlsStream;
    use mahoro_transport::shadowsocks::SsStream;

    let mut up = CopyDir::new(prefix);
    let mut down = CopyDir::new(Vec::new());
    let mut up_done = false;
    let mut down_done = false;
    let mut first_reply_recorded = trace.is_none();

    let copy = std::future::poll_fn(|cx| {
        use std::task::Poll;
        // Publish once per bounded poll, including partial progress before
        // Pending or an error. No counters are left outstanding across awaits.
        if !up_done {
            let mut bytes = 0;
            let result = up.poll_copy(cx, &mut a, &mut b, &mut bytes, |src, dst, cx, scratch| {
                let InboundStream::Tcp(tcp) = src else {
                    return None;
                };
                if scratch.len() != RELAY_BUF_SIZE {
                    return None;
                }
                relay_transport(dst.as_mut())?
                    .downcast_mut::<SsStream<BoxedStream>>()?
                    .poll_tcp_upload(cx, tcp, scratch)
            });
            tracker.record_upload(bytes as i64);
            if let Poll::Ready(res) = result {
                res?;
                up_done = true;
            }
        }
        if !down_done {
            let mut bytes = 0;
            let result = down.poll_copy(cx, &mut b, &mut a, &mut bytes, |src, dst, cx, _| {
                let InboundStream::Tcp(tcp) = dst else {
                    return None;
                };
                let tls =
                    relay_transport(src.as_mut())?.downcast_mut::<TlsStream<BoxedStream>>()?;
                Some(poll_buffered_write(cx, tls, tcp))
            });
            tracker.record_download(bytes as i64);
            if !first_reply_recorded
                && bytes > 0
                && let Some(flow) = trace
            {
                first_reply_recorded = true;
                flow.record_stage(TraceStage::FirstReply { bytes });
            }
            if let Poll::Ready(res) = result {
                res?;
                down_done = true;
            }
        }
        if up_done && down_done {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    });

    tokio::select! {
        _ = cancel.notified() => Ok(()),
        res = copy => res,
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use mahoro_common::constant::TunnelMode;
    use mahoro_common::metadata::{Metadata, Network};
    use mahoro_dns::fakeip::{DEFAULT_FAKEIP_RANGE_V4, FakeIpPool};
    use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
    use mahoro_net::dialer::{DialOptions, Dialer};
    use mahoro_outbound::adapter::{
        BoxFuture, BoxedStream, DelayHistory, DialContext, ProxyAdapter, ProxyType,
        with_pending_handshake,
    };
    use mahoro_rules::rule::RuleWrapper;
    use mahoro_rules::rule::parser::parse_rule_line;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::stats::ConnectionManager;
    use crate::tunnel::Tunnel;

    #[tokio::test]
    async fn reload_uses_current_targets_flags_and_counters_even_when_patterns_match() {
        use crate::config::parse_and_validate_at;
        use std::collections::HashMap;

        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let mut yaml = String::from("find-process-mode: 'off'\nrules:\n");
        for i in 0..20 {
            yaml.push_str(&format!("  - DOMAIN,d{i}.test,REJECT\n"));
        }
        yaml.push_str("  - IP-CIDR,192.0.2.0/24,REJECT,no-resolve\n  - MATCH,DIRECT\n");
        let config = parse_and_validate_at(yaml.as_bytes(), home).unwrap();
        let old = Tunnel::from_validated_config_at(&config, None, ConnectionManager::new(), home)
            .unwrap();
        let request = || Metadata {
            host: "d7.test".to_owned(),
            dst_port: 443,
            ..Default::default()
        };
        assert_eq!(
            old.match_proxy(&mut request()).await.adapter.name(),
            "REJECT"
        );
        old.set_rules_disabled(&HashMap::from([(7, true)]));
        let reload = |text: &str| {
            let next = old.parse_reload_at(text.as_bytes(), home).unwrap();
            Tunnel::reload_validated_config_at(&next, None, &old, &config.raw, home).unwrap()
        };
        let fresh = reload(&yaml);
        assert_eq!(fresh.rules_info()[7].hit_count, 0);
        assert_eq!(fresh.rules_info()[0].miss_count, 0);
        assert_eq!(
            fresh.match_proxy(&mut request()).await.adapter.name(),
            "REJECT"
        );
        assert!(old.rules_info()[7].disabled);
        let changed = reload(&yaml.replace("d7.test,REJECT", "d7.test,DIRECT"));
        assert_eq!(
            changed.match_proxy(&mut request()).await.adapter.name(),
            "DIRECT"
        );
        let changed = reload(
            &yaml
                .replace("d7.test", "other.test")
                .replace("no-resolve", "src"),
        );
        assert_eq!(
            changed.match_proxy(&mut request()).await.adapter.name(),
            "DIRECT"
        );
        let mut by_ip = Metadata {
            src_ip: Some("192.0.2.15".parse().unwrap()),
            dst_ip: Some("198.51.100.1".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(
            changed.match_proxy(&mut by_ip).await.adapter.name(),
            "REJECT"
        );
        assert!(
            old.parse_reload_at(yaml.replace("REJECT", "Missing").as_bytes(), home)
                .is_err()
        );
    }

    #[tokio::test]
    async fn prefetched_payload_does_not_block_server_first_data() {
        use std::time::Duration;

        use tokio::sync::Notify;

        use crate::stats::NewTrackerParams;

        let stats = ConnectionManager::new();
        let tracker = stats.track(NewTrackerParams {
            metadata: Metadata::default(),
            chains: Vec::new(),
            provider_chains: Vec::new(),
            rule: String::new(),
            rule_payload: String::new(),
            initial_upload: 0,
            initial_download: 0,
            push_to_manager: true,
        });
        let cancel = Notify::new();
        let (mut client, mut inbound) = tokio::io::duplex(32);
        let (outbound, mut server) = tokio::io::duplex(1);
        let relay = super::relay_bidirectional(
            super::InboundStream::Dyn(&mut inbound),
            Box::new(outbound),
            b"prefix ".to_vec(),
            &tracker,
            &cancel,
            None,
        );
        let exchange = async {
            server.write_all(b"!").await.unwrap();
            let mut greeting = [0];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"!");

            client.write_all(b"tail").await.unwrap();
            client.shutdown().await.unwrap();
            server.shutdown().await.unwrap();
            let mut payload = Vec::new();
            server.read_to_end(&mut payload).await.unwrap();
            assert_eq!(payload, b"prefix tail");
        };
        let (relay, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(relay, exchange)
        })
        .await
        .unwrap();
        relay.unwrap();
        assert_eq!(stats.total(), (11, 1));
    }

    #[tokio::test]
    async fn borrowed_plaintext_survives_short_writes_and_backpressure() {
        let data = b"first record, second record";
        let mut source = &data[..];
        let (mut writer, mut reader) = tokio::io::duplex(3);
        let send = async {
            loop {
                let n = std::future::poll_fn(|cx| {
                    super::poll_buffered_write(cx, &mut source, &mut writer)
                })
                .await
                .unwrap();
                if n == 0 {
                    break;
                }
            }
            drop(writer);
        };
        let mut output = Vec::new();
        let (_, received) = tokio::join!(send, reader.read_to_end(&mut output));
        assert_eq!(received.unwrap(), data.len());
        assert_eq!(&output, data);
    }

    #[tokio::test]
    async fn relay_delivers_complete_records_before_a_read_error_under_backpressure() {
        use std::io;
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, ReadBuf};

        struct Records(u8);
        impl AsyncRead for Records {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.0 == 4 {
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
                buf.put_slice(&[self.0; 4096]);
                self.0 += 1;
                Poll::Ready(Ok(()))
            }
        }

        let mut dir = super::CopyDir::new(Vec::new());
        let (mut writer, mut reader) = tokio::io::duplex(997);
        let mut bytes = 0;
        let mut source = Records(0);
        let send = async {
            let error = std::future::poll_fn(|cx| {
                dir.poll_copy(cx, &mut source, &mut writer, &mut bytes, |_, _, _, _| None)
            })
            .await
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            drop(writer);
        };
        let mut output = Vec::new();
        let (_, received) = tokio::join!(send, reader.read_to_end(&mut output));
        assert_eq!(received.unwrap(), 4 * 4096);
        assert_eq!(bytes, output.len());
        for (i, record) in output.chunks(4096).enumerate() {
            assert_eq!(record, &[i as u8; 4096]);
        }
    }

    #[tokio::test]
    async fn failed_early_handshake_replays_the_original_payload_once() {
        use std::io;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        struct Pending(Arc<AtomicUsize>);

        impl ProxyAdapter for Pending {
            fn name(&self) -> &str {
                "pending"
            }

            fn proxy_type(&self) -> ProxyType {
                ProxyType::Direct
            }

            fn support_udp(&self) -> bool {
                false
            }

            fn record_delay(&self, _: u16) {}

            fn delay_history(&self) -> Vec<DelayHistory> {
                Vec::new()
            }

            fn dial_tcp<'a>(
                &'a self,
                _: &'a Metadata,
                _: &'a DialContext,
            ) -> BoxFuture<'a, io::Result<BoxedStream>> {
                Box::pin(async move {
                    let (stream, mut peer) = tokio::io::duplex(1024);
                    if self.0.fetch_add(1, Ordering::Relaxed) != 0 {
                        tokio::spawn(async move {
                            let mut payload = [0; 7];
                            peer.read_exact(&mut payload).await.unwrap();
                            peer.write_all(&payload).await.unwrap();
                            peer.shutdown().await.unwrap();
                            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
                        });
                    }
                    Ok(with_pending_handshake(Box::new(stream), None))
                })
            }
        }

        let stats = ConnectionManager::new();
        let tunnel = Tunnel::new(
            TunnelMode::Direct,
            Arc::new(DnsResolver::new(ResolverConfig::default())),
            Arc::new(Dialer::default()),
            stats.clone(),
            None,
        );
        let attempts = Arc::new(AtomicUsize::new(0));
        tunnel.insert_proxy(Arc::new(Pending(attempts.clone())));
        let metadata = Metadata {
            dst_ip: Some("127.0.0.1".parse().unwrap()),
            dst_port: 12345,
            special_proxy: "pending".to_owned(),
            ..Metadata::default()
        };
        let (mut client, inbound) = tokio::io::duplex(1024);
        client.write_all(b"payload").await.unwrap();
        client.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            let (relay, echo) = tokio::join!(tunnel.handle_tcp(inbound, metadata), async {
                let mut echo = Vec::new();
                client.read_to_end(&mut echo).await.unwrap();
                echo
            },);
            relay.unwrap();
            assert_eq!(echo, b"payload");
        })
        .await
        .unwrap();
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        let (up, down) = stats.total();
        assert_eq!((up, down), (7, 7));
    }

    #[tokio::test]
    async fn cancelled_tcp_relay_unregisters_its_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = listener.local_addr().unwrap();
        let stats = ConnectionManager::new();
        let tunnel = Tunnel::new(
            TunnelMode::Direct,
            Arc::new(DnsResolver::new(ResolverConfig::default())),
            Arc::new(Dialer::default()),
            stats.clone(),
            None,
        );
        let (mut client, inbound) = tokio::io::duplex(1024);
        let relay = tokio::spawn(async move {
            let metadata = Metadata {
                network: Network::Tcp,
                dst_ip: Some(destination.ip()),
                dst_port: destination.port(),
                ..Metadata::default()
            };
            tunnel.handle_tcp(inbound, metadata).await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (mut target, _) = listener.accept().await.unwrap();
            client.write_all(b"active").await.unwrap();
            target.read_exact(&mut [0; 6]).await.unwrap();
            assert_eq!(stats.snapshot().connections.len(), 1);
            relay.abort();
            assert!(relay.await.unwrap_err().is_cancelled());
            assert!(stats.snapshot().connections.is_empty());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn tunnel_routes_rules_fakeip_modes_and_relays_with_stats() {
        // Loopback echo backend
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        let _ = s.write_all(&buf[..n]).await;
                        let _ = s.shutdown().await;
                    }
                });
            }
        });

        let fake_pool = Arc::new(FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 32).unwrap());
        let fake_ip = fake_pool.lookup("blocked.example").unwrap();

        let resolver = Arc::new(DnsResolver::new(ResolverConfig {
            fakeip_v4: Some(fake_pool),
            ..Default::default()
        }));
        let dialer = Arc::new(Dialer::new(DialOptions::default()));
        let stats = ConnectionManager::new();

        let tunnel = Arc::new(Tunnel::new(
            TunnelMode::Rule,
            resolver,
            dialer,
            Arc::clone(&stats),
            None,
        ));
        tunnel.update_rules(vec![
            Arc::new(RuleWrapper::new(
                parse_rule_line("DOMAIN,blocked.example,REJECT", None).unwrap(),
            )),
            Arc::new(RuleWrapper::new(
                parse_rule_line("MATCH,DIRECT", None).unwrap(),
            )),
        ]);

        // 1. FakeIP reverse lookup triggers DOMAIN,blocked.example,REJECT
        let mut blocked_meta = Metadata {
            network: Network::Tcp,
            dst_ip: Some(fake_ip),
            dst_port: 443,
            ..Default::default()
        };
        let matched = tunnel.match_proxy(&mut blocked_meta).await;
        assert_eq!(matched.adapter.name(), "REJECT");
        assert_eq!(blocked_meta.host, "blocked.example");
        assert_eq!(matched.rule_name, "Domain");

        // 2. Switching mode to Direct bypasses REJECT rule
        tunnel.set_mode(TunnelMode::Direct);
        let m2 = tunnel.match_proxy(&mut blocked_meta).await;
        assert_eq!(m2.adapter.name(), "DIRECT");
        tunnel.set_mode(TunnelMode::Rule);

        // 3. End-to-end TCP relay through Tunnel + live traffic accounting
        let (mut client, server_side) = tokio::io::duplex(4096);
        let direct_meta = Metadata {
            network: Network::Tcp,
            dst_ip: Some(echo_addr.ip()),
            dst_port: echo_addr.port(),
            ..Default::default()
        };
        let t_clone = Arc::clone(&tunnel);
        let relay_task =
            tokio::spawn(async move { t_clone.handle_tcp(server_side, direct_meta).await });

        client.write_all(b"mahoro-tunnel-ok").await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(&resp, b"mahoro-tunnel-ok");
        relay_task.await.unwrap().unwrap();

        let (up, down) = stats.total();
        assert_eq!(up, 16);
        assert_eq!(down, 16);
        assert!(stats.is_empty());
    }
}
