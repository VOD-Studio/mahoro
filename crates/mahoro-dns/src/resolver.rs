//! Policy-driven async DNS resolver (UDP/TCP wire protocol via `hickory-proto`,
//! `nameserver-policy`, hosts, FakeIP integration, and TTL response cache).
//!
//! Ported from `reference/mihomo/dns/` and `component/resolver/`.

mod cache;
mod lookup;
mod nameserver;
#[cfg(feature = "embed")]
mod observation;
#[cfg(feature = "embed")]
pub(crate) mod request;
#[cfg(test)]
mod tests;
mod transport;
mod types;
mod upstream;

#[cfg(feature = "embed")]
pub use observation::{QueryObserver, QueryRecord};
#[cfg(feature = "embed")]
pub use request::{forwarding_request, isolated_request};
pub use types::{
    CacheAlgorithm, DEFAULT_DNS_TIMEOUT, DnsError, IpFamily, NameServer, NameServerProtocol,
    QueryInitiator, ResolveResult, ResolverConfig, with_query_initiator,
};
pub(crate) use types::{HOSTS_TTL, ServiceQuery, UdpFastAnswer, lowercase};
pub use upstream::lookup_system_host;

// Re-export internal items required by `nameserver.rs`.
use types::{EcsOptions, REVERSE_MAPPING_CAPACITY, disabled_query_types};
use upstream::{BootstrapResolver, UpstreamOptions};

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

#[cfg(feature = "embed")]
use arc_swap::ArcSwap;
use foldhash::fast::RandomState as FastRandomState;
use lru::LruCache;
use mahoro_common::constant::DnsMode;
use mahoro_net::dialer::{DialOptions, Dialer};
use parking_lot::Mutex;

use crate::dhcp::DhcpPool;
use crate::doh::{DohPlainPool, DohTcpPool};
use crate::doh3::Doh3Pool;
use crate::doq::DoqPool;
use crate::dot::DotPool;
use crate::fakeip::FakeIpPool;
#[cfg(feature = "embed")]
use crate::hosts::HostsTable;
use crate::policy::{DnsPolicy, ResponseRule};
use crate::quic_socket::QuicSecurity;
use crate::system::SystemDns;
use crate::upstream::UpstreamRouter;
use crate::wire_cache::WireCache;

static IMPLICIT_SYSTEM_DNS: OnceLock<Arc<SystemDns>> = OnceLock::new();
static SYSTEM_RESPONSE_CACHE: OnceLock<Arc<WireCache>> = OnceLock::new();

/// Policy-driven async DNS resolver with Hosts, FakeIP, `nameserver-policy`, and TTL cache.
#[derive(Debug)]
pub struct DnsResolver {
    upstream_status: OnceLock<std::sync::Weak<dyn UpstreamStatus>>,
    config: ResolverConfig,
    response_rules: Box<[ResponseRule]>,
    fakeip_v6: OnceLock<Arc<FakeIpPool>>,
    initiator: QueryInitiator,
    implicit_system: bool,
    ipv6: AtomicBool,
    client_ipv6: AtomicBool,
    follow_global_ipv6: bool,
    tcp_concurrent: AtomicBool,
    #[cfg(feature = "embed")]
    primary: ArcSwap<Primary>,
    #[cfg(not(feature = "embed"))]
    primary: Primary,
    has_fallback_rcode: bool,
    bootstrap: Arc<BootstrapResolver>,
    direct: Option<Box<DnsResolver>>,
    proxy_server: Option<Box<DnsResolver>>,
    upstream_router: Arc<OnceLock<Arc<dyn UpstreamRouter>>>,
    host_router: Arc<OnceLock<Arc<dyn UpstreamRouter>>>,
    system_dns: Arc<SystemDns>,
    reverse_mapping: Option<Mutex<LruCache<IpAddr, String, FastRandomState>>>,
}

pub trait UpstreamStatus: std::fmt::Debug + Send + Sync {
    fn completed(&self, available: bool);
}

// 旧请求可能在提交后才发出，必须让上游列表与其缓存一起退休，不能只清空原缓存。
#[derive(Debug)]
struct Primary {
    servers: Arc<[NameServer]>,
    has_rcode: bool,
    cache: Arc<WireCache>,
}

fn servers_have_rcode(servers: &[NameServer]) -> bool {
    servers
        .iter()
        .any(|server| matches!(server.protocol, NameServerProtocol::Rcode(_)))
}

#[cfg(feature = "embed")]
#[must_use]
pub struct ResolverUpdate {
    hosts: HostsTable,
    primary: Option<Arc<Primary>>,
    fakeip_v6: Option<Arc<FakeIpPool>>,
}

impl DnsResolver {
    /// Creates a new [`DnsResolver`] from `config`.
    #[must_use]
    pub fn new(config: ResolverConfig) -> Self {
        Self::build(config, false)
    }

    fn build(mut config: ResolverConfig, implicit_system: bool) -> Self {
        if config.ipv6_timeout.is_zero() {
            config.ipv6_timeout = types::DEFAULT_IPV6_TIMEOUT;
        }
        #[cfg(feature = "embed")]
        if let Some(hosts) = Arc::get_mut(&mut config.hosts) {
            hosts.enable_updates();
        }
        let global_ipv6 = Arc::new(AtomicBool::new(config.bootstrap_ipv6));
        let dial_options = Arc::new(RwLock::new(std::mem::take(&mut config.dial_options)));
        Self::with_global_options(
            config,
            implicit_system,
            global_ipv6,
            dial_options,
            #[cfg(feature = "embed")]
            Arc::default(),
        )
    }

    fn with_global_options(
        mut config: ResolverConfig,
        implicit_system: bool,
        global_ipv6: Arc<AtomicBool>,
        dial_options: Arc<RwLock<DialOptions>>,
        #[cfg(feature = "embed")] observer: Arc<
            mahoro_common::observer::ObserverSlot<QueryObserver>,
        >,
    ) -> Self {
        let bootstrap = Arc::new(BootstrapResolver {
            #[cfg(feature = "embed")]
            observer,
            #[cfg(feature = "embed")]
            fake_ipv6: AtomicBool::new(true),
            servers: std::mem::take(&mut config.default_nameservers),
            ipv6: global_ipv6,
            prefer_h3: config.prefer_h3,
            dial_options,
            dhcp: DhcpPool::default(),
            doq: DoqPool::default(),
            dot: DotPool::default(),
            doh3: Doh3Pool::default(),
            doh_tcp: DohTcpPool::default(),
            doh_plain: DohPlainPool::default(),
            cache: Arc::new(WireCache::new(
                config.cache_max_size,
                config.cache_algorithm,
            )),
        });
        Self::with_bootstrap(config, bootstrap, implicit_system)
    }

    fn with_bootstrap(
        mut config: ResolverConfig,
        bootstrap: Arc<BootstrapResolver>,
        implicit_system: bool,
    ) -> Self {
        let upstream_router = Arc::new(OnceLock::new());
        let servers: Arc<[NameServer]> = std::mem::take(&mut config.nameservers).into();
        let has_rcode = servers_have_rcode(&servers);
        let primary = Primary {
            servers,
            has_rcode,
            cache: if implicit_system {
                SYSTEM_RESPONSE_CACHE
                    .get_or_init(|| Arc::new(WireCache::new(4096, CacheAlgorithm::Lru)))
                    .clone()
            } else {
                Arc::new(WireCache::new(
                    config.cache_max_size,
                    config.cache_algorithm,
                ))
            },
        };
        let has_fallback_rcode = servers_have_rcode(&config.fallback.nameservers);
        let fakeip_v6 = config
            .fakeip_v6
            .take()
            .map(OnceLock::from)
            .unwrap_or_default();
        Self {
            initiator: QueryInitiator::Other,
            implicit_system,
            response_rules: Box::default(),
            upstream_status: OnceLock::new(),
            ipv6: AtomicBool::new(config.ipv6),
            client_ipv6: AtomicBool::new(config.client_ipv6),
            follow_global_ipv6: false,
            tcp_concurrent: AtomicBool::new(config.tcp_concurrent),
            #[cfg(feature = "embed")]
            primary: ArcSwap::from_pointee(primary),
            #[cfg(not(feature = "embed"))]
            primary,
            has_fallback_rcode,
            fakeip_v6,
            bootstrap,
            direct: None,
            proxy_server: None,
            host_router: upstream_router.clone(),
            upstream_router,
            system_dns: if implicit_system {
                IMPLICIT_SYSTEM_DNS
                    .get_or_init(|| Arc::new(SystemDns::with_defaults()))
                    .clone()
            } else {
                Arc::default()
            },
            reverse_mapping: matches!(config.mode, DnsMode::Mapping | DnsMode::FakeIp).then(|| {
                Mutex::new(LruCache::with_hasher(
                    REVERSE_MAPPING_CAPACITY,
                    FastRandomState::default(),
                ))
            }),
            config,
        }
    }

    #[cfg(feature = "embed")]
    fn primary(&self) -> arc_swap::Guard<Arc<Primary>> {
        self.primary.load()
    }

    #[cfg(not(feature = "embed"))]
    fn primary(&self) -> &Primary {
        &self.primary
    }

    #[inline]
    fn has_any_rcode_server(&self, primary_has_rcode: bool) -> bool {
        primary_has_rcode || self.config.policy.has_rcode() || self.has_fallback_rcode
    }

    /// 关闭 IPv6 只暂停合成，不能释放仍被应用使用的地址或覆盖旧租约。
    #[cfg(feature = "embed")]
    pub fn has_fakeip_v6_pool(&self) -> bool {
        self.fakeip_v6.get().is_some()
    }

    /// 只替换主上游，对已配置的策略、分流解析器及其缓存不做重建。
    #[cfg(feature = "embed")]
    pub fn prepare_runtime_update(
        &self,
        hosts: HostsTable,
        servers: Vec<NameServer>,
        fakeip_v6: Option<Arc<FakeIpPool>>,
    ) -> ResolverUpdate {
        let primary =
            (!self.implicit_system && self.primary().servers.as_ref() != servers).then(|| {
                let servers: Arc<[NameServer]> = servers.into();
                let has_rcode = servers_have_rcode(&servers);
                Arc::new(Primary {
                    servers,
                    has_rcode,
                    cache: Arc::new(WireCache::new(
                        self.config.cache_max_size,
                        self.config.cache_algorithm,
                    )),
                })
            });
        ResolverUpdate {
            hosts,
            primary,
            fakeip_v6,
        }
    }

    /// 由同一解析器串行准备、持久化、提交；不重置观察者、反查表或模块覆盖层。
    #[cfg(feature = "embed")]
    pub fn apply_runtime_update(&self, update: ResolverUpdate) {
        self.config.hosts.replace_configured(update.hosts);
        if let Some(pool) = update.fakeip_v6 {
            let _ = self.fakeip_v6.set(pool);
        }
        if let Some(primary) = update.primary {
            let old = self.primary.swap(primary);
            drop(old);
        }
    }

    /// Updates the socket policy for new upstream connections across linked resolvers.
    pub fn set_dial_options(&self, options: DialOptions) {
        *self
            .bootstrap
            .dial_options
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = options;
    }

    /// Uses the process-wide system resolver when the configured DNS service is disabled.
    #[must_use]
    pub fn new_system_default(mut config: ResolverConfig) -> Self {
        config.nameservers = vec![NameServer::system()];
        config.fallback = Arc::default();
        config.policy = Arc::default();
        Self::build(config, true)
    }

    /// Reports whether this resolver backs the configured DNS service.
    pub(crate) fn has_dns_service(&self) -> bool {
        !self.implicit_system
    }

    /// Installs ordered service rules after Hosts, before FakeIP and the upstream cache.
    #[must_use]
    pub fn with_response_rules(mut self, rules: Box<[ResponseRule]>) -> Self {
        self.response_rules = rules;
        self
    }

    /// Adds a dedicated upstream and response cache for direct outbound lookups.
    #[must_use]
    pub fn with_direct(mut self, nameservers: Vec<NameServer>, follow_policy: bool) -> Self {
        let policy = if follow_policy {
            self.config.policy.clone()
        } else {
            Arc::default()
        };
        self.direct = self.upstream_resolver(nameservers, policy, QueryInitiator::Direct);
        self
    }

    /// Adds a dedicated upstream and response cache for resolving proxy server addresses.
    #[must_use]
    pub fn with_proxy_server(mut self, nameservers: Vec<NameServer>, policy: DnsPolicy) -> Self {
        self.proxy_server =
            self.upstream_resolver(nameservers, Arc::new(policy), QueryInitiator::Proxy);
        self
    }

    fn upstream_resolver(
        &self,
        nameservers: Vec<NameServer>,
        policy: Arc<DnsPolicy>,
        _initiator: QueryInitiator,
    ) -> Option<Box<Self>> {
        if nameservers.is_empty() {
            return None;
        }
        let config = &self.config;
        let mut resolver = Self::with_bootstrap(
            ResolverConfig {
                ipv6: config.ipv6,
                ipv6_timeout: config.ipv6_timeout,
                tcp_concurrent: self.tcp_concurrent.load(Ordering::Relaxed),
                nameservers,
                policy,
                hosts: config.hosts.clone(),
                cache_max_size: config.cache_max_size,
                cache_algorithm: config.cache_algorithm,
                timeout: config.timeout,
                tls_options: config.tls_options.clone(),
                ..Default::default()
            },
            self.bootstrap.clone(),
            false,
        );
        resolver.system_dns = self.system_dns.clone();
        resolver.initiator = _initiator;
        Some(Box::new(resolver))
    }

    /// Dual-stack grace period for independent overlay resolvers.
    pub fn ipv6_timeout(&self) -> std::time::Duration {
        self.config.ipv6_timeout
    }

    pub fn direct(&self) -> Option<&Self> {
        self.direct.as_deref()
    }

    pub fn proxy_server(&self) -> &Self {
        self.proxy_server.as_deref().unwrap_or(self)
    }

    /// Routes ordinary upstreams through one adapter. System, DHCP and registered DNS keep the host policy.
    pub fn for_routed_nameservers(
        &self,
        mut servers: Vec<NameServer>,
        router: Arc<dyn UpstreamRouter>,
        ipv6: bool,
    ) -> Self {
        for server in &mut servers {
            server.tag = Some("outbound".to_owned());
        }
        let mut resolver = Self::with_global_options(
            ResolverConfig {
                nameservers: servers,
                ipv6,
                ipv6_timeout: self.config.ipv6_timeout,
                hosts: self.config.hosts.clone(),
                tls_options: self.config.tls_options.clone(),
                ..ResolverConfig::default()
            },
            false,
            self.bootstrap.ipv6.clone(),
            self.bootstrap.dial_options.clone(),
            #[cfg(feature = "embed")]
            self.bootstrap.observer.clone(),
        );
        resolver.initiator = QueryInitiator::Proxy;
        resolver.follow_global_ipv6 = true;
        resolver.host_router = self.host_router.clone();
        resolver.set_upstream_router(router);
        resolver
    }

    fn outbound_resolvers(&self) -> impl Iterator<Item = &Self> {
        [self.direct(), self.proxy_server.as_deref()]
            .into_iter()
            .flatten()
    }

    /// Reports upstream results, not cache hits, policy answers or client metadata.
    pub fn observe_upstream(&self, observer: &Arc<dyn UpstreamStatus>) {
        let _ = self.upstream_status.set(Arc::downgrade(observer));
        for child in self.outbound_resolvers() {
            let _ = child.upstream_status.set(Arc::downgrade(observer));
        }
    }

    pub fn set_upstream_router(&self, router: Arc<dyn UpstreamRouter>) {
        self.upstream_router.get_or_init(|| router.clone());
        for resolver in self.outbound_resolvers() {
            resolver.set_upstream_router(router.clone());
        }
    }

    pub fn set_ipv6(&self, enabled: bool) {
        self.ipv6.store(enabled, Ordering::Relaxed);
        for resolver in self.outbound_resolvers() {
            resolver.set_ipv6(enabled);
        }
    }

    pub fn set_bootstrap_ipv6(&self, enabled: bool) {
        self.bootstrap.ipv6.store(enabled, Ordering::Relaxed);
    }

    pub fn set_client_ipv6(&self, enabled: bool) {
        self.client_ipv6.store(enabled, Ordering::Relaxed);
    }

    /// Whether application lookups may request IPv6, independently of the DNS listener.
    #[must_use]
    pub fn ipv6_enabled(&self) -> bool {
        self.ipv6.load(Ordering::Relaxed)
            && (!self.follow_global_ipv6 || self.bootstrap.ipv6.load(Ordering::Relaxed))
    }

    fn client_ipv6_enabled(&self) -> bool {
        self.ipv6_enabled() && self.client_ipv6.load(Ordering::Relaxed)
    }

    fn fake_ipv6_enabled(&self) -> bool {
        #[cfg(feature = "embed")]
        if !self.bootstrap.fake_ipv6.load(Ordering::Relaxed) {
            return false;
        }
        self.client_ipv6_enabled()
    }

    pub fn set_tcp_concurrent(&self, enabled: bool) {
        self.tcp_concurrent.store(enabled, Ordering::Relaxed);
        for resolver in self.outbound_resolvers() {
            resolver.set_tcp_concurrent(enabled);
        }
    }

    fn upstream_options(&self) -> UpstreamOptions {
        let dial_options = self
            .bootstrap
            .dial_options
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        UpstreamOptions {
            bootstrap_query: false,
            timeout: self.config.timeout,
            dialer: Dialer::new(dial_options)
                .with_tcp_concurrent(self.tcp_concurrent.load(Ordering::Relaxed)),
            tls: self.config.tls_options.clone(),
            bootstrap: self.bootstrap.clone(),
            hosts: self.config.hosts.clone(),
            router: self.upstream_router.get().cloned(),
            host_router: self.host_router.get().cloned(),
            system_dns: self.system_dns.clone(),
        }
    }
}

pub(crate) fn scoped_request() -> bool {
    #[cfg(feature = "embed")]
    return request::scoped();
    #[cfg(not(feature = "embed"))]
    false
}
