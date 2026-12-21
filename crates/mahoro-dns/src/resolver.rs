//! Policy-driven async DNS resolver (UDP/TCP wire protocol via `hickory-proto`,
//! `nameserver-policy`, hosts, FakeIP integration, and TTL response cache).
//!
//! Ported from `reference/mihomo/dns/` and `component/resolver/`.

mod nameserver;
#[cfg(feature = "embed")]
mod observation;

#[cfg(feature = "embed")]
use observation::QueryTrace;
#[cfg(feature = "embed")]
pub use observation::{QueryObserver, QueryRecord};
#[cfg(feature = "embed")]
pub(crate) mod request;
#[cfg(feature = "embed")]
pub use request::{forwarding_request, isolated_request};

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::ops::ControlFlow::{self, Break, Continue};
use std::ops::Range;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use hickory_proto::op::{Edns, Header, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
use hickory_proto::rr::rdata::svcb::SvcParamValue;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, rdata::CNAME};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use hyper::header::HeaderValue;
use ipnet::IpNet;
use lru::LruCache;
use mahoro_common::constant::DnsMode;
use mahoro_common::metadata::ScopedIpv6;
use mahoro_net::dialer::{DialOptions, Dialer};
use mahoro_net::interfaces::{canonical_socket_address, scoped_ipv6_socket, scoped_socket_address};
use mahoro_rules::trie::DomainError;
use mahoro_tls::client::{TlsClient, TlsClientOptions};
use rand::seq::{IndexedRandom, IteratorRandom};
use tokio::io::AsyncWriteExt;

use crate::dhcp::DhcpPool;
use crate::doh::{DohPlainPool, DohRequest, DohResponse, DohTcpPool};
use crate::doh3::Doh3Pool;
use crate::doq::DoqPool;
use crate::dot::DotPool;
use crate::fakeip::{FakeIpFilter, FakeIpPool};
use crate::fallback::DnsFallback;
use crate::hosts::{HostValue, HostsTable};
use crate::picker::Picker;
use crate::policy::DnsPolicy;
use crate::quic_socket::{QuicSecurity, TlsUpstream, direct_endpoint, routed_endpoint};
use crate::system::SystemDns;
use crate::upstream::{DnsStream, FramedDnsQuery, RESPECT_RULES_TAG, UpstreamRouter};
use crate::wire_cache::{AnswerSource, WireAnswer, WireCache};

#[cfg(not(feature = "embed"))]
tokio::task_local! {
    static TRACE_INITIATOR: QueryInitiator;
}

/// 标记一次查询的发起方；引导解析不继承触发它的业务请求。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryInitiator {
    App,
    Rule,
    Direct,
    Proxy,
    Other,
}

impl QueryInitiator {
    const fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Rule => "rule",
            Self::Direct => "direct",
            Self::Proxy => "proxy",
            Self::Other => "other",
        }
    }
}

/// 只在轮询该 future 时设置发起方；新建的 Tokio 任务不会继承这个值。
pub async fn with_query_initiator<F: Future>(initiator: QueryInitiator, future: F) -> F::Output {
    #[cfg(feature = "embed")]
    {
        observation::INITIATOR.scope(initiator, future).await
    }
    #[cfg(not(feature = "embed"))]
    {
        if mahoro_common::conn_trace::is_active() {
            TRACE_INITIATOR.scope(initiator, future).await
        } else {
            future.await
        }
    }
}

fn current_query_initiator(default: QueryInitiator) -> QueryInitiator {
    #[cfg(feature = "embed")]
    {
        observation::INITIATOR
            .try_with(|value| *value)
            .unwrap_or(default)
    }
    #[cfg(not(feature = "embed"))]
    {
        TRACE_INITIATOR.try_with(|value| *value).unwrap_or(default)
    }
}

#[derive(Default)]
struct Exchange {
    cached: bool,
    trace_enabled: bool,
    trace_upstream: Option<String>,
    #[cfg(feature = "embed")]
    trace: Option<QueryTrace>,
}

fn sanitized_nameserver_endpoint(server: &NameServer) -> String {
    use NameServerProtocol as Protocol;
    let scheme = match server.protocol {
        Protocol::Udp => "udp",
        Protocol::Tcp => "tcp",
        Protocol::Tls => "tls",
        Protocol::Http => "http",
        Protocol::Https => "https",
        Protocol::Quic => "quic",
        Protocol::Http3 => "h3",
        Protocol::Rcode(_) => {
            return format!(
                "rcode://{}",
                mahoro_common::conn_trace::sanitize_host(&server.host)
            );
        }
        Protocol::System => return "system://".into(),
        Protocol::Dhcp => return "dhcp://".into(),
        Protocol::EasyTier => return "easytier://".into(),
        Protocol::Tailscale => return "tailscale://".into(),
    };
    mahoro_common::conn_trace::sanitize_upstream_endpoint(scheme, &server.host, server.port)
}

fn sanitized_answer_source(
    source: AnswerSource,
    primary: &[NameServer],
    fallback: &[NameServer],
) -> Option<String> {
    match source {
        AnswerSource::Primary(index) => primary.get(index).map(sanitized_nameserver_endpoint),
        AnswerSource::Fallback(index) => fallback.get(index).map(sanitized_nameserver_endpoint),
        AnswerSource::System(addr) => Some(format!("system://{addr}")),
        AnswerSource::Dhcp(addr) => Some(format!("dhcp://{addr}")),
    }
}

fn sanitized_dns_error(error: &DnsError) -> &'static str {
    match error {
        DnsError::Shared(error) => sanitized_dns_error(error),
        DnsError::AllUpstreamsFailed(Some(error)) => sanitized_dns_error(error),
        DnsError::UpstreamFailure(code) => code,
        DnsError::Io(error) if error.kind() == io::ErrorKind::TimedOut => "timeout",
        DnsError::ResolveFailed(reason) if reason == "context deadline exceeded" => "timeout",
        DnsError::Io(_) => "DNS I/O error",
        DnsError::Proto(_) => "DNS protocol error",
        DnsError::InvalidDomain(_) => "invalid domain",
        DnsError::InvalidNameServer(_) | DnsError::NameServerUrl(_) => "invalid nameserver",
        DnsError::ProxyDnsFailed(_) => "proxy DNS failed",
        DnsError::NoNameServers | DnsError::AllUpstreamsFailed(None) => "no DNS servers",
        DnsError::Ipv6Disabled => "IPv6 disabled",
        DnsError::IpVersionMismatch => "IP version mismatch",
        _ => "DNS resolution failed",
    }
}

fn trace_qtype_label(record_type: RecordType) -> &'static str {
    match record_type {
        RecordType::A => "A",
        RecordType::AAAA => "AAAA",
        RecordType::HTTPS => "HTTPS",
        RecordType::CNAME => "CNAME",
        _ => "OTHER",
    }
}

/// The UDP listener can hand off a miss without looking up Hosts again.
pub(crate) struct ServiceQuery {
    state: Exchange,
    target: ServiceTarget,
}

enum ServiceTarget {
    Original(String),
    Alias(String),
}

fn lowercase(domain: &str) -> Cow<'_, str> {
    if domain.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(domain.to_ascii_lowercase())
    } else {
        Cow::Borrowed(domain)
    }
}

/// Default per-upstream DNS query timeout.
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// Minimum cached TTL (seconds) for positive answers.
const MIN_CACHE_TTL_SECS: u32 = 1;
/// Maximum cached TTL (seconds) to cap pathological upstream TTLs.
const MAX_CACHE_TTL_SECS: u32 = 3600;
/// Maximum CNAME/host alias chase depth.
const MAX_ALIAS_DEPTH: usize = 8;
pub(crate) const HOSTS_TTL: u32 = 10;
const BOOTSTRAP_IPV6_WAIT: Duration = Duration::from_millis(100);
const REVERSE_MAPPING_CAPACITY: NonZeroUsize = NonZeroUsize::new(4096).unwrap();

static IMPLICIT_SYSTEM_DNS: OnceLock<Arc<SystemDns>> = OnceLock::new();
static SYSTEM_RESPONSE_CACHE: OnceLock<Arc<WireCache>> = OnceLock::new();

/// Error returned by DNS parsing or resolution operations.
#[derive(Debug)]
pub enum DnsError {
    /// Upstream nameserver URL is invalid.
    InvalidNameServer(String),
    /// net/url or address parser diagnostic.
    NameServerUrl(String),
    /// Unsupported scheme after validating the whole URL.
    UnsupportedScheme(String),
    /// An EasyTier nameserver has no proxy name in its URL.
    MissingEasyTierProxyName,
    /// A Tailscale nameserver has no proxy name in its URL.
    MissingTailscaleProxyName,
    /// Domain name could not be encoded as a DNS name.
    InvalidDomain(String),
    /// No upstream nameservers are configured.
    NoNameServers,
    /// All upstream queries failed or timed out.
    ResolveFailed(String),
    /// Every upstream in a query race failed.
    AllUpstreamsFailed(Option<Box<Self>>),
    /// A DNS server returned a transient failure that did not win the race.
    UpstreamFailure(&'static str),
    /// A proxy-side DNS client returned an error.
    ProxyDnsFailed(String),
    /// The requested IPv4 or IPv6 family does not match the literal address.
    IpVersionMismatch,
    /// IPv6 resolution is disabled.
    Ipv6Disabled,
    /// The reply contained no addresses of the requested family.
    NoAddresses(String),
    /// Network I/O error.
    Io(std::io::Error),
    /// DNS wire protocol encode/decode error.
    Proto(String),
    /// Unknown synthetic DNS response code in an upstream URL.
    UnsupportedRcode(String),
    /// Error shared by callers of the same upstream query.
    Shared(Arc<Self>),
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NameServerUrl(s) => f.write_str(s),
            Self::UnsupportedScheme(s) => write!(f, "unsupport scheme: {s}"),
            Self::InvalidNameServer(s) => write!(f, "invalid nameserver: {s}"),
            Self::MissingEasyTierProxyName => f.write_str("missing EasyTier proxy name"),
            Self::MissingTailscaleProxyName => f.write_str("missing Tailscale proxy name"),
            Self::InvalidDomain(s) => write!(f, "invalid domain name: {s}"),
            Self::NoNameServers => f.write_str("no upstream nameservers configured"),
            Self::ResolveFailed(s) | Self::NoAddresses(s) => write!(f, "dns resolve failed: {s}"),
            Self::AllUpstreamsFailed(Some(error)) => {
                write!(f, "all DNS requests failed, first error: {error}")
            }
            Self::AllUpstreamsFailed(None) => f.write_str("all DNS requests failed"),
            Self::UpstreamFailure(code) => write!(f, "server failure: {code}"),
            Self::ProxyDnsFailed(s) => write!(f, "all DNS requests failed, first error: {s}"),
            Self::IpVersionMismatch => f.write_str("dns resolve failed: ip version error"),
            Self::Ipv6Disabled => f.write_str("dns resolve failed: IPv6 disabled"),
            Self::Io(err) => write!(f, "dns I/O error: {err}"),
            Self::Proto(s) => write!(f, "dns protocol error: {s}"),
            Self::UnsupportedRcode(s) => write!(f, "unsupported RCode type: {s}"),
            Self::Shared(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for DnsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Shared(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

impl From<std::io::Error> for DnsError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Supported mihomo upstream DNS transport schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NameServerProtocol {
    Udp,
    Tcp,
    Tls,
    Http,
    Https,
    Quic,
    Http3,
    System,
    Dhcp,
    EasyTier,
    Tailscale,
    Rcode(ResponseCode),
}

/// Parsed mihomo upstream nameserver entry (e.g. `8.8.8.8`, `tcp://1.1.1.1:53#PROXY`, `https://dns.google/dns-query`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NameServer {
    pub protocol: NameServerProtocol,
    pub host: String,
    pub port: u16,
    pub path: Option<String>,
    /// Optional `#interface` or `#proxy` tag suffix.
    pub tag: Option<String>,
    disabled_types: Vec<RecordType>,
    ecs: Option<EcsOptions>,
    quic_security: QuicSecurity,
    http_authorization: Option<HeaderValue>,
    disable_tls_reuse: bool,
    invalid_endpoint: Option<Box<str>>,
}

impl NameServer {
    fn system() -> Self {
        Self {
            protocol: NameServerProtocol::System,
            host: "system".to_owned(),
            port: 0,
            path: None,
            tag: None,
            disabled_types: Vec::new(),
            ecs: None,
            quic_security: QuicSecurity::default(),
            http_authorization: None,
            disable_tls_reuse: false,
            invalid_endpoint: None,
        }
    }

    /// Returns the socket address if `host` is a literal IP address.
    #[must_use]
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        if self.invalid_endpoint.is_some() {
            return None;
        }
        literal_endpoint(&self.host, self.port)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct EcsOptions {
    subnet: ClientSubnet,
    replace: bool,
}

impl EcsOptions {
    fn from_params(params: &HashMap<&str, &str>) -> Option<Self> {
        let value = params.get("ecs")?;
        let network = value
            .parse::<IpNet>()
            .ok()
            .or_else(|| value.parse::<IpAddr>().ok().map(IpNet::from))?;
        Some(Self {
            subnet: network.trunc().into(),
            replace: params.get("ecs-override") == Some(&"true"),
        })
    }

    fn apply(self, request: &mut Message) -> bool {
        let options = request.edns.get_or_insert_with(Edns::new).options_mut();
        if let Some(existing) = options
            .options
            .iter_mut()
            .find_map(|(_, option)| match option {
                EdnsOption::Subnet(subnet) => Some(subnet),
                _ => None,
            })
        {
            if !self.replace {
                return false;
            }
            let mut subnet = self.subnet;
            subnet.set_scope_prefix(existing.scope_prefix());
            *existing = subnet;
        } else {
            options.insert(EdnsOption::Subnet(self.subnet));
        }
        true
    }
}

fn disabled_query_types(params: HashMap<&str, &str>) -> Vec<RecordType> {
    let mut types: Vec<_> = params
        .into_iter()
        .filter(|(_, value)| *value == "true")
        .filter_map(|(name, _)| match name {
            "disable-ipv4" => Some(1),
            "disable-ipv6" => Some(28),
            key => key.strip_prefix("disable-qtype-")?.parse::<u16>().ok(),
        })
        // miekg/dns v1.1.63 TypeToRR, including RR types represented as Unknown by Hickory.
        .filter(|kind| {
            matches!(
                kind,
                1..=10 | 12..=21 | 23..=33 | 35..=37 | 39 | 41..=53 | 55..=65 | 99..=102
                    | 104..=109 | 128 | 249..=250 | 255..=258 | 260 | 32768..=32769
            )
        })
        .collect();
    types.sort_unstable();
    types.dedup();
    types.into_iter().map(RecordType::from).collect()
}

/// Address family for a targeted DNS lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    fn matches(self, ip: IpAddr) -> bool {
        ip.to_canonical().is_ipv4() == (self == Self::V4)
    }

    fn record_type(self) -> RecordType {
        match self {
            Self::V4 => RecordType::A,
            Self::V6 => RecordType::AAAA,
        }
    }
}

/// Result of a DNS resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveResult {
    pub ips: Vec<IpAddr>,
    pub ttl: u32,
    pub from_fakeip: bool,
    pub from_cache: bool,
    // Hosts can have the same IPv6 address on more than one interface.
    // Keep the zone alongside its position in the ordered address list.
    scopes: Vec<(usize, ScopedIpv6)>,
}

impl ResolveResult {
    /// Selects one address without imposing an address-family preference.
    #[must_use]
    pub fn choose_any_ip(&self) -> Option<IpAddr> {
        self.ips.choose(&mut rand::rng()).map(IpAddr::to_canonical)
    }

    /// Selects one address at random in the preferred family, falling back to the other family.
    #[must_use]
    pub fn choose_ip(&self, preferred: IpFamily) -> Option<IpAddr> {
        self.choose_address_index(preferred)
            .map(|index| self.ips[index].to_canonical())
    }

    /// Selects a destination using the same address-family rule as `choose_ip`.
    #[must_use]
    pub fn choose_socket_addr(&self, preferred: IpFamily, port: u16) -> Option<SocketAddr> {
        self.choose_address_index(preferred)
            .map(|index| canonical_socket_address(self.socket_addr(index, port)))
    }

    /// Returns socket endpoints in resolver order, retaining any configured zone.
    pub fn socket_addrs(&self, port: u16) -> impl Iterator<Item = SocketAddr> + '_ {
        (0..self.ips.len()).map(move |index| self.socket_addr(index, port))
    }

    fn choose_address_index(&self, preferred: IpFamily) -> Option<usize> {
        let indexes = 0..self.ips.len();
        let mut rng = rand::rng();
        indexes
            .clone()
            .filter(|index| preferred.matches(self.ips[*index]))
            .choose(&mut rng)
            .or_else(|| indexes.choose(&mut rng))
    }

    fn socket_addr(&self, index: usize, port: u16) -> SocketAddr {
        if let Ok(scope_index) = self
            .scopes
            .binary_search_by_key(&index, |(index, _)| *index)
        {
            let scope = &self.scopes[scope_index].1;
            return scoped_ipv6_socket(scope.address, &scope.zone, port);
        }
        SocketAddr::new(self.ips[index], port)
    }
}

/// Eviction policy for cached DNS responses.
#[derive(Debug, Clone, Copy, Default)]
pub enum CacheAlgorithm {
    #[default]
    Lru,
    Arc,
}

/// Configuration for [`DnsResolver`].
#[derive(Debug)]
pub struct ResolverConfig {
    pub mode: DnsMode,
    pub ipv6: bool,
    /// Global IPv6 setting for locating upstream servers.
    pub bootstrap_ipv6: bool,
    pub prefer_h3: bool,
    pub tcp_concurrent: bool,
    pub nameservers: Vec<NameServer>,
    pub fallback: Arc<DnsFallback>,
    pub default_nameservers: Vec<NameServer>,
    pub policy: Arc<DnsPolicy>,
    pub hosts: Arc<HostsTable>,
    pub use_hosts: bool,
    pub fakeip_v4: Option<Arc<FakeIpPool>>,
    pub fakeip_v6: Option<Arc<FakeIpPool>>,
    pub fakeip_filter: FakeIpFilter,
    pub fakeip_disable_mapping: bool,
    pub fakeip_ttl: u32,
    pub cache_max_size: usize,
    pub cache_algorithm: CacheAlgorithm,
    pub timeout: Duration,
    pub dial_options: DialOptions,
    pub tls_options: TlsClientOptions,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            mode: DnsMode::Normal,
            ipv6: false,
            bootstrap_ipv6: false,
            prefer_h3: false,
            tcp_concurrent: false,
            nameservers: Vec::new(),
            fallback: Arc::default(),
            default_nameservers: Vec::new(),
            policy: Arc::default(),
            hosts: Arc::default(),
            use_hosts: true,
            fakeip_v4: None,
            fakeip_v6: None,
            fakeip_filter: FakeIpFilter::default(),
            fakeip_disable_mapping: false,
            fakeip_ttl: 1,
            cache_max_size: 4096,
            cache_algorithm: CacheAlgorithm::Lru,
            timeout: DEFAULT_DNS_TIMEOUT,
            dial_options: DialOptions::default(),
            tls_options: TlsClientOptions::default(),
        }
    }
}

impl ResolverConfig {
    /// Adds a `nameserver-policy` entry mapping `pattern` to one or more upstream servers.
    pub fn add_policy(
        &mut self,
        pattern: &str,
        servers: Vec<NameServer>,
    ) -> Result<(), DomainError> {
        Arc::make_mut(&mut self.policy).add_domain(pattern.trim_end_matches('.'), servers.into())
    }
}

/// Policy-driven async DNS resolver with Hosts, FakeIP, `nameserver-policy`, and TTL cache.
#[derive(Debug)]
pub struct DnsResolver {
    config: ResolverConfig,
    fakeip_v6: OnceLock<Arc<FakeIpPool>>,
    initiator: QueryInitiator,
    implicit_system: bool,
    ipv6: AtomicBool,
    follow_global_ipv6: bool,
    tcp_concurrent: AtomicBool,
    #[cfg(feature = "embed")]
    primary: RwLock<Arc<Primary>>,
    #[cfg(not(feature = "embed"))]
    primary: Primary,
    bootstrap: Arc<BootstrapResolver>,
    direct: Option<Box<DnsResolver>>,
    proxy_server: Option<Box<DnsResolver>>,
    upstream_router: Arc<OnceLock<Arc<dyn UpstreamRouter>>>,
    host_router: Arc<OnceLock<Arc<dyn UpstreamRouter>>>,
    system_dns: Arc<SystemDns>,
    reverse_mapping: Option<Mutex<LruCache<IpAddr, String>>>,
}

// 旧请求可能在提交后才发出，必须让上游列表与其缓存一起退休，不能只清空原缓存。
#[derive(Debug)]
struct Primary {
    servers: Arc<[NameServer]>,
    cache: Arc<WireCache>,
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
        let primary = Primary {
            servers: std::mem::take(&mut config.nameservers).into(),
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
        let fakeip_v6 = config
            .fakeip_v6
            .take()
            .map(OnceLock::from)
            .unwrap_or_default();
        Self {
            initiator: QueryInitiator::Other,
            implicit_system,
            ipv6: AtomicBool::new(config.ipv6),
            follow_global_ipv6: false,
            tcp_concurrent: AtomicBool::new(config.tcp_concurrent),
            #[cfg(feature = "embed")]
            primary: RwLock::new(Arc::new(primary)),
            #[cfg(not(feature = "embed"))]
            primary,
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
            reverse_mapping: matches!(config.mode, DnsMode::Mapping | DnsMode::FakeIp)
                .then(|| Mutex::new(LruCache::new(REVERSE_MAPPING_CAPACITY))),
            config,
        }
    }

    #[cfg(feature = "embed")]
    fn primary(&self) -> Arc<Primary> {
        self.primary
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[cfg(not(feature = "embed"))]
    fn primary(&self) -> &Primary {
        &self.primary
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
                Arc::new(Primary {
                    servers: servers.into(),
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
            // 旧缓存可能很大，释放它时不要阻塞新请求。
            let old = std::mem::replace(
                &mut *self
                    .primary
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                primary,
            );
            drop(old);
        }
    }

    /// Releases pooled upstream connections after a network change. Cached answers remain valid,
    /// while in-flight singleflight queries are forgotten before and after resetting pools so new
    /// requests do not join lookups stuck on the old network.
    pub fn reset_connections(&self) {
        self.forget_inflight();
        self.bootstrap.doq.reset();
        self.bootstrap.dot.reset();
        self.bootstrap.doh3.reset();
        self.bootstrap.doh_tcp.reset();
        self.bootstrap.doh_plain.reset();
        self.forget_inflight();
    }

    fn forget_inflight(&self) {
        self.primary().cache.reset_pending();
        self.bootstrap.cache.reset_pending();
        for resolver in self.outbound_resolvers() {
            resolver.forget_inflight();
        }
    }

    /// Android's separate network-change notification flushes the default
    /// resolver and process system cache, then drops pooled DNS connections.
    #[cfg(all(target_os = "android", feature = "android-cmfa"))]
    pub fn flush_cache_with_default_resolver(current: Option<&Self>) {
        if let Some(resolver) = current {
            resolver.flush_cache();
            resolver.reset_connections();
        } else if let Some(cache) = SYSTEM_RESPONSE_CACHE.get() {
            cache.clear();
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

    /// Chooses one bootstrap address, preferring IPv4 when both families are available.
    pub async fn bootstrap_addr(&self, host: &str, port: u16) -> Result<SocketAddr, DnsError> {
        let addrs = self.bootstrap_addrs(host, port).await?;
        let is_ipv4 = |addr: &SocketAddr| addr.ip().to_canonical().is_ipv4();
        let has_ipv4 = addrs.iter().any(is_ipv4);
        addrs
            .into_iter()
            .filter(|addr| !has_ipv4 || is_ipv4(addr))
            .choose(&mut rand::rng())
            .ok_or_else(|| DnsError::NoAddresses(format!("no bootstrap addresses for {host}")))
    }

    /// Returns all bootstrap addresses for a DNS server.
    pub async fn bootstrap_addrs(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, DnsError> {
        resolve_bootstrap_addrs(host, port, &self.upstream_options()).await
    }

    fn outbound_resolvers(&self) -> impl Iterator<Item = &Self> {
        [self.direct(), self.proxy_server.as_deref()]
            .into_iter()
            .flatten()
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

    fn ipv6_enabled(&self) -> bool {
        self.ipv6.load(Ordering::Relaxed)
            && (!self.follow_global_ipv6 || self.bootstrap.ipv6.load(Ordering::Relaxed))
    }

    fn fake_ipv6_enabled(&self) -> bool {
        #[cfg(feature = "embed")]
        if !self.bootstrap.fake_ipv6.load(Ordering::Relaxed) {
            return false;
        }
        self.ipv6_enabled()
    }

    pub fn set_tcp_concurrent(&self, enabled: bool) {
        self.tcp_concurrent.store(enabled, Ordering::Relaxed);
        for resolver in self.outbound_resolvers() {
            resolver.set_tcp_concurrent(enabled);
        }
    }

    /// Resolves `host` to one or more IP addresses (`A`, and `AAAA` when `ipv6` is enabled).
    pub async fn resolve_ip(&self, host: &str) -> Result<ResolveResult, DnsError> {
        self.resolve_ip_inner(host, 0, true, None).await
    }

    /// Resolves the destination for IP rules, bypassing synthetic FakeIP allocation.
    pub async fn resolve_real_ip(&self, host: &str) -> Result<ResolveResult, DnsError> {
        self.resolve_ip_inner(host, 0, false, None).await
    }

    /// 使用代理服务器专用解析器，未配置时沿用主解析器并保留查询来源。
    pub async fn resolve_proxy_host(
        &self,
        host: &str,
        family: Option<IpFamily>,
    ) -> Result<ResolveResult, DnsError> {
        with_query_initiator(
            QueryInitiator::Proxy,
            self.proxy_server().resolve_ip_inner(host, 0, false, family),
        )
        .await
    }

    /// Resolves a single address family with the same host aliases and cache as normal dialing.
    pub async fn resolve_real_ip_family(
        &self,
        host: &str,
        family: IpFamily,
    ) -> Result<ResolveResult, DnsError> {
        self.resolve_ip_inner(host, 0, false, Some(family)).await
    }

    async fn resolve_ip_inner(
        &self,
        host: &str,
        depth: usize,
        allow_fakeip: bool,
        family: Option<IpFamily>,
    ) -> Result<ResolveResult, DnsError> {
        if depth > MAX_ALIAS_DEPTH {
            return Err(DnsError::ResolveFailed(format!(
                "hosts alias loop detected for {host}"
            )));
        }
        if family == Some(IpFamily::V6) && !self.ipv6_enabled() {
            return Err(DnsError::Ipv6Disabled);
        }

        let trimmed = host.trim().trim_end_matches('.');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            if family.is_some_and(|family| !family.matches(ip)) {
                return Err(DnsError::IpVersionMismatch);
            }
            return Ok(ResolveResult {
                ips: vec![ip],
                ttl: MAX_CACHE_TTL_SECS,
                from_fakeip: false,
                from_cache: false,
                scopes: Vec::new(),
            });
        }

        let lowered = trimmed.to_ascii_lowercase();

        // 1. Custom & system hosts lookup.
        if let Some(entries) = self.config.hosts.lookup(&lowered) {
            let mut ips = Vec::new();
            let mut scopes = Vec::new();
            let mut alias = None;
            for entry in entries {
                if let Some(ip) = entry
                    .ip()
                    .filter(|ip| family.is_none_or(|family| family.matches(*ip)))
                {
                    if let HostValue::ScopedIpv6(scope) = entry {
                        scopes.push((ips.len(), scope));
                    }
                    ips.push(ip.to_canonical());
                } else if let HostValue::Domain(target) = entry
                    && alias.is_none()
                {
                    alias = Some(target);
                }
            }
            if !ips.is_empty() {
                mahoro_common::conn_trace::record_with(|| {
                    mahoro_common::conn_trace::TraceStage::Hosts {
                        outcome: "override",
                        host: Some(lowered.clone()),
                        dst_ip: ips.first().map(ToString::to_string),
                    }
                });
                return Ok(ResolveResult {
                    ips,
                    ttl: 60,
                    from_fakeip: false,
                    from_cache: false,
                    scopes,
                });
            }
            if let Some(next_host) = alias {
                return Box::pin(self.resolve_ip_inner(
                    &next_host,
                    depth + 1,
                    allow_fakeip,
                    family,
                ))
                .await;
            }
        }

        // 2. FakeIP mode short-circuit.
        if allow_fakeip
            && self.config.mode == DnsMode::FakeIp
            && !self.config.fakeip_filter.should_skip(&lowered)
        {
            let mut ips = Vec::new();
            if let Some(pool4) = &self.config.fakeip_v4 {
                ips.push(Self::fakeip_address(pool4, &lowered).await?);
            }
            if self.fake_ipv6_enabled()
                && let Some(pool6) = self.fakeip_v6.get()
            {
                ips.push(Self::fakeip_address(pool6, &lowered).await?);
            }
            if !ips.is_empty() {
                return Ok(ResolveResult {
                    ips,
                    ttl: self.config.fakeip_ttl,
                    from_fakeip: true,
                    from_cache: false,
                    scopes: Vec::new(),
                });
            }
        }

        // 3. Real upstream resolution (A, and optionally AAAA).
        if let Some(family) = family {
            return self.query_record(&lowered, family.record_type()).await;
        }
        let a_res = self.query_record(&lowered, RecordType::A).await;
        if !self.ipv6_enabled() {
            return a_res;
        }

        let aaaa_res = self.query_record(&lowered, RecordType::AAAA).await;
        match (a_res, aaaa_res) {
            (Ok(mut v4), Ok(v6)) => {
                v4.ips.extend(v6.ips);
                v4.ttl = v4.ttl.min(v6.ttl);
                Ok(v4)
            }
            (Ok(v4), Err(_)) => Ok(v4),
            (Err(_), Ok(v6)) => Ok(v6),
            (Err(e), Err(_)) => Err(e),
        }
    }

    /// Queries a single DNS record type (`A` or `AAAA`) with TTL cache and policy routing.
    pub async fn query_record(
        &self,
        domain: &str,
        record_type: RecordType,
    ) -> Result<ResolveResult, DnsError> {
        let query = build_query_message(&domain.to_ascii_lowercase(), record_type)?;
        let (response, from_cache) = self.exchange_cached(&query).await?;
        let (ips, ttl) = extract_ips_and_ttl(&response, record_type);
        if ips.is_empty() {
            return Err(DnsError::NoAddresses(format!(
                "no {record_type} records for {domain}"
            )));
        }

        let clamped_ttl = ttl.clamp(MIN_CACHE_TTL_SECS, MAX_CACHE_TTL_SECS);
        Ok(ResolveResult {
            ips,
            ttl: clamped_ttl,
            from_fakeip: false,
            from_cache,
            scopes: Vec::new(),
        })
    }

    /// Fetches the ECH parameter of an HTTPS record without applying address overlays.
    pub async fn resolve_ech(&self, name: &str) -> Result<Vec<u8>, DnsError> {
        let query = build_query_message(&name.to_ascii_lowercase(), RecordType::HTTPS)?;
        let (response, _) = self.exchange_cached(&query).await?;
        response
            .answers
            .into_iter()
            .find_map(|record| {
                let RData::HTTPS(https) = record.data else {
                    return None;
                };
                https
                    .0
                    .svc_params
                    .into_iter()
                    .find_map(|(_, value)| match value {
                        SvcParamValue::EchConfigList(config) => Some(config.0),
                        _ => None,
                    })
            })
            .ok_or_else(|| {
                DnsError::ResolveFailed(format!("no ECH config found in DNS records for {name}"))
            })
    }

    pub(crate) fn start_service(
        &self,
        req: &Message,
    ) -> ControlFlow<Result<Message, DnsError>, ServiceQuery> {
        let state = Exchange {
            cached: false,
            trace_enabled: false,
            trace_upstream: None,
            #[cfg(feature = "embed")]
            trace: QueryTrace::begin(&self.bootstrap.observer, || QueryInitiator::App),
        };
        let result = match self.exchange_hosts_sync(req) {
            Ok(Continue(target)) => return Continue(ServiceQuery { state, target }),
            Ok(Break(response)) => Ok(response),
            Err(error) => Err(error),
        };
        #[cfg(feature = "embed")]
        if let Some(trace) = state.trace {
            trace.finish(req, result.as_ref(), false);
        }
        Break(result)
    }

    /// Decide simple UDP queries once. A miss goes straight to the service
    /// stage; aliases and oversized answers still need the full message.
    pub(crate) fn emit_udp_hosts(
        &self,
        domain: &str,
        qtype: RecordType,
        capacity: usize,
        mut emit: impl FnMut(IpAddr),
    ) -> Option<ControlFlow<(), ServiceQuery>> {
        #[cfg(feature = "embed")]
        if self.bootstrap.observer.snapshot().is_some() {
            return None;
        }
        if self.config.use_hosts {
            let mut answer = |hosts: &[HostValue]| {
                if hosts.len() > capacity || hosts.iter().any(|v| matches!(v, HostValue::Domain(_)))
                {
                    return None;
                }
                if let Some(ips) = self.host_addresses(domain, hosts, qtype) {
                    ips.for_each(&mut emit);
                }
                Some(Break(()))
            };
            if let Some(result) = self.config.hosts.with_configured(domain, &mut answer) {
                return result;
            }
            if let Some(hosts) = self.config.hosts.lookup_system(&lowercase(domain)) {
                return answer(&hosts);
            }
        }
        Some(Continue(ServiceQuery {
            state: Exchange::default(),
            target: ServiceTarget::Original(domain.to_owned()),
        }))
    }

    fn host_addresses<'a>(
        &self,
        domain: &str,
        hosts: &'a [HostValue],
        qtype: RecordType,
    ) -> Option<impl Iterator<Item = IpAddr> + use<'a>> {
        let mut ips = hosts
            .iter()
            .filter_map(HostValue::ip)
            .filter(move |ip| {
                matches!(
                    (qtype, ip),
                    (RecordType::A, IpAddr::V4(_)) | (RecordType::AAAA, IpAddr::V6(_))
                )
            })
            .peekable();
        ips.peek()?;
        self.remember_host(domain, ips.clone());
        Some(ips)
    }

    fn exchange_hosts_sync(
        &self,
        req: &Message,
    ) -> Result<ControlFlow<Message, ServiceTarget>, DnsError> {
        let Some(question) = req.queries.first() else {
            return Err(DnsError::Proto("empty DNS query".to_string()));
        };
        let name = question.name().to_utf8();
        let domain = name.trim_end_matches('.');
        let qtype = question.query_type();
        if self.config.use_hosts
            && question.query_class() == DNSClass::IN
            && matches!(qtype, RecordType::A | RecordType::AAAA | RecordType::CNAME)
            && let Some(hosts) = dns_hosts(&self.config.hosts, &lowercase(domain), qtype)?
        {
            if let Some(ips) = self.host_addresses(domain, &hosts, qtype) {
                let mut response = build_ip_response(req, question);
                for ip in ips {
                    add_ip_answer(&mut response, question, ip, HOSTS_TTL);
                }
                return Ok(Break(response));
            }
            if let Some(target) = hosts.into_iter().find_map(|host| match host {
                HostValue::Domain(target) => Some(target),
                _ => None,
            }) {
                return Ok(Continue(ServiceTarget::Alias(target)));
            }
            if matches!(qtype, RecordType::A | RecordType::AAAA) {
                return Ok(Break(build_ip_response(req, question)));
            }
        }
        Ok(Continue(ServiceTarget::Original(name)))
    }

    /// Serves a DNS query with the configured Hosts and FakeIP overlays.
    pub async fn exchange(&self, req: &Message) -> Result<Message, DnsError> {
        self.exchange_service(req, false).await
    }

    pub(crate) async fn exchange_service(
        &self,
        req: &Message,
        relay: bool,
    ) -> Result<Message, DnsError> {
        let deadline = relay.then(|| tokio::time::Instant::now() + DEFAULT_DNS_TIMEOUT);
        match self.start_service(req) {
            Break(result) => result,
            Continue(query) => self.finish_service(req, query, deadline).await,
        }
    }

    pub(crate) async fn finish_service(
        &self,
        req: &Message,
        query: ServiceQuery,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Message, DnsError> {
        let ServiceQuery { mut state, target } = query;
        let exchange = self.exchange_inner(req, target, &mut state);
        let result = if let Some(deadline) = deadline {
            tokio::time::timeout_at(deadline, exchange)
                .await
                .unwrap_or_else(|_| Err(DnsError::Io(io::ErrorKind::TimedOut.into())))
        } else {
            exchange.await
        };
        #[cfg(feature = "embed")]
        if let Some(trace) = state.trace {
            trace.finish(req, result.as_ref(), state.cached);
        }
        result
    }

    async fn exchange_inner(
        &self,
        req: &Message,
        target: ServiceTarget,
        state: &mut Exchange,
    ) -> Result<Message, DnsError> {
        let question = &req.queries[0];
        let name = match target {
            ServiceTarget::Original(name) => {
                return self.exchange_without_hosts(req, &name, state).await;
            }
            ServiceTarget::Alias(target) => {
                let target = target.trim_end_matches('.');
                if !target.contains('\\') {
                    // Configured host aliases preserve their DNS label bytes.
                    Name::from_labels(target.split('.').map(str::as_bytes))
                } else if target.is_ascii() {
                    Name::from_ascii(format!("{target}."))
                } else {
                    Name::from_utf8(format!("{target}."))
                }
                .map_err(|error| DnsError::InvalidDomain(error.to_string()))?
            }
        };
        let mut response = if question.query_type() == RecordType::CNAME {
            build_ip_response(req, question)
        } else {
            let mut aliased = req.clone();
            aliased.queries[0].set_name(name.clone());
            self.exchange_without_hosts(&aliased, &name.to_utf8(), state)
                .await?
        };
        response.queries.clone_from(&req.queries);
        response.answers.insert(
            0,
            Record::from_rdata(
                question.name().clone(),
                HOSTS_TTL,
                RData::CNAME(CNAME(name)),
            ),
        );
        Ok(response)
    }

    async fn exchange_without_hosts(
        &self,
        req: &Message,
        name: &str,
        state: &mut Exchange,
    ) -> Result<Message, DnsError> {
        let question = &req.queries[0];
        let domain = name.trim_end_matches('.');
        let qtype = question.query_type();
        if let Some(normalized) = (self.config.mode == DnsMode::FakeIp)
            .then(|| lowercase(domain))
            .filter(|domain| !self.config.fakeip_filter.should_skip(domain))
        {
            let pool = match qtype {
                RecordType::A => self.config.fakeip_v4.as_ref(),
                RecordType::AAAA if self.fake_ipv6_enabled() => self.fakeip_v6.get(),
                RecordType::AAAA | RecordType::HTTPS | RecordType::SVCB => {
                    return Ok(build_ip_response(req, question));
                }
                _ => return self.exchange_for_service(req, domain, state).await,
            };
            let ip = match pool {
                Some(pool) => Some(Self::fakeip_address(pool, &normalized).await?),
                None => None,
            };
            let mut response = build_ip_response(req, question);
            if let Some(ip) = ip {
                add_ip_answer(&mut response, question, ip, self.config.fakeip_ttl);
            }
            return Ok(response);
        }
        if qtype == RecordType::AAAA && !self.ipv6_enabled() {
            return Ok(build_ip_response(req, question));
        }
        self.exchange_for_service(req, domain, state).await
    }

    async fn exchange_for_service(
        &self,
        req: &Message,
        domain: &str,
        state: &mut Exchange,
    ) -> Result<Message, DnsError> {
        let mut response = self.exchange_cached_inner(req, domain, state).await?;
        let disable_mapping =
            self.config.mode == DnsMode::FakeIp && self.config.fakeip_disable_mapping;
        if !disable_mapping
            && let Some(q) = req.queries.first()
            && q.query_class() == DNSClass::IN
            && matches!(
                q.query_type(),
                RecordType::A | RecordType::AAAA | RecordType::CNAME
            )
        {
            let ips = response
                .answers
                .iter()
                .filter_map(|record| match record.data {
                    RData::A(addr) => Some(IpAddr::V4(addr.0)),
                    RData::AAAA(addr) => Some(IpAddr::V6(addr.0)),
                    _ => None,
                });
            self.remember_host(domain, ips.filter(|addr| upstream_mappable(*addr)));
        }
        response.metadata.recursion_desired = req.metadata.recursion_desired;
        response.metadata.authoritative = true;
        Ok(response)
    }

    async fn fakeip_address(pool: &Arc<FakeIpPool>, domain: &str) -> io::Result<IpAddr> {
        if pool.is_persistent() {
            let pool = pool.clone();
            let domain = domain.to_owned();
            return tokio::task::spawn_blocking(move || pool.lookup(&domain))
                .await
                .map_err(io::Error::other)?;
        }
        pool.lookup(domain)
    }

    /// Forwards a DNS control-plane query to the configured resolver, bypassing FakeIP.
    pub async fn exchange_upstream(&self, req: &Message) -> Result<Message, DnsError> {
        self.exchange_cached(req)
            .await
            .map(|(response, _)| response)
    }

    async fn exchange_cached(&self, req: &Message) -> Result<(Message, bool), DnsError> {
        let mut state = Exchange::default();
        let conn_trace_start = if mahoro_common::conn_trace::is_active() {
            state.trace_enabled = true;
            Some(std::time::Instant::now())
        } else {
            None
        };
        #[cfg(feature = "embed")]
        {
            state.trace = QueryTrace::begin(&self.bootstrap.observer, || {
                observation::INITIATOR
                    .try_with(|value| *value)
                    .unwrap_or(self.initiator)
            });
        }
        let question = req
            .queries
            .first()
            .ok_or_else(|| DnsError::Proto("empty DNS query".to_owned()))?;
        let name = question.name().to_utf8();
        let result = self
            .exchange_cached_inner(req, name.trim_end_matches('.'), &mut state)
            .await;
        if let Some(start) = conn_trace_start {
            let initiator = current_query_initiator(self.initiator).as_str();
            let qtype = trace_qtype_label(question.query_type());
            let duration_us = start.elapsed().as_micros() as u64;
            let host = name.trim_end_matches('.').to_owned();
            let (result_count, ips, error) = match &result {
                Ok(message) => {
                    let mut ips = Vec::new();
                    let mut count = 0usize;
                    for record in &message.answers {
                        let ip = match record.data {
                            RData::A(v4) => Some(IpAddr::V4(v4.0)),
                            RData::AAAA(v6) => Some(IpAddr::V6(v6.0)),
                            _ => None,
                        };
                        if let Some(ip) = ip {
                            count += 1;
                            if ips.len() < mahoro_common::conn_trace::MAX_DNS_TRACE_IPS {
                                ips.push(ip.to_canonical().to_string());
                            }
                        }
                    }
                    (count, ips, None)
                }
                Err(err) => (0, Vec::new(), Some(sanitized_dns_error(err).to_owned())),
            };
            let upstream = state.trace_upstream.take();
            let cached = state.cached;
            mahoro_common::conn_trace::record_with(|| {
                mahoro_common::conn_trace::TraceStage::DnsLookup {
                    initiator,
                    host,
                    qtype,
                    cached,
                    upstream,
                    result_count,
                    ips,
                    duration_us,
                    error,
                }
            });
        }
        #[cfg(feature = "embed")]
        if let Some(trace) = state.trace {
            trace.finish(req, result.as_ref(), state.cached);
        }
        result.map(|message| (message, state.cached))
    }

    async fn exchange_cached_inner(
        &self,
        req: &Message,
        domain: &str,
        state: &mut Exchange,
    ) -> Result<Message, DnsError> {
        let question = &req.queries[0];
        let policy = self.config.policy.servers_for(question.name(), domain);
        let fallback = &self.config.fallback;
        let may_fallback = policy.is_none()
            && !fallback.nameservers.is_empty()
            && question.query_class() == DNSClass::IN
            && matches!(
                question.query_type(),
                RecordType::A | RecordType::AAAA | RecordType::CNAME
            );
        let fallback_only = may_fallback && fallback.matches_domain(domain);
        let upstream = self.primary();
        let servers = if let Some(policy) = policy {
            policy
        } else if fallback_only {
            fallback.nameservers.as_slice()
        } else {
            upstream.servers.as_ref()
        };
        let compare_fallback = may_fallback && !fallback_only;
        if !compare_fallback && let Some(answer) = synthetic_response(servers, req) {
            if state.trace_enabled {
                state.trace_upstream = sanitized_answer_source(answer.source, servers, &[]);
            }
            #[cfg(feature = "embed")]
            if let Some(trace) = &mut state.trace {
                trace.answered(answer.source, servers, &[]);
            }
            return Ok(answer.message);
        }
        let prepare = || {
            let list = if let Some(policy) = policy {
                Upstreams::Configured(policy.into())
            } else if fallback_only {
                Upstreams::Fallback(fallback.clone())
            } else {
                Upstreams::Configured(upstream.servers.clone())
            };
            let race = Arc::new(UpstreamRace {
                servers: list,
                wire: req.to_bytes().map_err(|error| error.to_string()),
                options: self.upstream_options(),
            });
            let comparison = compare_fallback.then(|| {
                Arc::new(Comparison {
                    filter: fallback.clone(),
                    primary: synthetic_response(servers, req).map(Box::new),
                    secondary: synthetic_response(&fallback.nameservers, req).map(Box::new),
                })
            });
            move || race.clone().run(comparison.clone())
        };
        let (answer, cached) = if req.signature.is_some() {
            (prepare()().await?, false)
        } else {
            upstream.cache.exchange_answer(question, prepare).await?
        };
        state.cached = cached;
        if state.trace_enabled {
            state.trace_upstream =
                sanitized_answer_source(answer.source, servers, &fallback.nameservers);
        }
        #[cfg(feature = "embed")]
        if let Some(trace) = &mut state.trace {
            trace.answered(answer.source, servers, &fallback.nameservers);
        }
        let mut response = answer.message;
        response.metadata.id = req.metadata.id;
        response.queries.clone_from(&req.queries);
        Ok(response)
    }

    /// Reverse-looks up a FakeIP address in either the IPv4 or IPv6 pool.
    #[must_use]
    pub fn lookup_fakeip_host(&self, ip: IpAddr) -> Option<String> {
        self.fakeip_pool(ip)?.look_back(ip)
    }

    /// Returns `true` if `ip` belongs to the configured FakeIP v4 or v6 pool.
    #[must_use]
    pub fn is_fakeip(&self, ip: IpAddr) -> bool {
        self.fakeip_pool(ip).is_some_and(|pool| pool.contains(ip))
    }

    #[must_use]
    pub fn is_unleased_fakeip(&self, ip: IpAddr) -> bool {
        self.fakeip_pool(ip)
            .is_some_and(|pool| pool.contains(ip) && !pool.exist(ip))
    }

    fn fakeip_pool(&self, ip: IpAddr) -> Option<&FakeIpPool> {
        match ip {
            IpAddr::V4(_) => self.config.fakeip_v4.as_deref(),
            IpAddr::V6(_) => self.fakeip_v6.get().map(Arc::as_ref),
        }
    }

    /// Invalidates all answers, including the addresses used to dial upstreams.
    pub fn flush_cache(&self) {
        self.flush_answer_caches();
        self.bootstrap.cache.clear();
    }

    /// Mirrors Mihomo's controller flush: keep the independent bootstrap
    /// resolver warm while clearing client, proxy, direct and system answers.
    pub fn flush_answer_caches(&self) {
        let primary = self.primary();
        primary.cache.clear();
        for resolver in self.outbound_resolvers() {
            resolver.primary().cache.clear();
        }
        if let Some(cache) = SYSTEM_RESPONSE_CACHE.get()
            && !Arc::ptr_eq(cache, &primary.cache)
        {
            cache.clear();
        }
    }

    /// Clears all FakeIP leases (`POST /cache/fakeip/flush`).
    pub fn flush_fakeip(&self) -> io::Result<()> {
        let v4 = self
            .config
            .fakeip_v4
            .as_ref()
            .map_or(Ok(()), |pool| pool.flush());
        let v6 = self.fakeip_v6.get().map_or(Ok(()), |pool| pool.flush());
        v4.and(v6)
    }

    /// Retains learned addresses and FakeIP leases when the DNS configuration is replaced.
    pub fn inherit_address_mappings(&self, previous: &Self) {
        for (current, old) in [
            (
                self.config.fakeip_v4.as_ref(),
                previous.config.fakeip_v4.as_ref(),
            ),
            (self.fakeip_v6.get(), previous.fakeip_v6.get()),
        ] {
            if let (Some(current), Some(old)) = (current, old) {
                current.inherit_leases(old);
            }
        }
        if let (Some(mapping), Some(previous)) = (&self.reverse_mapping, &previous.reverse_mapping)
        {
            let snapshot = previous.lock().expect("DNS mapping lock").clone();
            *mapping.lock().expect("DNS mapping lock") = snapshot;
        }
    }

    fn remember_host(&self, domain: &str, ips: impl Iterator<Item = IpAddr>) {
        if let Some(mapping) = &self.reverse_mapping {
            let mut mapping = mapping.lock().expect("DNS mapping lock");
            for ip in ips {
                let name = mapping.get_or_insert_mut(ip.to_canonical(), String::new);
                if name != domain {
                    *name = domain.to_owned();
                }
            }
        }
    }

    /// Finds the last domain learned for an IP, preferring FakeIP leases over raw answers.
    #[must_use]
    pub fn mapped_host(&self, ip: IpAddr) -> Option<String> {
        let ip = ip.to_canonical();
        self.lookup_fakeip_host(ip).or_else(|| {
            self.reverse_mapping
                .as_ref()?
                .lock()
                .expect("DNS mapping lock")
                .get(&ip)
                .cloned()
        })
    }

    /// Chooses one literal Hosts address, or returns the alias when no literal is registered.
    #[must_use]
    pub fn host_override(&self, host: &str) -> Option<HostValue> {
        dns_hosts(
            &self.config.hosts,
            &host.trim_end_matches('.').to_ascii_lowercase(),
            RecordType::A,
        )
        .ok()
        .flatten()?
        .into_iter()
        .choose(&mut rand::rng())
    }

    /// Looks up the configured alias before the destination is matched against domain rules.
    #[must_use]
    pub fn host_alias(&self, host: &str) -> Option<String> {
        self.config.hosts.configured_alias_owned(host)
    }

    /// Atomically replaces the dynamic host override overlay (e.g. from imported MITM modules).
    pub fn set_module_hosts(&self, entries: impl IntoIterator<Item = (String, Vec<HostValue>)>) {
        self.config.hosts.set_overlay(entries);
    }

    /// Returns the active persistent allocation range for IPv4 and IPv6, respectively.
    #[must_use]
    pub fn persistent_fakeip_ranges(&self) -> [Option<Range<IpAddr>>; 2] {
        [self.config.fakeip_v4.as_ref(), self.fakeip_v6.get()].map(|pool| {
            pool.filter(|pool| pool.is_persistent())
                .map(|pool| pool.allocation_range())
        })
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

/// The configured upstream list and the original wire query are shared by
/// concurrent resolver tasks and the optional single background retry.
struct UpstreamRace {
    servers: Upstreams,
    wire: Result<Vec<u8>, String>,
    options: UpstreamOptions,
}

#[derive(Clone)]
enum Upstreams {
    Configured(Arc<[NameServer]>),
    Fallback(Arc<DnsFallback>),
    Bootstrap,
}

struct Comparison {
    filter: Arc<DnsFallback>,
    primary: Option<Box<WireAnswer>>,
    secondary: Option<Box<WireAnswer>>,
}

impl UpstreamRace {
    async fn run(
        self: Arc<Self>,
        comparison: Option<Arc<Comparison>>,
    ) -> Result<WireAnswer, DnsError> {
        match comparison {
            Some(pair) => {
                choose_fallback(
                    &pair.filter,
                    self.query(&self.servers, pair.primary.as_deref()),
                    self.query(
                        &Upstreams::Fallback(pair.filter.clone()),
                        pair.secondary.as_deref(),
                    ),
                )
                .await
            }
            None => self.query(&self.servers, None).await,
        }
    }

    async fn query(
        self: &Arc<Self>,
        servers: &Upstreams,
        synthetic: Option<&WireAnswer>,
    ) -> Result<WireAnswer, DnsError> {
        if let Some(response) = synthetic {
            return Ok(response.clone());
        }
        if let Err(error) = &self.wire {
            return Err(DnsError::Proto(error.clone()));
        }
        let mut set = Picker::with_timeout(self.options.timeout);
        for (index, server) in servers.list(&self.options).iter().enumerate() {
            let addr = if self.options.bootstrap_query {
                let addr = server.socket_addr();
                if addr.is_none() && server.protocol != NameServerProtocol::System {
                    continue;
                }
                addr
            } else {
                None
            };
            let race = self.clone();
            let servers = servers.clone();
            set.spawn(async move {
                let server = &servers.list(&race.options)[index];
                let wire = race.wire.as_ref().expect("encoded upstream query");
                let answer =
                    exchange_with_options(server, index, wire, &race.options, addr).await?;
                acceptable_upstream_answer(answer)
            });
        }
        first_upstream_answer(set).await
    }
}

impl Upstreams {
    fn list<'a>(&'a self, options: &'a UpstreamOptions) -> &'a [NameServer] {
        match self {
            Self::Configured(servers) => servers,
            Self::Fallback(filter) => &filter.nameservers,
            Self::Bootstrap => &options.bootstrap.servers,
        }
    }
}

fn acceptable_upstream_answer(answer: WireAnswer) -> Result<WireAnswer, DnsError> {
    match answer.message.metadata.response_code {
        ResponseCode::ServFail => Err(DnsError::UpstreamFailure("SERVFAIL")),
        ResponseCode::Refused => Err(DnsError::UpstreamFailure("REFUSED")),
        _ => Ok(answer),
    }
}

async fn first_upstream_answer(set: Picker<WireAnswer, DnsError>) -> Result<WireAnswer, DnsError> {
    set.wait(
        |error| DnsError::ResolveFailed(error.to_string()),
        || DnsError::ResolveFailed("context deadline exceeded".into()),
    )
    .await
    .map_err(|error| match error {
        Some(error @ DnsError::ProxyDnsFailed(_)) => error,
        error => DnsError::AllUpstreamsFailed(error.map(Box::new)),
    })
}

async fn choose_fallback(
    filter: &DnsFallback,
    primary: impl Future<Output = Result<WireAnswer, DnsError>>,
    secondary: impl Future<Output = Result<WireAnswer, DnsError>>,
) -> Result<WireAnswer, DnsError> {
    tokio::pin!(primary, secondary);
    let mut backup = None;
    let answer = if filter.lazy {
        primary.await
    } else {
        tokio::select! {
            biased;
            result = &mut secondary => {
                backup = Some(result);
                primary.await
            }
            result = &mut primary => result,
        }
    };
    match answer {
        Ok(answer) if filter.accepts(&answer.message) => Ok(answer),
        _ => {
            let result = match backup {
                Some(result) => result,
                None => secondary.await,
            };
            result.map(|mut answer| {
                if let AnswerSource::Primary(index) = answer.source {
                    answer.source = AnswerSource::Fallback(index);
                }
                answer
            })
        }
    }
}

fn synthetic_response(servers: &[NameServer], req: &Message) -> Option<WireAnswer> {
    servers
        .iter()
        .enumerate()
        .find_map(|(index, server)| match server.protocol {
            NameServerProtocol::Rcode(code)
                if server.disabled_types.is_empty() && server.ecs.is_none() =>
            {
                Some(WireAnswer::new(rcode_response(req.clone(), code), index))
            }
            _ => None,
        })
}

fn rcode_response(mut response: Message, code: ResponseCode) -> Message {
    response.metadata.message_type = MessageType::Response;
    response.metadata.response_code = code;
    response
}

async fn exchange_with_options(
    server: &NameServer,
    index: usize,
    query: &[u8],
    options: &UpstreamOptions,
    bootstrap_addr: Option<SocketAddr>,
) -> Result<WireAnswer, DnsError> {
    let exchange = async |query: &[u8]| {
        let timeout = options.timeout;
        let message = match server.protocol {
            NameServerProtocol::System => {
                let servers = options.system_dns.servers().await?;
                return exchange_udp_addresses(&servers, query, timeout, options, None).await;
            }
            NameServerProtocol::Dhcp => {
                let discover_and_query = async {
                    let servers = options.bootstrap.dhcp.servers(&server.host).await?;
                    exchange_udp_addresses(&servers, query, timeout, options, Some(&server.host))
                        .await
                };
                return tokio::time::timeout(timeout, discover_and_query)
                    .await
                    .map_err(|_| DnsError::ResolveFailed("DHCP DNS query timed out".into()))?;
            }
            _ if options.bootstrap_query => {
                exchange_upstream_at(server, query, options, bootstrap_addr.as_slice()).await?
            }
            _ => exchange_upstream(server, query, options).await?,
        };
        Ok(WireAnswer::new(message, index))
    };
    let disabled = &server.disabled_types;
    if disabled.is_empty() && server.ecs.is_none() {
        return exchange(query).await;
    }

    let mut request =
        Message::from_bytes(query).map_err(|error| DnsError::Proto(error.to_string()))?;
    if let Some(question) = request.queries.first()
        && request
            .queries
            .iter()
            .any(|q| disabled.contains(&q.query_type()))
    {
        let mut response = build_ip_response(&request, question);
        response.metadata.checking_disabled = request.metadata.checking_disabled;
        return Ok(WireAnswer::new(response, index));
    }

    let modified;
    let query = if let Some(ecs) = server.ecs
        && ecs.apply(&mut request)
    {
        modified = request
            .to_bytes()
            .map_err(|error| DnsError::Proto(error.to_string()))?;
        modified.as_slice()
    } else {
        query
    };

    let mut answer = match server.protocol {
        NameServerProtocol::Rcode(code) => WireAnswer::new(rcode_response(request, code), index),
        _ => exchange(query).await?,
    };
    let response = &mut answer.message;
    for section in [
        &mut response.answers,
        &mut response.authorities,
        &mut response.additionals,
    ] {
        section.retain(|record| !disabled.contains(&record.record_type()));
    }
    if disabled.contains(&RecordType::OPT) {
        response.edns = None;
    }
    if disabled.contains(&RecordType::TSIG) {
        response.signature = None;
    }
    Ok(answer)
}

fn upstream_mappable(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(ip) => !ip.is_link_local() && !ip.is_broadcast(),
            IpAddr::V6(ip) => !ip.is_unicast_link_local(),
        }
}

fn dns_hosts(
    table: &HostsTable,
    host: &str,
    qtype: RecordType,
) -> Result<Option<Vec<HostValue>>, DnsError> {
    let Some(mut hosts) = table.lookup(host) else {
        return Ok(None);
    };
    if qtype != RecordType::CNAME {
        for _ in 0..MAX_ALIAS_DEPTH {
            let [HostValue::Domain(target)] = hosts.as_slice() else {
                return Ok(Some(hosts));
            };
            let Some(next) = table.lookup_configured(target) else {
                return Ok(Some(hosts));
            };
            hosts = next;
        }
        return Err(DnsError::ResolveFailed("DNS hosts alias loop".to_owned()));
    }
    Ok(Some(hosts))
}

fn literal_endpoint(host: &str, port: u16) -> Option<SocketAddr> {
    host.parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip.to_canonical(), port))
        .or_else(|| scoped_socket_address(host, port))
}

/// 在 Tunnel 就绪前或引导上游重定向时解析域名，不回到待解析的上游。
pub async fn lookup_system_host(host: &str, port: u16, ipv6: bool) -> io::Result<Vec<SocketAddr>> {
    #[cfg(feature = "embed")]
    if cfg!(target_env = "ohos")
        || request::scoped()
        || crate::system_dns_provider().is_some()
        || mahoro_net::dialer::underlay_hooks_active()
    {
        // getaddrinfo 自行创建的 socket 不经过 VPN 保护器。只向物理网络上的数字地址发包。
        static RESOLVER: std::sync::LazyLock<DnsResolver> = std::sync::LazyLock::new(|| {
            DnsResolver::new_system_default(ResolverConfig {
                ipv6: true,
                ..Default::default()
            })
        });
        let result = if ipv6 {
            RESOLVER.resolve_real_ip(host).await
        } else {
            RESOLVER.resolve_real_ip_family(host, IpFamily::V4).await
        }
        .map_err(io::Error::other)?;
        return Ok(result.socket_addrs(port).collect());
    }
    Ok(tokio::net::lookup_host((host, port))
        .await?
        .filter(|address| ipv6 || address.is_ipv4())
        .collect())
}

pub(crate) fn scoped_request() -> bool {
    #[cfg(feature = "embed")]
    return request::scoped();
    #[cfg(not(feature = "embed"))]
    false
}

async fn resolve_bootstrap_addrs(
    host: &str,
    port: u16,
    options: &UpstreamOptions,
) -> Result<Vec<SocketAddr>, DnsError> {
    if let Some(addr) = literal_endpoint(host, port) {
        return Ok(vec![addr]);
    }

    let ipv6 = options.bootstrap.ipv6.load(Ordering::Relaxed);
    let mut static_addrs: Vec<_> = dns_hosts(&options.hosts, host, RecordType::A)?
        .into_iter()
        .flatten()
        .filter_map(|entry| match entry {
            HostValue::Ip(ip) if ipv6 || ip.is_ipv4() => Some(SocketAddr::new(ip, port)),
            HostValue::ScopedIpv6(scope) if ipv6 => {
                Some(scoped_ipv6_socket(scope.address, &scope.zone, port))
            }
            _ => None,
        })
        .collect();
    if !static_addrs.is_empty() {
        static_addrs.sort_by_key(SocketAddr::is_ipv6);
        return Ok(static_addrs);
    }

    if options.bootstrap_query || options.bootstrap.servers.is_empty() {
        return Ok(lookup_system_host(host, port, !options.bootstrap_query || ipv6).await?);
    }

    // Start the AAAA lookup alongside A and give it a bounded window to finish after A.
    let mut ipv4 = bootstrap_lookup(host, RecordType::A, options);
    let (ipv4, ipv6) = if !ipv6 {
        (ipv4.await, None)
    } else if scoped_request() {
        // 引导查询也由当前请求轮询，不能在取消或等待超时后继续解析。
        let mut ipv6 = bootstrap_lookup(host, RecordType::AAAA, options);
        tokio::select! {
            v6 = &mut ipv6 => (ipv4.await, v6.ok()),
            v4 = &mut ipv4 => {
                let v6 = tokio::time::timeout(BOOTSTRAP_IPV6_WAIT, ipv6).await;
                (v4, v6.ok().and_then(Result::ok))
            }
        }
    } else {
        let host = host.to_owned();
        let options = options.clone();
        let lookup =
            tokio::spawn(async move { bootstrap_lookup(&host, RecordType::AAAA, &options).await });
        let v4 = ipv4.await;
        let v6 = tokio::time::timeout(BOOTSTRAP_IPV6_WAIT, lookup).await;
        (v4, v6.ok().and_then(Result::ok).and_then(Result::ok))
    };
    let ips = if let Some(ipv6) = ipv6 {
        let mut ips = ipv4.unwrap_or_default();
        ips.extend(ipv6);
        ips
    } else {
        ipv4?
    };
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

#[inline(never)]
fn bootstrap_lookup<'a>(
    host: &'a str,
    record_type: RecordType,
    options: &'a UpstreamOptions,
) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, DnsError>> + Send + 'a>> {
    Box::pin(async move { bootstrap_lookup_inner(host, record_type, options).await })
}

async fn bootstrap_lookup_inner(
    host: &str,
    record_type: RecordType,
    options: &UpstreamOptions,
) -> Result<Vec<IpAddr>, DnsError> {
    let request = build_query_message(host, record_type)?;
    let query = &request.queries[0];
    #[cfg(feature = "embed")]
    let trace = QueryTrace::begin(&options.bootstrap.observer, || QueryInitiator::Other);
    let result = options
        .bootstrap
        .cache
        .exchange_answer(query, || {
            let mut options = options.clone();
            options.bootstrap_query = true;
            let race = Arc::new(UpstreamRace {
                servers: Upstreams::Bootstrap,
                wire: request.to_bytes().map_err(|error| error.to_string()),
                options,
            });
            move || race.clone().run(None)
        })
        .await;
    #[cfg(feature = "embed")]
    if let Some(mut trace) = trace {
        match &result {
            Ok((answer, cached)) => {
                trace.answered(answer.source, &options.bootstrap.servers, &[]);
                trace.finish(&request, Ok(&answer.message), *cached);
            }
            Err(error) => trace.finish(&request, Err(error), false),
        }
    }
    let (answer, _) = result?;
    let (ips, _) = extract_ips_and_ttl(&answer.message, record_type);
    if ips.is_empty() {
        return Err(DnsError::ResolveFailed(format!(
            "no bootstrap {record_type} address for {host}"
        )));
    }
    Ok(ips)
}

#[derive(Debug)]
struct BootstrapResolver {
    #[cfg(feature = "embed")]
    observer: Arc<mahoro_common::observer::ObserverSlot<QueryObserver>>,
    #[cfg(feature = "embed")]
    fake_ipv6: AtomicBool,
    servers: Vec<NameServer>,
    ipv6: Arc<AtomicBool>,
    prefer_h3: bool,
    dial_options: Arc<RwLock<DialOptions>>,
    cache: Arc<WireCache>,
    dhcp: DhcpPool,
    doq: DoqPool,
    dot: DotPool,
    doh3: Doh3Pool,
    doh_tcp: DohTcpPool,
    doh_plain: DohPlainPool,
}

#[derive(Clone)]
struct UpstreamOptions {
    bootstrap_query: bool,
    timeout: Duration,
    dialer: Dialer,
    tls: TlsClientOptions,
    bootstrap: Arc<BootstrapResolver>,
    hosts: Arc<HostsTable>,
    router: Option<Arc<dyn UpstreamRouter>>,
    host_router: Option<Arc<dyn UpstreamRouter>>,
    system_dns: Arc<SystemDns>,
}

struct UpstreamDial<'a> {
    addrs: &'a [SocketAddr],
    host: &'a str,
    port: u16,
    dialer: &'a Dialer,
    route: Option<(&'a dyn UpstreamRouter, &'a str)>,
}

impl UpstreamDial<'_> {
    async fn connect(&self) -> Result<Box<dyn DnsStream>, DnsError> {
        if let Some((router, name)) = self.route {
            return router
                .connect(
                    name,
                    self.host,
                    self.port,
                    self.addrs.first().map(SocketAddr::ip),
                )
                .await
                .map_err(|error| DnsError::ResolveFailed(error.to_string()));
        }
        let socket = self
            .dialer
            .dial_tcp_dual_stack(self.addrs, None)
            .await
            .map_err(|error| DnsError::ResolveFailed(error.to_string()))?;
        Ok(Box::new(socket))
    }

    fn resolved_addr(&self) -> Result<SocketAddr, DnsError> {
        self.addrs.first().copied().ok_or_else(|| {
            DnsError::ResolveFailed(format!("unresolved DNS endpoint {}", self.label()))
        })
    }

    fn label(&self) -> String {
        self.addrs.first().map_or_else(
            || format!("{}:{}", self.host, self.port),
            ToString::to_string,
        )
    }
}

async fn exchange_upstream(
    server: &NameServer,
    query: &[u8],
    options: &UpstreamOptions,
) -> Result<Message, DnsError> {
    if let Some(endpoint) = &server.invalid_endpoint {
        return Err(DnsError::InvalidNameServer(endpoint.to_string()));
    }
    if matches!(
        server.protocol,
        NameServerProtocol::Udp | NameServerProtocol::Tcp
    ) && let Some(addr) = server.socket_addr()
    {
        if server.tag.is_none() && !options.bootstrap.ipv6.load(Ordering::Relaxed) && addr.is_ipv6()
        {
            return Err(DnsError::IpVersionMismatch);
        }
        let addrs = [addr];
        let upstream = UpstreamDial {
            addrs: &addrs,
            host: &server.host,
            port: server.port,
            dialer: &options.dialer,
            route: options.router.as_deref().zip(server.tag.as_deref()),
        };
        return match server.protocol {
            NameServerProtocol::Udp => exchange_udp(&upstream, query, options.timeout).await,
            NameServerProtocol::Tcp => exchange_tcp(&upstream, query, options.timeout).await,
            _ => unreachable!(),
        };
    }
    exchange_upstream_boxed(server, query, options).await
}

#[inline(never)]
fn exchange_upstream_boxed<'a>(
    server: &'a NameServer,
    query: &'a [u8],
    options: &'a UpstreamOptions,
) -> Pin<Box<dyn Future<Output = Result<Message, DnsError>> + Send + 'a>> {
    Box::pin(async move {
        if matches!(
            server.protocol,
            NameServerProtocol::EasyTier | NameServerProtocol::Tailscale
        ) {
            return exchange_upstream_at(server, query, options, &[]).await;
        }
        if matches!(
            server.protocol,
            NameServerProtocol::Quic | NameServerProtocol::Http3
        ) {
            return exchange_quic_dns(server, query, options, || async {
                resolve_bootstrap_addrs(&server.host, server.port, options)
                    .await?
                    .into_iter()
                    .next()
                    .ok_or_else(|| {
                        DnsError::ResolveFailed(format!(
                            "no bootstrap addresses for {}",
                            server.host
                        ))
                    })
            })
            .await;
        }

        let route = options.router.as_deref().zip(server.tag.as_deref());
        let defer_hostname = route.is_some_and(|(_, route)| route != RESPECT_RULES_TAG)
            && matches!(
                server.protocol,
                NameServerProtocol::Tcp | NameServerProtocol::Http | NameServerProtocol::Https
            )
            && !(server.protocol == NameServerProtocol::Https && options.bootstrap.prefer_h3);
        if defer_hostname || server.protocol == NameServerProtocol::Tls {
            return exchange_upstream_at(server, query, options, server.socket_addr().as_slice())
                .await;
        }
        let addrs = resolve_bootstrap_addrs(&server.host, server.port, options).await?;
        exchange_upstream_at(server, query, options, &addrs).await
    })
}

async fn exchange_upstream_at(
    server: &NameServer,
    query: &[u8],
    options: &UpstreamOptions,
    addrs: &[SocketAddr],
) -> Result<Message, DnsError> {
    let timeout = options.timeout;
    if matches!(
        server.protocol,
        NameServerProtocol::EasyTier | NameServerProtocol::Tailscale
    ) {
        let is_tailscale = server.protocol == NameServerProtocol::Tailscale;
        let overlay = if is_tailscale {
            "Tailscale"
        } else {
            "EasyTier"
        };
        let unavailable = || format!("proxy {:?} does not provide {overlay} DNS", server.host);
        let router = options
            .host_router
            .as_ref()
            .ok_or_else(|| DnsError::ProxyDnsFailed(unavailable()))?;
        let request =
            Message::from_bytes(query).map_err(|error| DnsError::Proto(error.to_string()))?;
        let exchange = if is_tailscale {
            router.exchange_tailscale(&server.host, &request)
        } else {
            router.exchange_easytier(&server.host, &request)
        };
        return tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| DnsError::ProxyDnsFailed("context deadline exceeded".into()))?
            .map_err(|error| DnsError::ProxyDnsFailed(error.to_string()));
    }

    if server.tag.is_none()
        && !options.bootstrap.ipv6.load(Ordering::Relaxed)
        && addrs.first().is_some_and(SocketAddr::is_ipv6)
    {
        return Err(DnsError::IpVersionMismatch);
    }
    let upstream = UpstreamDial {
        addrs,
        host: &server.host,
        port: server.port,
        dialer: &options.dialer,
        route: options.router.as_deref().zip(server.tag.as_deref()),
    };

    match server.protocol {
        NameServerProtocol::Udp => exchange_udp(&upstream, query, timeout).await,
        NameServerProtocol::Tcp => exchange_tcp(&upstream, query, timeout).await,
        NameServerProtocol::Tls => {
            options
                .bootstrap
                .dot
                .exchange(
                    tls_upstream(server),
                    &options.tls,
                    timeout,
                    !server.disable_tls_reuse,
                    query,
                    || connect_dot(&upstream, options),
                )
                .await
        }
        NameServerProtocol::Http => exchange_doh(server, &upstream, options, query).await,
        NameServerProtocol::Https => {
            if options.bootstrap.prefer_h3 {
                return exchange_preferred_doh(server, &upstream, options, query).await;
            }
            exchange_doh(server, &upstream, options, query).await
        }
        NameServerProtocol::Quic | NameServerProtocol::Http3 => {
            exchange_quic_dns(server, query, options, || {
                std::future::ready(upstream.resolved_addr())
            })
            .await
        }
        other => Err(DnsError::ResolveFailed(format!(
            "DNS protocol {other:?} is not supported"
        ))),
    }
}

async fn connect_dot(
    upstream: &UpstreamDial<'_>,
    options: &UpstreamOptions,
) -> Result<Box<dyn DnsStream>, DnsError> {
    if !upstream.addrs.is_empty()
        || upstream
            .route
            .is_some_and(|(_, route)| route != RESPECT_RULES_TAG)
    {
        return upstream.connect().await;
    }
    let addrs = resolve_stream_upstream(upstream.host, upstream.port, options).await?;
    UpstreamDial {
        addrs: &addrs,
        ..*upstream
    }
    .connect()
    .await
}

async fn exchange_quic_dns<F>(
    server: &NameServer,
    query: &[u8],
    options: &UpstreamOptions,
    resolve: impl Fn() -> F + Sync,
) -> Result<Message, DnsError>
where
    F: Future<Output = Result<SocketAddr, DnsError>> + Send,
{
    let target = tls_upstream(server);
    let open = || async { open_quic_dns(server, options, resolve().await?).await };
    if server.protocol == NameServerProtocol::Http3 {
        let request = doh_request(server, query)?;
        return options
            .bootstrap
            .doh3
            .client(target, &options.tls, false)?
            .exchange(options.timeout, request, open)
            .await;
    }
    options
        .bootstrap
        .doq
        .exchange(target, &options.tls, options.timeout, query, open)
        .await
}

fn tls_upstream(server: &NameServer) -> TlsUpstream {
    TlsUpstream {
        host: server.host.clone(),
        port: server.port,
        security: server.quic_security.clone(),
        route: server.tag.clone(),
    }
}

fn doh_request(server: &NameServer, query: &[u8]) -> Result<DohRequest, DnsError> {
    let scheme = if server.protocol == NameServerProtocol::Http {
        "http"
    } else {
        "https"
    };
    let path = server
        .path
        .as_deref()
        .filter(|path| !path.is_empty())
        .unwrap_or("/");
    DohRequest::new(
        &tls_upstream(server),
        scheme,
        path,
        query,
        server.http_authorization.clone(),
    )
}

async fn open_quic_dns(
    server: &NameServer,
    options: &UpstreamOptions,
    addr: SocketAddr,
) -> Result<(crate::quic_socket::Endpoint, SocketAddr), DnsError> {
    if addr.ip().to_canonical().is_ipv6() && !options.bootstrap.ipv6.load(Ordering::Relaxed) {
        return Err(DnsError::ResolveFailed(
            "QUIC DNS upstream requires IPv6".into(),
        ));
    }
    if let Some(route) = &server.tag {
        let router = options.router.as_ref().ok_or_else(|| {
            DnsError::ResolveFailed(format!("QUIC DNS route {route} has no router"))
        })?;
        let socket = router.connect_datagram(route, &server.host, addr).await?;
        let peer = socket.peer();
        return Ok((routed_endpoint(socket)?, peer));
    }
    Ok((direct_endpoint(&options.dialer, addr)?, addr))
}

async fn exchange_preferred_doh(
    server: &NameServer,
    upstream: &UpstreamDial<'_>,
    options: &UpstreamOptions,
    query: &[u8],
) -> Result<Message, DnsError> {
    let addr = upstream.resolved_addr()?;
    let timeout = options.timeout;
    let client = options
        .bootstrap
        .doh3
        .client(tls_upstream(server), &options.tls, true)?;
    let open = || open_quic_dns(server, options, addr);
    let exchange = async {
        let probe = probe_doh_tls(upstream, &options.tls, &server.quic_security);
        let request = doh_request(server, query)?;
        if client.prefer_http3(request.authority(), &open, probe).await {
            client.exchange(timeout, request, open).await
        } else {
            exchange_doh(server, upstream, options, query).await
        }
    };
    let response = tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| DnsError::ResolveFailed("DoH query timed out".into()))?;
    if response.is_err() {
        client.reset_preference().await;
    }
    response
}

async fn probe_doh_tls(
    upstream: &UpstreamDial<'_>,
    base_tls: &TlsClientOptions,
    security: &QuicSecurity,
) -> Result<(), DnsError> {
    let tcp = upstream.connect().await?;
    // The reference probe sends no SNI and omits certificate verification callbacks.
    // With default verification, a TLS probe without a verification name fails.
    if !security.skip_cert_verify
        && security.certificate_name.is_none()
        && !base_tls.skip_cert_verify
    {
        return Err(DnsError::ResolveFailed(
            "DoH TLS probe has no verification name".into(),
        ));
    }
    let mut opts = base_tls.clone();
    opts.fingerprint = None;
    opts.skip_cert_verify = true;
    opts.alpn = vec!["h2".to_owned(), "http/1.1".to_owned()];
    let mut config = TlsClient::rustls_config(&opts, None)
        .map_err(|error| DnsError::ResolveFailed(error.to_string()))?;
    config.enable_sni = false;
    let client = TlsClient::from_rustls_config(config, None);
    let mut tls = client
        .connect(tcp, upstream.host)
        .await
        .map_err(|error| DnsError::ResolveFailed(error.to_string()))?;
    let _ = tls.shutdown().await;
    Ok(())
}

async fn exchange_udp_addresses(
    servers: &[SocketAddr],
    query: &[u8],
    timeout: Duration,
    options: &UpstreamOptions,
    interface: Option<&str>,
) -> Result<WireAnswer, DnsError> {
    let dhcp = interface.is_some();
    let route = options
        .host_router
        .clone()
        .zip(interface.map(str::to_owned));
    let dialer = match interface {
        Some(interface) if route.is_none() => {
            let mut dial_options = options.dialer.default_options().clone();
            dial_options.interface_name = Some(interface.to_owned());
            Dialer::new(dial_options)
        }
        _ => options.dialer.clone(),
    };
    let query: Arc<[u8]> = query.into();
    let mut pending = Picker::with_timeout(timeout);
    for &addr in servers {
        let query = query.clone();
        let dialer = dialer.clone();
        let route = route.clone();
        pending.spawn(async move {
            let upstream = UpstreamDial {
                addrs: std::slice::from_ref(&addr),
                host: "",
                port: addr.port(),
                dialer: &dialer,
                route: route
                    .as_ref()
                    .map(|(router, name)| (router.as_ref(), name.as_str())),
            };
            acceptable_upstream_answer(WireAnswer {
                message: exchange_udp(&upstream, &query, timeout).await?,
                source: if dhcp {
                    AnswerSource::Dhcp(addr)
                } else {
                    AnswerSource::System(addr)
                },
            })
        });
    }
    first_upstream_answer(pending).await
}

async fn exchange_doh(
    server: &NameServer,
    upstream: &UpstreamDial<'_>,
    options: &UpstreamOptions,
    query: &[u8],
) -> Result<Message, DnsError> {
    let mut request = doh_request(server, query)?;
    let allow_http2 = request.is_https();
    let exchange = async {
        loop {
            let (host, port) = request.endpoint();
            let resolved;
            let addrs = if (host, port) == (upstream.host, upstream.port) {
                upstream.addrs
            } else if !options.bootstrap_query
                && upstream
                    .route
                    .is_some_and(|(_, route)| route != RESPECT_RULES_TAG)
            {
                resolved = host
                    .parse()
                    .map(|ip| SocketAddr::new(ip, port))
                    .into_iter()
                    .collect();
                &resolved
            } else {
                // A redirected origin uses the same DNS dialer, including its bootstrap resolver.
                resolved = resolve_stream_upstream(host, port, options).await?;
                &resolved
            };
            let dial = UpstreamDial {
                addrs,
                host,
                port,
                ..*upstream
            };
            match exchange_doh_request(server, options, allow_http2, &request, dial).await? {
                DohResponse::Answer(message) => return Ok(request.restore_id(message)),
                DohResponse::Redirect(location) => request = request.redirected(location)?,
            }
        }
    };
    tokio::time::timeout(options.timeout, exchange)
        .await
        .map_err(|_| DnsError::ResolveFailed("DoH DNS query timed out".into()))?
}

fn resolve_stream_upstream<'a>(
    host: &'a str,
    port: u16,
    options: &'a UpstreamOptions,
) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, DnsError>> + Send + 'a>> {
    // Bootstrap DNS can itself need an encrypted stream.
    Box::pin(resolve_bootstrap_addrs(host, port, options))
}

async fn exchange_doh_request(
    server: &NameServer,
    options: &UpstreamOptions,
    allow_http2: bool,
    request: &DohRequest,
    dial: UpstreamDial<'_>,
) -> Result<DohResponse, DnsError> {
    let target = TlsUpstream {
        host: dial.host.to_owned(),
        port: dial.port,
        security: server.quic_security.clone(),
        route: server.tag.clone(),
    };
    if !request.is_https() {
        return options
            .bootstrap
            .doh_plain
            .exchange(target, request, || dial.connect())
            .await;
    }
    options
        .bootstrap
        .doh_tcp
        .exchange(target, &options.tls, allow_http2, request, || {
            dial.connect()
        })
        .await
}

async fn exchange_udp(
    upstream: &UpstreamDial<'_>,
    query: &[u8],
    timeout: Duration,
) -> Result<Message, DnsError> {
    let addr = upstream.resolved_addr()?;
    let fut = async {
        let wire = if let Some((router, name)) = upstream.route {
            router
                .exchange_datagram(name, upstream.host, addr, query)
                .await?
        } else {
            let sock = upstream.dialer.connect_udp(addr, None).await?;
            sock.send(query).await?;
            let mut buf = Vec::with_capacity(4096);
            sock.recv_buf(&mut buf).await?;
            buf
        };
        // A truncated response may end in the middle of a record. Inspect its header first.
        let header =
            Header::from_bytes(&wire).map_err(|error| DnsError::Proto(error.to_string()))?;
        if header.metadata.truncation {
            if header.metadata.message_type != MessageType::Response
                || wire.get(..2) != query.get(..2)
            {
                return Err(DnsError::Proto(
                    "unexpected truncated UDP DNS response".into(),
                ));
            }
            return exchange_tcp_message(upstream, query).await;
        }
        Message::from_bytes(&wire).map_err(|e| DnsError::Proto(e.to_string()))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| DnsError::ResolveFailed(format!("UDP DNS query to {addr} timed out")))?
}

async fn exchange_tcp(
    upstream: &UpstreamDial<'_>,
    query: &[u8],
    timeout: Duration,
) -> Result<Message, DnsError> {
    tokio::time::timeout(timeout, exchange_tcp_message(upstream, query))
        .await
        .map_err(|_| {
            DnsError::ResolveFailed(format!("TCP DNS query to {} timed out", upstream.label()))
        })?
}

async fn exchange_tcp_message(
    upstream: &UpstreamDial<'_>,
    query: &[u8],
) -> Result<Message, DnsError> {
    let query = FramedDnsQuery::new(query)?;
    let mut stream = upstream.connect().await?;
    query.exchange(stream.as_mut()).await
}

fn build_query_message(domain: &str, record_type: RecordType) -> Result<Message, DnsError> {
    let fqdn = if domain.ends_with('.') {
        domain.to_string()
    } else {
        format!("{domain}.")
    };
    let name = Name::from_utf8(&fqdn).map_err(|e| DnsError::InvalidDomain(e.to_string()))?;
    let mut msg = Message::new(0x1337, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(name, record_type));
    Ok(msg)
}

fn build_ip_response(req: &Message, question: &Query) -> Message {
    let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
    resp.metadata.message_type = MessageType::Response;
    resp.metadata.authoritative = true;
    resp.metadata.recursion_desired = req.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.response_code = ResponseCode::NoError;
    resp.add_query(question.clone());
    resp
}

fn add_ip_answer(resp: &mut Message, question: &Query, ip: IpAddr, ttl: u32) {
    let rdata = match ip {
        IpAddr::V4(v4) => RData::A(v4.into()),
        IpAddr::V6(v6) => RData::AAAA(v6.into()),
    };
    resp.add_answer(Record::from_rdata(question.name().clone(), ttl, rdata));
}

fn extract_ips_and_ttl(msg: &Message, record_type: RecordType) -> (Vec<IpAddr>, u32) {
    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;
    for answer in &msg.answers {
        match (record_type, &answer.data) {
            (RecordType::A, RData::A(a)) => {
                ips.push(IpAddr::V4(a.0));
                min_ttl = min_ttl.min(answer.ttl);
            }
            (RecordType::AAAA, RData::AAAA(aaaa)) => {
                ips.push(IpAddr::V6(aaaa.0));
                min_ttl = min_ttl.min(answer.ttl);
            }
            _ => {}
        }
    }
    if min_ttl == u32::MAX {
        min_ttl = 60;
    }
    (ips, min_ttl)
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    #[test]
    fn socket_addresses_keep_each_zone_for_repeated_ipv6_bytes() {
        let address = "fe80::1234".parse().unwrap();
        let v4 = Ipv4Addr::LOCALHOST.into();
        let resolved = super::ResolveResult {
            ips: vec![address, v4, address],
            ttl: 60,
            from_fakeip: false,
            from_cache: false,
            scopes: vec![
                (
                    0,
                    super::ScopedIpv6 {
                        address: "fe80::1234".parse().unwrap(),
                        zone: "40001".to_owned(),
                    },
                ),
                (
                    2,
                    super::ScopedIpv6 {
                        address: "fe80::1234".parse().unwrap(),
                        zone: "40002".to_owned(),
                    },
                ),
            ],
        };
        let expected = [
            "[fe80::1234%40001]:443".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
            "[fe80::1234%40002]:443".parse().unwrap(),
        ];
        assert_eq!(resolved.socket_addrs(443).collect::<Vec<_>>(), expected);
        assert_eq!(
            resolved.choose_socket_addr(super::IpFamily::V4, 443),
            Some(expected[1])
        );
        let preferred_v6 = resolved.choose_socket_addr(super::IpFamily::V6, 443);
        assert!(
            matches!(preferred_v6, Some(address) if address == expected[0] || address == expected[2])
        );
    }

    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::{RData, Record, RecordType};
    use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
    use mahoro_common::constant::DnsMode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    use crate::fakeip::{DEFAULT_FAKEIP_RANGE_V4, FakeIpFilter, FakeIpFilterMode, FakeIpPool};
    use crate::hosts::HostsTable;
    use crate::resolver::{DnsResolver, NameServer, NameServerProtocol, ResolverConfig};
    use crate::upstream::{DnsIo, DnsStream, UpstreamRouter};

    #[derive(Debug)]
    struct LoopbackUpstreamRouter(SocketAddr);

    impl UpstreamRouter for LoopbackUpstreamRouter {
        fn connect<'a>(
            &'a self,
            route: &'a str,
            host: &'a str,
            port: u16,
            ip: Option<IpAddr>,
        ) -> DnsIo<'a, Box<dyn DnsStream>> {
            Box::pin(async move {
                assert_eq!(route, "relay");
                assert_eq!(host, "localhost");
                assert_eq!(port, 1);
                assert_eq!(ip, None);
                Ok(Box::new(TcpStream::connect(self.0).await?) as Box<dyn DnsStream>)
            })
        }

        fn exchange_datagram<'a>(
            &'a self,
            _route: &'a str,
            _host: &'a str,
            _addr: SocketAddr,
            _query: &'a [u8],
        ) -> DnsIo<'a, Vec<u8>> {
            Box::pin(async { Err(io::Error::other("unexpected UDP query")) })
        }
    }

    #[test]
    fn parses_mihomo_nameserver_urls() {
        let udp = NameServer::parse("8.8.8.8").unwrap();
        assert_eq!(udp.protocol, NameServerProtocol::Udp);
        assert_eq!(udp.host, "8.8.8.8");
        assert_eq!(udp.port, 53);

        let tcp = NameServer::parse("tcp://1.1.1.1:5353#PROXY").unwrap();
        assert_eq!(tcp.protocol, NameServerProtocol::Tcp);
        assert_eq!(tcp.port, 5353);
        assert_eq!(tcp.tag.as_deref(), Some("PROXY"));

        let doh = NameServer::parse("https://dns.google/dns-query#eth0").unwrap();
        assert_eq!(doh.protocol, NameServerProtocol::Https);
        assert_eq!(doh.host, "dns.google");
        assert_eq!(doh.port, 443);
        assert_eq!(doh.path.as_deref(), Some("/dns-query"));
        assert_eq!(doh.tag.as_deref(), Some("eth0"));

        let sys = NameServer::parse("system").unwrap();
        assert_eq!(sys.protocol, NameServerProtocol::System);
    }

    #[test]
    fn nameserver_scheme_case_preserves_the_authority_and_parameters() {
        for (alternate, canonical) in [
            ("UDP://192.0.2.1:5353#Link", "udp://192.0.2.1:5353#Link"),
            ("TcP://[2001:db8::1]", "tcp://[2001:db8::1]"),
            (
                "TLS://Resolver.Local#name-cert-verify=DNS.Local",
                "tls://Resolver.Local#name-cert-verify=DNS.Local",
            ),
            (
                "HTTP://User:Pass@Resolver.Local/Query",
                "http://User:Pass@Resolver.Local/Query",
            ),
            (
                "HTTPS://Resolver.Local/Query",
                "https://Resolver.Local/Query",
            ),
            (
                "HTTPS://Resolver.Local/Query#h3=true",
                "https://Resolver.Local/Query#h3=true",
            ),
            ("QUIC://Resolver.Local#Link", "quic://Resolver.Local#Link"),
            ("DHCP://PrivateLink", "dhcp://PrivateLink"),
            ("DHCP://system", "dhcp://system"),
            ("Et://MiXeD", "et://MiXeD"),
            ("RCODE://name_error", "rcode://name_error"),
        ] {
            assert_eq!(
                NameServer::parse(alternate).unwrap(),
                NameServer::parse(canonical).unwrap(),
                "{alternate}",
            );
        }
    }

    #[test]
    fn ignores_query_annotations_on_non_http_nameserver_urls() {
        for endpoint in [
            "192.0.2.1:5353",
            "udp://192.0.2.1:5353",
            "tcp://192.0.2.1:5353",
            "tls://DNS.Local:8853",
            "quic://DNS.Local:8853",
        ] {
            assert_eq!(
                NameServer::parse(&format!("{endpoint}?profile=local/fallback#Link")).unwrap(),
                NameServer::parse(&format!("{endpoint}#Link")).unwrap(),
                "{endpoint}",
            );
        }
    }

    #[test]
    fn doh_paths_reescape_decoded_bytes() {
        for (url, path) in [
            ("http://dns.local/private/dns%2Dquery", "/private/dns-query"),
            (
                "https://dns.local/private%2Fdns%2dquery?ignored=yes",
                "/private/dns-query",
            ),
            (
                "https://dns.local/private/dns%252Fquery#h3=true",
                "/private/dns%252Fquery",
            ),
            (
                "http://dns.local/private/dns%3fquery%23v2",
                "/private/dns%3Fquery%23v2",
            ),
        ] {
            assert_eq!(NameServer::parse(url).unwrap().path.as_deref(), Some(path));
        }
    }

    #[test]
    fn system_urls_ignore_the_authority_path_and_query() {
        let annotated = NameServer::parse(
            "SyStEm://ignored.local:5353/lookup?profile=local#DIRECT&disable-ipv6=true",
        )
        .unwrap();
        let canonical = NameServer::parse("system://#DIRECT&disable-ipv6=true").unwrap();
        assert_eq!(annotated, canonical);
    }

    #[test]
    fn the_bare_system_alias_matches_the_complete_lowercase_token() {
        assert_eq!(
            NameServer::parse("system").unwrap().protocol,
            NameServerProtocol::System,
        );
        for value in ["SYSTEM", "system#DIRECT", "system#"] {
            let server = NameServer::parse(value).unwrap();
            assert_eq!(server.protocol, NameServerProtocol::Udp);
            assert!(server.host.eq_ignore_ascii_case("system"));
            assert_eq!(server.port, 53);
        }
    }

    async fn spawn_mock_udp_dns(reply_ip: Ipv4Addr) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let req = Message::from_bytes(&buf[..n]).unwrap();
                let q = req.queries[0].clone();
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.metadata.message_type = MessageType::Response;
                resp.metadata.response_code = ResponseCode::NoError;
                resp.add_query(q.clone());
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    120,
                    RData::A(reply_ip.into()),
                ));
                let out = resp.to_bytes().unwrap();
                let _ = sock.send_to(&out, peer).await;
            }
        });
        addr
    }

    async fn spawn_mock_tcp_dns(reply_ip: Ipv4Addr) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut hdr = [0u8; 2];
                if stream.read_exact(&mut hdr).await.is_err() {
                    continue;
                }
                let len = usize::from(u16::from_be_bytes(hdr));
                let mut buf = vec![0u8; len];
                if stream.read_exact(&mut buf).await.is_err() {
                    continue;
                }
                let req = Message::from_bytes(&buf).unwrap();
                let q = req.queries[0].clone();
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.metadata.message_type = MessageType::Response;
                resp.metadata.response_code = ResponseCode::NoError;
                resp.add_query(q.clone());
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    300,
                    RData::A(reply_ip.into()),
                ));
                let out = resp.to_bytes().unwrap();
                let out_len = (out.len() as u16).to_be_bytes();
                let _ = stream.write_all(&out_len).await;
                let _ = stream.write_all(&out).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn pending_alias_keeps_its_target_across_hosts_updates() {
        let ip = Ipv4Addr::new(192, 0, 2, 17);
        let upstream = spawn_mock_udp_dns(ip).await;
        let mut hosts = HostsTable::new(false);
        hosts.insert_str("alias.test", "target.test").unwrap();
        let resolver = DnsResolver::new(ResolverConfig {
            mode: DnsMode::Mapping,
            hosts: Arc::new(hosts),
            use_hosts: true,
            nameservers: vec![NameServer::parse(&format!("udp://{upstream}")).unwrap()],
            ..Default::default()
        });
        let req = super::build_query_message("alias.test", RecordType::A).unwrap();
        let super::Continue(pending) = resolver.start_service(&req) else {
            panic!("unresolved alias must continue upstream")
        };
        resolver.set_module_hosts([(
            "alias.test".to_owned(),
            vec![super::HostValue::Ip(Ipv4Addr::LOCALHOST.into())],
        )]);
        let reply = resolver.finish_service(&req, pending, None).await.unwrap();
        assert_eq!(reply.queries, req.queries);
        assert!(matches!(&reply.answers[0].data, RData::CNAME(_)));
        assert_eq!(reply.answers[1].data, RData::A(ip.into()));
        assert_eq!(
            resolver.mapped_host(ip.into()).as_deref(),
            Some("target.test")
        );
        let next = resolver.exchange(&req).await.unwrap();
        assert_eq!(next.answers[0].data, RData::A(Ipv4Addr::LOCALHOST.into()));
    }

    #[tokio::test]
    async fn resolves_via_udp_tcp_policy_hosts_cache_and_fakeip() {
        let udp_addr = spawn_mock_udp_dns(Ipv4Addr::new(93, 184, 216, 34)).await;
        let tcp_addr = spawn_mock_tcp_dns(Ipv4Addr::new(114, 114, 114, 114)).await;

        let mut hosts = HostsTable::new(false);
        hosts.insert_str("static.local", "10.1.2.3").unwrap();

        let mut config = ResolverConfig {
            mode: DnsMode::Normal,
            ipv6: false,
            nameservers: vec![NameServer::parse(&format!("udp://{udp_addr}")).unwrap()],
            hosts: Arc::new(hosts),
            ..Default::default()
        };
        config
            .add_policy(
                "+.cn.example",
                vec![NameServer::parse(&format!("tcp://{tcp_addr}")).unwrap()],
            )
            .unwrap();

        let resolver = DnsResolver::new(config);

        // Hosts match
        let h = resolver.resolve_ip("static.local").await.unwrap();
        assert_eq!(h.ips, vec![IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))]);

        // Default UDP upstream + cache hit on second call
        let r1 = resolver.resolve_ip("example.com").await.unwrap();
        assert_eq!(r1.ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
        assert!(!r1.from_cache);
        let r2 = resolver.resolve_ip("example.com").await.unwrap();
        assert!(r2.from_cache);
        assert_eq!(r2.ips, r1.ips);

        // nameserver-policy routes +.cn.example over TCP upstream
        let r_cn = resolver.resolve_ip("api.cn.example").await.unwrap();
        assert_eq!(
            r_cn.ips,
            vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]
        );

        // FakeIP mode with skip-filter
        let mut filter = FakeIpFilter::new(FakeIpFilterMode::Blacklist);
        filter.insert("*.bypass.test").unwrap();
        let fake_resolver = DnsResolver::new(ResolverConfig {
            mode: DnsMode::FakeIp,
            ipv6: false,
            nameservers: vec![NameServer::parse(&format!("udp://{udp_addr}")).unwrap()],
            hosts: Arc::new(HostsTable::new(false)),
            fakeip_v4: Some(Arc::new(
                FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 64).unwrap(),
            )),
            fakeip_filter: filter,
            ..Default::default()
        });

        let fake = fake_resolver.resolve_ip("proxied.example").await.unwrap();
        assert!(fake.from_fakeip);
        assert!(fake_resolver.is_fakeip(fake.ips[0]));
        assert_eq!(
            fake_resolver.lookup_fakeip_host(fake.ips[0]).as_deref(),
            Some("proxied.example")
        );

        let bypassed = fake_resolver
            .resolve_ip("direct.bypass.test")
            .await
            .unwrap();
        assert!(!bypassed.from_fakeip);
        assert_eq!(
            bypassed.ips,
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
        );

        // Raw wire exchange returns A record with FakeIP
        let query_msg = super::build_query_message("wire.example", RecordType::A).unwrap();
        let resp = fake_resolver.exchange(&query_msg).await.unwrap();
        assert_eq!(resp.answers.len(), 1);
    }

    #[tokio::test]
    async fn resolves_over_dot_and_doh_loopback_tls() {
        let certified = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .unwrap();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.signing_key.serialize_pem();

        // 1. Mock DoT server (RFC 7858)
        let dot_cfg = mahoro_tls::ca::build_server_config(
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            vec![b"dot".to_vec()],
        )
        .unwrap();
        let dot_acceptor = tokio_rustls::TlsAcceptor::from(dot_cfg);
        let dot_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dot_addr = dot_listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((tcp, _)) = dot_listener.accept().await
                    && let Ok(mut tls) = dot_acceptor.accept(tcp).await
                {
                    let mut hdr = [0u8; 2];
                    tls.read_exact(&mut hdr).await.unwrap();
                    let len = usize::from(u16::from_be_bytes(hdr));
                    let mut buf = vec![0u8; len];
                    tls.read_exact(&mut buf).await.unwrap();
                    let req = Message::from_bytes(&buf).unwrap();
                    let q = req.queries[0].clone();
                    let mut resp = Message::response(req.metadata.id, OpCode::Query);
                    resp.metadata.message_type = MessageType::Response;
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.add_query(q.clone());
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::A(Ipv4Addr::new(1, 1, 1, 1).into()),
                    ));
                    let out = resp.to_bytes().unwrap();
                    tls.write_all(&(out.len() as u16).to_be_bytes())
                        .await
                        .unwrap();
                    tls.write_all(&out).await.unwrap();
                    let _ = tls.shutdown().await;
                }
            }
        });

        // 2. Mock DoH server (RFC 8484 GET /dns-query)
        let doh_cfg = mahoro_tls::ca::build_server_config(
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            vec![b"http/1.1".to_vec()],
        )
        .unwrap();
        let doh_acceptor = tokio_rustls::TlsAcceptor::from(doh_cfg);
        let doh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let doh_addr = doh_listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((tcp, _)) = doh_listener.accept().await
                    && let Ok(mut tls) = doh_acceptor.accept(tcp).await
                {
                    let mut req_buf = vec![0u8; 4096];
                    let mut total = 0usize;
                    let header_end = loop {
                        let n = tls.read(&mut req_buf[total..]).await.unwrap();
                        total += n;
                        if let Some(pos) =
                            req_buf[..total].windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            break pos;
                        }
                    };
                    let headers = std::str::from_utf8(&req_buf[..header_end]).unwrap();
                    let target = headers.split_ascii_whitespace().nth(1).unwrap();
                    let encoded = target.strip_prefix("/dns-query?dns=").unwrap();
                    let wire = base64::Engine::decode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        encoded,
                    )
                    .unwrap();
                    let req = Message::from_bytes(&wire).unwrap();
                    assert_eq!(req.metadata.id, 0);
                    let q = req.queries[0].clone();
                    let mut resp = Message::response(req.metadata.id, OpCode::Query);
                    resp.metadata.message_type = MessageType::Response;
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.add_query(q.clone());
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        60,
                        RData::A(Ipv4Addr::new(8, 8, 8, 8).into()),
                    ));
                    let out = resp.to_bytes().unwrap();
                    let http_resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        out.len()
                    );
                    tls.write_all(http_resp.as_bytes()).await.unwrap();
                    tls.write_all(&out).await.unwrap();
                    let _ = tls.shutdown().await;
                }
            }
        });

        let tls_options = mahoro_tls::client::TlsClientOptions {
            custom_ca_pems: vec![cert_pem],
            disable_embed_ca: true,
            ..Default::default()
        };

        let dot_resolver = DnsResolver::new(ResolverConfig {
            nameservers: vec![
                NameServer::parse(&format!("tls://127.0.0.1:{}", dot_addr.port())).unwrap(),
            ],
            hosts: Arc::new(HostsTable::new(false)),
            tls_options: tls_options.clone(),
            ..Default::default()
        });
        let r_dot = dot_resolver.resolve_ip("dot.example").await.unwrap();
        assert_eq!(r_dot.ips, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);

        let doh_resolver = DnsResolver::new(ResolverConfig {
            nameservers: vec![
                NameServer::parse(&format!("https://127.0.0.1:{}/dns-query", doh_addr.port()))
                    .unwrap(),
            ],
            hosts: Arc::new(HostsTable::new(false)),
            tls_options: tls_options.clone(),
            ..Default::default()
        });
        let r_doh = doh_resolver.resolve_ip("doh.example").await.unwrap();
        assert_eq!(r_doh.ips, vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]);

        for (url, endpoint, expected) in [
            ("tls://localhost:1#relay", dot_addr, r_dot.ips),
            ("https://localhost:1/dns-query#relay", doh_addr, r_doh.ips),
        ] {
            let routed = DnsResolver::new(ResolverConfig {
                nameservers: vec![NameServer::parse(url).unwrap()],
                tls_options: tls_options.clone(),
                ..Default::default()
            });
            routed.set_upstream_router(Arc::new(LoopbackUpstreamRouter(endpoint)));
            assert_eq!(
                routed.resolve_ip("routed.example").await.unwrap().ips,
                expected
            );
        }
    }

    #[tokio::test]
    async fn fakeip_disable_mapping_skips_upstream_reverse_mapping_but_keeps_hosts_and_fakeip() {
        use hickory_proto::op::Query;
        use hickory_proto::rr::Name;

        let addr = spawn_mock_udp_dns(Ipv4Addr::new(93, 184, 216, 34)).await;
        let mut hosts = HostsTable::new(false);
        hosts.insert_str("host.example", "93.184.216.35").unwrap();
        let hosts = Arc::new(hosts);

        let make_resolver = |disable_mapping: bool| {
            let mut filter = FakeIpFilter::new(FakeIpFilterMode::Blacklist);
            filter.insert("bypass.example").unwrap();
            let pool = Arc::new(FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 64).unwrap());
            DnsResolver::new(ResolverConfig {
                mode: DnsMode::FakeIp,
                nameservers: vec![NameServer::parse(&format!("udp://{addr}")).unwrap()],
                hosts: hosts.clone(),
                use_hosts: true,
                fakeip_v4: Some(pool),
                fakeip_filter: filter,
                fakeip_disable_mapping: disable_mapping,
                ..Default::default()
            })
        };

        let make_query = |name: &str| {
            let mut msg = Message::query();
            msg.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
            msg
        };

        let enabled = make_resolver(false);
        enabled
            .exchange(&make_query("bypass.example."))
            .await
            .unwrap();
        assert_eq!(
            enabled.mapped_host(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            Some("bypass.example".to_owned())
        );

        let disabled = make_resolver(true);
        disabled
            .exchange(&make_query("bypass.example."))
            .await
            .unwrap();
        assert_eq!(
            disabled.mapped_host(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            None
        );

        // Hosts mapping and FakeIP leases still resolve as expected.
        disabled
            .exchange(&make_query("host.example."))
            .await
            .unwrap();
        assert_eq!(
            disabled.mapped_host(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35))),
            Some("host.example".to_owned())
        );

        let fake_resp = disabled
            .exchange(&make_query("fake.example."))
            .await
            .unwrap();
        let RData::A(fake_ip) = fake_resp.answers[0].data else {
            panic!("expected fake-ip A record");
        };
        assert_eq!(
            disabled.mapped_host(IpAddr::V4(fake_ip.0)),
            Some("fake.example".to_owned())
        );
    }
}
