//! Resolver configuration, error/result types, nameserver descriptors, and wire helpers.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hyper::header::HeaderValue;
use ipnet::IpNet;
use mahoro_common::constant::DnsMode;
use mahoro_common::metadata::ScopedIpv6;
use mahoro_net::dialer::DialOptions;
use mahoro_net::interfaces::{canonical_socket_address, scoped_ipv6_socket, scoped_socket_address};
use mahoro_rules::trie::DomainError;
use mahoro_tls::client::TlsClientOptions;
use rand::seq::{IndexedRandom, IteratorRandom};

#[cfg(feature = "embed")]
use super::observation::{self, QueryTrace};
use crate::fakeip::{FakeIpFilter, FakeIpPool};
use crate::fallback::DnsFallback;
use crate::hosts::{HostValue, HostsTable};
use crate::policy::DnsPolicy;
use crate::quic_socket::QuicSecurity;
use crate::wire_cache::{AddressAnswer, AnswerSource};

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
    pub(super) const fn as_str(self) -> &'static str {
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

pub(super) fn current_query_initiator(default: QueryInitiator) -> QueryInitiator {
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
pub(super) struct Exchange {
    pub(super) cached: bool,
    pub(super) speculative: bool,
    pub(super) trace_enabled: bool,
    pub(super) trace_upstream: Option<String>,
    #[cfg(feature = "embed")]
    pub(super) trace: Option<QueryTrace>,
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

pub(super) fn sanitized_answer_source(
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

pub(super) fn sanitized_dns_error(error: &DnsError) -> &'static str {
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

pub(super) fn trace_qtype_label(record_type: RecordType) -> &'static str {
    match record_type {
        RecordType::A => "A",
        RecordType::AAAA => "AAAA",
        RecordType::HTTPS => "HTTPS",
        RecordType::CNAME => "CNAME",
        _ => "OTHER",
    }
}

/// Inline UDP fast-path outcome after the Hosts stage.
pub(crate) enum UdpFastAnswer {
    FakeIp {
        ip: Option<IpAddr>,
        ttl: u32,
    },
    Cached {
        answer: Arc<AddressAnswer>,
        elapsed: u32,
    },
}

/// The UDP listener can hand off a miss without looking up Hosts again.
pub(crate) struct ServiceQuery {
    pub(super) state: Exchange,
    pub(super) target: ServiceTarget,
}

pub(super) enum ServiceTarget {
    Original,
    Alias(String),
}

/// Writes an unescaped plain ASCII `Name` (without trailing dot) onto the stack,
/// avoiding heap allocation for `Name::to_utf8()` on the DNS hot path.
pub(super) fn name_to_stack_domain<'a>(name: &Name, buf: &'a mut [u8; 256]) -> Option<&'a str> {
    let mut pos = 0usize;
    for label in name.iter() {
        let len = label.len();
        if !(1..=63).contains(&len)
            || label[0] == b'-'
            || label.starts_with(b"xn--")
            || !label
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return None;
        }
        if pos != 0 {
            if pos >= buf.len() {
                return None;
            }
            buf[pos] = b'.';
            pos += 1;
        }
        if pos + len > buf.len() {
            return None;
        }
        buf[pos..pos + len].copy_from_slice(label);
        pos += len;
    }
    if pos == 0 {
        return None;
    }
    Some(std::str::from_utf8(&buf[..pos]).expect("ASCII bytes are valid UTF-8"))
}

pub(super) fn query_domain<'a>(name: &Name, buf: &'a mut [u8; 256]) -> Cow<'a, str> {
    if let Some(domain) = name_to_stack_domain(name, buf) {
        Cow::Borrowed(domain)
    } else {
        let owned = name.to_utf8();
        let trimmed = owned.trim_end_matches('.');
        if trimmed.len() == owned.len() {
            Cow::Owned(owned)
        } else {
            Cow::Owned(trimmed.to_owned())
        }
    }
}

pub(crate) fn lowercase(domain: &str) -> Cow<'_, str> {
    if domain.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(domain.to_ascii_lowercase())
    } else {
        Cow::Borrowed(domain)
    }
}

/// Default per-upstream DNS query timeout.
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const DEFAULT_IPV6_TIMEOUT: Duration = Duration::from_millis(100);
/// Minimum cached TTL (seconds) for positive answers.
pub(super) const MIN_CACHE_TTL_SECS: u32 = 1;
/// Maximum cached TTL (seconds) to cap pathological upstream TTLs.
pub(super) const MAX_CACHE_TTL_SECS: u32 = 3600;
/// Maximum CNAME/host alias chase depth.
pub(super) const MAX_ALIAS_DEPTH: usize = 8;
pub(crate) const HOSTS_TTL: u32 = 10;
pub(super) const BOOTSTRAP_IPV6_WAIT: Duration = Duration::from_millis(100);
pub(super) const REVERSE_MAPPING_CAPACITY: NonZeroUsize = NonZeroUsize::new(4096).unwrap();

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
    pub(super) disabled_types: Vec<RecordType>,
    pub(super) ecs: Option<EcsOptions>,
    pub(super) quic_security: QuicSecurity,
    pub(super) http_authorization: Option<HeaderValue>,
    pub(super) disable_tls_reuse: bool,
    pub(super) invalid_endpoint: Option<Box<str>>,
}

impl NameServer {
    pub(super) fn system() -> Self {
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
pub(super) struct EcsOptions {
    subnet: ClientSubnet,
    replace: bool,
}

impl EcsOptions {
    pub(super) fn from_params(params: &HashMap<&str, &str>) -> Option<Self> {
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

    pub(super) fn apply(self, request: &mut Message) -> bool {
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

pub(super) fn disabled_query_types(params: HashMap<&str, &str>) -> Vec<RecordType> {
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
    pub(super) fn matches(self, ip: IpAddr) -> bool {
        ip.to_canonical().is_ipv4() == (self == Self::V4)
    }

    pub(super) fn record_type(self) -> RecordType {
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
    pub(super) scopes: Vec<(usize, ScopedIpv6)>,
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

/// Configuration for [`super::DnsResolver`].
#[derive(Debug)]
pub struct ResolverConfig {
    pub mode: DnsMode,
    /// Global permission to resolve IPv6 application and proxy destinations.
    pub ipv6: bool,
    /// Additional client-facing AAAA policy; never constrains internal lookups.
    pub client_ipv6: bool,
    /// Grace period for a late AAAA answer after the A lookup completes.
    pub ipv6_timeout: Duration,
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
            client_ipv6: true,
            ipv6_timeout: DEFAULT_IPV6_TIMEOUT,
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

pub(super) fn upstream_mappable(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(ip) => !ip.is_link_local() && !ip.is_broadcast(),
            IpAddr::V6(ip) => !ip.is_unicast_link_local(),
        }
}

pub(super) fn dns_hosts(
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

pub(super) fn literal_endpoint(host: &str, port: u16) -> Option<SocketAddr> {
    host.parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip.to_canonical(), port))
        .or_else(|| scoped_socket_address(host, port))
}

pub(super) fn build_query_message(
    domain: &str,
    record_type: RecordType,
) -> Result<Message, DnsError> {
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

pub(super) fn build_ip_response(req: &Message, question: &Query) -> Message {
    let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
    resp.metadata.message_type = MessageType::Response;
    resp.metadata.authoritative = true;
    resp.metadata.recursion_desired = req.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.response_code = ResponseCode::NoError;
    resp.add_query(question.clone());
    resp
}

pub(super) fn add_ip_answer(resp: &mut Message, question: &Query, ip: IpAddr, ttl: u32) {
    let rdata = match ip {
        IpAddr::V4(v4) => RData::A(v4.into()),
        IpAddr::V6(v6) => RData::AAAA(v6.into()),
    };
    resp.add_answer(Record::from_rdata(question.name().clone(), ttl, rdata));
}

pub(super) fn extract_ips_and_ttl(msg: &Message, record_type: RecordType) -> (Vec<IpAddr>, u32) {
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
