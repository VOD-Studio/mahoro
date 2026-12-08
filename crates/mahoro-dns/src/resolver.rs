//! Policy-driven async DNS resolver (UDP/TCP wire protocol via `hickory-proto`,
//! `nameserver-policy`, hosts, FakeIP integration, and TTL response cache).
//!
//! Ported from `reference/mihomo/dns/` and `component/resolver/`.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use mahoro_common::constant::DnsMode;
use mahoro_net::dialer::{DialOptions, Dialer};
use mahoro_rules::trie::{DomainError, DomainTrie};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::task::JoinSet;

use crate::fakeip::{FakeIpFilter, FakeIpPool};
use crate::hosts::{HostValue, HostsTable};

/// Default per-upstream DNS query timeout.
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// Minimum cached TTL (seconds) for positive answers.
const MIN_CACHE_TTL_SECS: u32 = 1;
/// Maximum cached TTL (seconds) to cap pathological upstream TTLs.
const MAX_CACHE_TTL_SECS: u32 = 3600;
/// Maximum CNAME/host alias chase depth.
const MAX_ALIAS_DEPTH: usize = 8;

/// Error returned by DNS parsing or resolution operations.
#[derive(Debug)]
pub enum DnsError {
    /// Upstream nameserver URL is invalid.
    InvalidNameServer(String),
    /// Domain name could not be encoded as a DNS name.
    InvalidDomain(String),
    /// No upstream nameservers are configured.
    NoNameServers,
    /// All upstream queries failed or timed out.
    ResolveFailed(String),
    /// Network I/O error.
    Io(std::io::Error),
    /// DNS wire protocol encode/decode error.
    Proto(String),
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidNameServer(s) => write!(f, "invalid nameserver: {s}"),
            Self::InvalidDomain(s) => write!(f, "invalid domain name: {s}"),
            Self::NoNameServers => f.write_str("no upstream nameservers configured"),
            Self::ResolveFailed(s) => write!(f, "dns resolve failed: {s}"),
            Self::Io(err) => write!(f, "dns I/O error: {err}"),
            Self::Proto(s) => write!(f, "dns protocol error: {s}"),
        }
    }
}

impl std::error::Error for DnsError {}

impl From<std::io::Error> for DnsError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Supported mihomo upstream DNS transport schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameServerProtocol {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
    Http3,
    System,
    Dhcp,
}

/// Parsed mihomo upstream nameserver entry (e.g. `8.8.8.8`, `tcp://1.1.1.1:53#PROXY`, `https://dns.google/dns-query`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameServer {
    pub protocol: NameServerProtocol,
    pub host: String,
    pub port: u16,
    pub path: Option<String>,
    /// Optional `#interface` or `#proxy` tag suffix.
    pub tag: Option<String>,
}

impl NameServer {
    /// Parses a mihomo DNS upstream string.
    pub fn parse(raw: &str) -> Result<Self, DnsError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(DnsError::InvalidNameServer(raw.to_string()));
        }

        let (base, tag) = match trimmed.split_once('#') {
            Some((left, right)) => (
                left.trim(),
                (!right.trim().is_empty()).then(|| right.trim().to_string()),
            ),
            None => (trimmed, None),
        };

        if base.eq_ignore_ascii_case("system") {
            return Ok(Self {
                protocol: NameServerProtocol::System,
                host: "system".to_string(),
                port: 0,
                path: None,
                tag,
            });
        }

        let (protocol, rest, default_port) = if let Some(r) = base.strip_prefix("udp://") {
            (NameServerProtocol::Udp, r, 53)
        } else if let Some(r) = base.strip_prefix("tcp://") {
            (NameServerProtocol::Tcp, r, 53)
        } else if let Some(r) = base.strip_prefix("tls://") {
            (NameServerProtocol::Tls, r, 853)
        } else if let Some(r) = base.strip_prefix("https://") {
            (NameServerProtocol::Https, r, 443)
        } else if let Some(r) = base.strip_prefix("quic://") {
            (NameServerProtocol::Quic, r, 853)
        } else if let Some(r) = base.strip_prefix("h3://") {
            (NameServerProtocol::Http3, r, 443)
        } else if let Some(r) = base.strip_prefix("dhcp://") {
            return Ok(Self {
                protocol: NameServerProtocol::Dhcp,
                host: r.to_string(),
                port: 0,
                path: None,
                tag,
            });
        } else {
            (NameServerProtocol::Udp, base, 53)
        };

        let (authority, path) = match rest.split_once('/') {
            Some((a, p)) => (a, Some(format!("/{p}"))),
            None => (rest, None),
        };

        let (host, port) = parse_host_port(authority, default_port)
            .ok_or_else(|| DnsError::InvalidNameServer(raw.to_string()))?;

        Ok(Self {
            protocol,
            host,
            port,
            path,
            tag,
        })
    }

    /// Returns the socket address if `host` is a literal IP address.
    #[must_use]
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        let ip: IpAddr = self.host.parse().ok()?;
        Some(SocketAddr::new(ip, self.port))
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else if after.is_empty() {
            default_port
        } else {
            return None;
        };
        return Some((ip.to_string(), port));
    }
    // Bare IPv6 literal without brackets
    if authority.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some((authority.to_string(), default_port));
    }
    match authority.rsplit_once(':') {
        Some((host, port_str)) if !host.is_empty() => {
            let port = port_str.parse::<u16>().ok()?;
            Some((host.to_string(), port))
        }
        None => Some((authority.to_string(), default_port)),
        _ => None,
    }
}

/// Result of a DNS resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveResult {
    pub ips: Vec<IpAddr>,
    pub ttl: u32,
    pub from_fakeip: bool,
    pub from_cache: bool,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
    ttl: u32,
}

/// Configuration for [`DnsResolver`].
#[derive(Debug)]
pub struct ResolverConfig {
    pub mode: DnsMode,
    pub ipv6: bool,
    pub nameservers: Vec<NameServer>,
    pub policy: DomainTrie<Vec<NameServer>>,
    pub hosts: HostsTable,
    pub fakeip_v4: Option<Arc<FakeIpPool>>,
    pub fakeip_v6: Option<Arc<FakeIpPool>>,
    pub fakeip_filter: FakeIpFilter,
    pub timeout: Duration,
    pub dial_options: DialOptions,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            mode: DnsMode::Normal,
            ipv6: false,
            nameservers: Vec::new(),
            policy: DomainTrie::new(),
            hosts: HostsTable::default(),
            fakeip_v4: None,
            fakeip_v6: None,
            fakeip_filter: FakeIpFilter::default(),
            timeout: DEFAULT_DNS_TIMEOUT,
            dial_options: DialOptions::default(),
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
        self.policy.insert(pattern.trim_end_matches('.'), servers)
    }
}

/// Policy-driven async DNS resolver with Hosts, FakeIP, `nameserver-policy`, and TTL cache.
#[derive(Debug)]
pub struct DnsResolver {
    config: ResolverConfig,
    cache: RwLock<HashMap<(String, RecordType), CacheEntry>>,
}

impl DnsResolver {
    /// Creates a new [`DnsResolver`] from `config`.
    #[must_use]
    pub fn new(config: ResolverConfig) -> Self {
        Self {
            config,
            cache: RwLock::new(HashMap::new()),
        }
    }

    /// Resolves `host` to one or more IP addresses (`A`, and `AAAA` when `ipv6` is enabled).
    pub async fn resolve_ip(&self, host: &str) -> Result<ResolveResult, DnsError> {
        self.resolve_ip_inner(host, 0).await
    }

    async fn resolve_ip_inner(&self, host: &str, depth: usize) -> Result<ResolveResult, DnsError> {
        if depth > MAX_ALIAS_DEPTH {
            return Err(DnsError::ResolveFailed(format!(
                "hosts alias loop detected for {host}"
            )));
        }

        let trimmed = host.trim().trim_end_matches('.');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(ResolveResult {
                ips: vec![ip],
                ttl: MAX_CACHE_TTL_SECS,
                from_fakeip: false,
                from_cache: false,
            });
        }

        let lowered = trimmed.to_ascii_lowercase();

        // 1. Custom & system hosts lookup.
        if let Some(entries) = self.config.hosts.lookup(&lowered) {
            let mut ips = Vec::new();
            let mut alias = None;
            for entry in entries {
                match entry {
                    HostValue::Ip(ip) => {
                        if ip.is_ipv4() || self.config.ipv6 {
                            ips.push(ip);
                        }
                    }
                    HostValue::Domain(target) => {
                        if alias.is_none() {
                            alias = Some(target);
                        }
                    }
                }
            }
            if !ips.is_empty() {
                return Ok(ResolveResult {
                    ips,
                    ttl: 60,
                    from_fakeip: false,
                    from_cache: false,
                });
            }
            if let Some(next_host) = alias {
                return Box::pin(self.resolve_ip_inner(&next_host, depth + 1)).await;
            }
        }

        // 2. FakeIP mode short-circuit.
        if self.config.mode == DnsMode::FakeIp && !self.config.fakeip_filter.should_skip(&lowered) {
            let mut ips = Vec::new();
            if let Some(pool4) = &self.config.fakeip_v4 {
                ips.push(pool4.lookup(&lowered));
            }
            if self.config.ipv6
                && let Some(pool6) = &self.config.fakeip_v6
            {
                ips.push(pool6.lookup(&lowered));
            }
            if !ips.is_empty() {
                return Ok(ResolveResult {
                    ips,
                    ttl: 1,
                    from_fakeip: true,
                    from_cache: false,
                });
            }
        }

        // 3. Real upstream resolution (A, and optionally AAAA).
        let a_res = self.query_record(&lowered, RecordType::A).await;
        if !self.config.ipv6 {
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
        let key = (domain.to_ascii_lowercase(), record_type);
        if let Some(hit) = self.get_cached(&key) {
            return Ok(hit);
        }

        let servers = self.select_nameservers(&key.0);
        if servers.is_empty() {
            return Err(DnsError::NoNameServers);
        }

        let query_msg = build_query_message(&key.0, record_type)?;
        let query_bytes = query_msg
            .to_bytes()
            .map_err(|e| DnsError::Proto(e.to_string()))?;

        let response = self.race_upstreams(servers, query_bytes).await?;
        let (ips, ttl) = extract_ips_and_ttl(&response, record_type);
        if ips.is_empty() {
            return Err(DnsError::ResolveFailed(format!(
                "no {record_type} records for {domain}"
            )));
        }

        let clamped_ttl = ttl.clamp(MIN_CACHE_TTL_SECS, MAX_CACHE_TTL_SECS);
        self.put_cached(key, ips.clone(), clamped_ttl);
        Ok(ResolveResult {
            ips,
            ttl: clamped_ttl,
            from_fakeip: false,
            from_cache: false,
        })
    }

    /// Exchanges a raw DNS wire query message and returns a wire response message
    /// (used by `dns.listen` UDP/TCP server and `/dns/query` API).
    pub async fn exchange(&self, req: &Message) -> Result<Message, DnsError> {
        let Some(question) = req.queries.first() else {
            return Err(DnsError::Proto("empty DNS query".to_string()));
        };
        let qname = question.name().to_utf8();
        let qtype = question.query_type();

        // Handle A / AAAA locally via hosts / FakeIP / cache when possible.
        if matches!(qtype, RecordType::A | RecordType::AAAA)
            && let Ok(res) = self.resolve_ip(&qname).await
        {
            let filtered: Vec<IpAddr> = res
                .ips
                .into_iter()
                .filter(|ip| {
                    (qtype == RecordType::A && ip.is_ipv4())
                        || (qtype == RecordType::AAAA && ip.is_ipv6())
                })
                .collect();
            if !filtered.is_empty() {
                return Ok(build_ip_response(req, question, &filtered, res.ttl));
            }
        }

        let servers = self.select_nameservers(qname.trim_end_matches('.'));
        if servers.is_empty() {
            return Err(DnsError::NoNameServers);
        }
        let wire = req.to_bytes().map_err(|e| DnsError::Proto(e.to_string()))?;
        self.race_upstreams(servers, wire).await
    }

    /// Reverse-looks up a FakeIP address in either the IPv4 or IPv6 pool.
    #[must_use]
    pub fn lookup_fakeip_host(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(_) => self.config.fakeip_v4.as_ref()?.look_back(ip),
            IpAddr::V6(_) => self.config.fakeip_v6.as_ref()?.look_back(ip),
        }
    }

    /// Returns `true` if `ip` belongs to the configured FakeIP v4 or v6 pool.
    #[must_use]
    pub fn is_fakeip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self
                .config
                .fakeip_v4
                .as_ref()
                .is_some_and(|p| p.contains(ip)),
            IpAddr::V6(_) => self
                .config
                .fakeip_v6
                .as_ref()
                .is_some_and(|p| p.contains(ip)),
        }
    }

    /// Clears all cached DNS responses (`POST /cache/dns/flush`).
    pub fn flush_cache(&self) {
        if let Ok(mut map) = self.cache.write() {
            map.clear();
        }
    }

    /// Clears all FakeIP leases (`POST /cache/fakeip/flush`).
    pub fn flush_fakeip(&self) {
        if let Some(pool) = &self.config.fakeip_v4 {
            pool.flush();
        }
        if let Some(pool) = &self.config.fakeip_v6 {
            pool.flush();
        }
    }

    fn select_nameservers(&self, domain: &str) -> Vec<NameServer> {
        if let Some(policy_servers) = self.config.policy.search(domain)
            && !policy_servers.is_empty()
        {
            return policy_servers.clone();
        }
        self.config.nameservers.clone()
    }

    fn get_cached(&self, key: &(String, RecordType)) -> Option<ResolveResult> {
        let now = Instant::now();
        let entry = self.cache.read().ok()?.get(key).cloned()?;
        if now >= entry.expires_at {
            if let Ok(mut map) = self.cache.write() {
                map.remove(key);
            }
            return None;
        }
        let remaining = entry
            .expires_at
            .saturating_duration_since(now)
            .as_secs()
            .min(u64::from(entry.ttl)) as u32;
        Some(ResolveResult {
            ips: entry.ips,
            ttl: remaining.max(1),
            from_fakeip: false,
            from_cache: true,
        })
    }

    fn put_cached(&self, key: (String, RecordType), ips: Vec<IpAddr>, ttl: u32) {
        if let Ok(mut map) = self.cache.write() {
            map.insert(
                key,
                CacheEntry {
                    ips,
                    expires_at: Instant::now() + Duration::from_secs(u64::from(ttl)),
                    ttl,
                },
            );
        }
    }

    async fn race_upstreams(
        &self,
        servers: Vec<NameServer>,
        query_bytes: Vec<u8>,
    ) -> Result<Message, DnsError> {
        let mut set = JoinSet::new();
        let timeout = self.config.timeout;
        let dial_opts = self.config.dial_options.clone();

        for server in servers {
            let bytes = query_bytes.clone();
            let opts = dial_opts.clone();
            set.spawn(async move { exchange_upstream(&server, &bytes, timeout, &opts).await });
        }

        let mut last_err = DnsError::NoNameServers;
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(msg)) if msg.metadata.response_code == ResponseCode::NoError => {
                    set.abort_all();
                    return Ok(msg);
                }
                Ok(Ok(msg)) => {
                    last_err = DnsError::ResolveFailed(format!(
                        "upstream returned rcode {:?}",
                        msg.metadata.response_code
                    ));
                }
                Ok(Err(err)) => last_err = err,
                Err(join_err) => last_err = DnsError::ResolveFailed(join_err.to_string()),
            }
        }
        Err(last_err)
    }
}

async fn exchange_upstream(
    server: &NameServer,
    query: &[u8],
    timeout: Duration,
    dial_opts: &DialOptions,
) -> Result<Message, DnsError> {
    let addr = server.socket_addr().ok_or_else(|| {
        DnsError::InvalidNameServer(format!(
            "upstream {} requires IP address (bootstrap resolution comes in Wave 2C)",
            server.host
        ))
    })?;

    match server.protocol {
        NameServerProtocol::Udp => exchange_udp(addr, query, timeout).await,
        NameServerProtocol::Tcp => exchange_tcp(addr, query, timeout, dial_opts).await,
        other => Err(DnsError::ResolveFailed(format!(
            "protocol {other:?} requires mahoro-tls (wired in Wave 2C)"
        ))),
    }
}

async fn exchange_udp(
    addr: SocketAddr,
    query: &[u8],
    timeout: Duration,
) -> Result<Message, DnsError> {
    let bind_addr: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().expect("valid IPv6 unspecified")
    } else {
        "0.0.0.0:0".parse().expect("valid IPv4 unspecified")
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(addr).await?;

    let fut = async {
        sock.send(query).await?;
        let mut buf = vec![0u8; 4096];
        let n = sock.recv(&mut buf).await?;
        Message::from_bytes(&buf[..n]).map_err(|e| DnsError::Proto(e.to_string()))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| DnsError::ResolveFailed(format!("UDP DNS query to {addr} timed out")))?
}

async fn exchange_tcp(
    addr: SocketAddr,
    query: &[u8],
    timeout: Duration,
    dial_opts: &DialOptions,
) -> Result<Message, DnsError> {
    let len = u16::try_from(query.len())
        .map_err(|_| DnsError::Proto("DNS query exceeds 65535 bytes".to_string()))?;

    let dialer = Dialer::new(dial_opts.clone());
    let fut = async {
        let mut stream = dialer
            .dial_tcp(addr, None)
            .await
            .map_err(|e| DnsError::ResolveFailed(e.to_string()))?;
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(query).await?;
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await?;
        let resp_len = usize::from(u16::from_be_bytes(hdr));
        let mut buf = vec![0u8; resp_len];
        stream.read_exact(&mut buf).await?;
        Message::from_bytes(&buf).map_err(|e| DnsError::Proto(e.to_string()))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| DnsError::ResolveFailed(format!("TCP DNS query to {addr} timed out")))?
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

fn build_ip_response(req: &Message, question: &Query, ips: &[IpAddr], ttl: u32) -> Message {
    let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
    resp.metadata.message_type = MessageType::Response;
    resp.metadata.recursion_desired = req.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.response_code = ResponseCode::NoError;
    resp.add_query(question.clone());
    for &ip in ips {
        let rdata = match ip {
            IpAddr::V4(v4) => RData::A(v4.into()),
            IpAddr::V6(v6) => RData::AAAA(v6.into()),
        };
        resp.add_answer(Record::from_rdata(question.name().clone(), ttl, rdata));
    }
    resp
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
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::{RData, Record, RecordType};
    use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
    use mahoro_common::constant::DnsMode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    use crate::fakeip::{DEFAULT_FAKEIP_RANGE_V4, FakeIpFilter, FakeIpFilterMode, FakeIpPool};
    use crate::hosts::HostsTable;
    use crate::resolver::{DnsResolver, NameServer, NameServerProtocol, ResolverConfig};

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
    async fn resolves_via_udp_tcp_policy_hosts_cache_and_fakeip() {
        let udp_addr = spawn_mock_udp_dns(Ipv4Addr::new(93, 184, 216, 34)).await;
        let tcp_addr = spawn_mock_tcp_dns(Ipv4Addr::new(114, 114, 114, 114)).await;

        let mut hosts = HostsTable::new(false);
        hosts.insert_str("static.local", "10.1.2.3").unwrap();

        let mut config = ResolverConfig {
            mode: DnsMode::Normal,
            ipv6: false,
            nameservers: vec![NameServer::parse(&format!("udp://{udp_addr}")).unwrap()],
            hosts,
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
            hosts: HostsTable::new(false),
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
}
