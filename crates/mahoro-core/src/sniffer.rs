use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahoro_common::constant::DnsMode;
use mahoro_common::lru::ExpiringLru;
use mahoro_common::metadata::Metadata;
use mahoro_net::sniffer::{
    HttpSniffer, QuicSniffer, SniffError, SniffProtocol, TCP_SNIFF_LIMIT, sniff_tls,
};
use mahoro_rules::cidr::{IpCidrSet, is_lan};
use mahoro_rules::geodata::router::DomainMatcher;
use mahoro_rules::mrs::RuleBehavior;
use mahoro_rules::rule::RuleMatchHelper;
use mahoro_rules::trie::{DomainSet, DomainSetBuilder};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout_at};

use crate::config::RawSniffer;
use crate::geo_runtime::GeoRuntime;
use crate::rule_provider::{RuleProvider, RuleProviders};
use crate::udp::{UDP_QUEUE_CAPACITY, UdpPacket};

const READ_WINDOW: Duration = Duration::from_secs(1);
const QUIC_READ_WINDOW: Duration = Duration::from_secs(3);
const READ_CHUNK: usize = 4096;
const FAILURE_LIMIT: u8 = 6;
const FAILURE_TTL_SECONDS: i64 = 600;
const FAILURE_CAPACITY: NonZeroUsize = NonZeroUsize::new(128).unwrap(); // INFALLIBLE: 128 is nonzero.

type FailureCache = ExpiringLru<(Option<IpAddr>, u16), u8>;

pub(crate) struct Sniffer {
    protocols: Vec<Protocol>,
    force_domain: DomainFilter,
    skip_domain: DomainFilter,
    skip_src: AddressFilter,
    skip_dst: AddressFilter,
    force_dns_mapping: bool,
    parse_pure_ip: bool,
    failures: Mutex<FailureCache>,
}

impl Default for Sniffer {
    fn default() -> Self {
        Self {
            protocols: Vec::new(),
            force_domain: DomainFilter::default(),
            skip_domain: DomainFilter::default(),
            skip_src: AddressFilter::default(),
            skip_dst: AddressFilter::default(),
            force_dns_mapping: true,
            parse_pure_ip: true,
            failures: Mutex::new(ExpiringLru::new(
                Some(FAILURE_CAPACITY),
                FAILURE_TTL_SECONDS,
                false,
            )),
        }
    }
}

impl Sniffer {
    pub(crate) fn new(
        raw: &RawSniffer,
        geo: &GeoRuntime,
        providers: &RuleProviders,
    ) -> Result<Self, String> {
        let mut protocols = if raw.sniff.is_empty() {
            let ports = parse_ports(&raw.port_whitelist)?;
            raw.sniffing
                .iter()
                .map(|name| Protocol::new(name, ports.clone(), raw.override_destination))
                .collect::<Result<Vec<_>, _>>()?
        } else {
            raw.sniff
                .iter()
                .map(|(name, config)| {
                    Protocol::new(
                        name,
                        parse_ports(&config.ports)?,
                        config
                            .override_destination
                            .unwrap_or(raw.override_destination),
                    )
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        protocols.sort_by_key(|config| match config.kind {
            SniffProtocol::Tls => 0,
            SniffProtocol::Http => 1,
            SniffProtocol::Quic => 2,
        });
        Ok(Self {
            protocols,
            force_domain: DomainFilter::new(
                &raw.force_domain,
                "sniffer.force-domain",
                geo,
                providers,
            )?,
            skip_domain: DomainFilter::new(
                &raw.skip_domain,
                "sniffer.skip-domain",
                geo,
                providers,
            )?,
            skip_src: AddressFilter::new(&raw.skip_src_address, geo, providers)
                .map_err(|error| format!("error in skip-src-address, error:{error}"))?,
            skip_dst: AddressFilter::new(&raw.skip_dst_address, geo, providers)
                .map_err(|error| format!("error in skip-dst-address, error:{error}"))?,
            force_dns_mapping: raw.force_dns_mapping,
            parse_pure_ip: raw.parse_pure_ip,
            ..Self::default()
        })
    }

    /// Returns the bytes consumed while sniffing, including an empty prefix if the read ended
    /// before receiving data. `None` means the connection was never read for sniffing.
    pub(crate) async fn sniff_tcp(
        &self,
        inbound: &mut (impl AsyncRead + Unpin),
        metadata: &mut Metadata,
        geo: Option<&GeoRuntime>,
    ) -> (Option<Vec<u8>>, bool) {
        let force = self.force_domain.matches(&metadata.host);
        if !self.should_sniff(metadata, force, geo) {
            return (None, false);
        }
        let mut candidates: Vec<_> = self
            .protocols
            .iter()
            .filter(|protocol| {
                protocol.kind != SniffProtocol::Quic && protocol.supports(metadata.dst_port)
            })
            .map(|protocol| TcpCandidate {
                protocol,
                minimum: 1,
                http: HttpSniffer::default(),
            })
            .collect();
        let target = (metadata.dst_ip, metadata.dst_port);
        if candidates.is_empty() || (!force && self.too_many_failures(target)) {
            return (None, false);
        }

        let mut prefix = Vec::new();
        let initial = read_prefix(inbound, &mut prefix, 1, Instant::now() + READ_WINDOW).await;
        let result = if initial == PrefixRead::Ready {
            sniff_more(inbound, &mut prefix, &mut candidates).await
        } else {
            None
        };
        let applied = match result {
            Some((domain, protocol)) => {
                let applied = self.apply_domain(metadata, domain, protocol.override_destination);
                if applied {
                    self.failures
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&target);
                    let proto_label = match protocol.kind {
                        SniffProtocol::Tls => "tls",
                        SniffProtocol::Http => "http",
                        SniffProtocol::Quic => "quic",
                    };
                    mahoro_common::conn_trace::record_with(|| {
                        mahoro_common::conn_trace::TraceStage::Sniff {
                            outcome: "matched",
                            protocol: Some(proto_label),
                            host: Some(metadata.sniff_host.clone()),
                            overrode_destination: protocol.override_destination,
                        }
                    });
                    if protocol.override_destination
                        && let Some(flow) = mahoro_common::conn_trace::current()
                    {
                        flow.update_destination(&metadata.host, metadata.dst_ip, metadata.dst_port);
                    }
                } else {
                    mahoro_common::conn_trace::record_with(|| {
                        mahoro_common::conn_trace::TraceStage::Sniff {
                            outcome: "skipped",
                            protocol: None,
                            host: None,
                            overrode_destination: false,
                        }
                    });
                }
                applied
            }
            None if !force => {
                // Connections that close or reset before sending any bytes carry no protocol
                // evidence and must not poison the failure cache for a shared destination.
                if !(prefix.is_empty() && initial == PrefixRead::Closed) {
                    self.record_failure(target);
                }
                mahoro_common::conn_trace::record_with(|| {
                    mahoro_common::conn_trace::TraceStage::Sniff {
                        outcome: "no_match",
                        protocol: None,
                        host: None,
                        overrode_destination: false,
                    }
                });
                false
            }
            _ => {
                mahoro_common::conn_trace::record_with(|| {
                    mahoro_common::conn_trace::TraceStage::Sniff {
                        outcome: "no_match",
                        protocol: None,
                        host: None,
                        overrode_destination: false,
                    }
                });
                false
            }
        };
        (Some(prefix), applied)
    }

    /// Waits for the initial QUIC flight and returns packets read ahead for ordered relay.
    pub(crate) async fn sniff_udp<R>(
        &self,
        metadata: &mut Metadata,
        first: &[u8],
        packets: &mut mpsc::Receiver<UdpPacket<R>>,
        geo: Option<&GeoRuntime>,
    ) -> Vec<UdpPacket<R>> {
        let Some(protocol) = self.protocols.iter().find(|protocol| {
            protocol.kind == SniffProtocol::Quic && protocol.supports(metadata.dst_port)
        }) else {
            return Vec::new();
        };
        let force = self.force_domain.matches(&metadata.host);
        if !self.should_sniff(metadata, force, geo) {
            return Vec::new();
        }

        let deadline = Instant::now() + QUIC_READ_WINDOW;
        let mut sniffer = QuicSniffer::default();
        let mut buffered = Vec::new();
        let mut result = sniffer.receive(first);
        while matches!(result, Ok(None)) && Instant::now() < deadline {
            let Ok(Some(packet)) = timeout_at(deadline, packets.recv()).await else {
                break;
            };
            result = sniffer.receive(&packet.payload);
            // The first packet already occupies one slot in the session's pre-dial queue.
            if buffered.len() < UDP_QUEUE_CAPACITY - 1 {
                buffered.push(packet);
            }
        }
        if let Ok(Some(domain)) = result {
            if self.apply_domain(metadata, domain, protocol.override_destination) {
                mahoro_common::conn_trace::record_with(|| {
                    mahoro_common::conn_trace::TraceStage::Sniff {
                        outcome: "matched",
                        protocol: Some("quic"),
                        host: Some(metadata.sniff_host.clone()),
                        overrode_destination: protocol.override_destination,
                    }
                });
                if protocol.override_destination
                    && let Some(flow) = mahoro_common::conn_trace::current()
                {
                    flow.update_destination(&metadata.host, metadata.dst_ip, metadata.dst_port);
                }
            }
        } else {
            mahoro_common::conn_trace::record_with(|| {
                mahoro_common::conn_trace::TraceStage::Sniff {
                    outcome: "no_match",
                    protocol: Some("quic"),
                    host: None,
                    overrode_destination: false,
                }
            });
        }
        buffered
    }

    fn should_sniff(&self, metadata: &Metadata, force: bool, geo: Option<&GeoRuntime>) -> bool {
        (force
            || (self.parse_pure_ip && metadata.host.is_empty())
            || (self.force_dns_mapping && metadata.dns_mode == DnsMode::Mapping))
            && !self.skip_dst.matches(metadata.dst_ip, geo)
            && !self.skip_src.matches(metadata.src_ip, geo)
    }

    fn apply_domain(
        &self,
        metadata: &mut Metadata,
        domain: String,
        override_destination: bool,
    ) -> bool {
        if self.skip_domain.matches(&domain) {
            return false;
        }
        if override_destination {
            metadata.host.clone_from(&domain);
            metadata.dst_ip = None;
        }
        metadata.sniff_host = domain;
        metadata.dns_mode = DnsMode::Normal;
        true
    }

    fn too_many_failures(&self, target: (Option<IpAddr>, u16)) -> bool {
        self.failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&target)
            .is_some_and(|count| *count >= FAILURE_LIMIT)
    }

    fn record_failure(&self, target: (Option<IpAddr>, u16)) {
        let mut cache = self
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = cache
            .get(&target)
            .map_or(1, |count| (*count + 1).min(FAILURE_LIMIT));
        cache.insert(target, count);
    }
}

struct Protocol {
    kind: SniffProtocol,
    ports: Vec<RangeInclusive<u16>>,
    override_destination: bool,
}

impl Protocol {
    fn new(
        name: &str,
        mut ports: Vec<RangeInclusive<u16>>,
        override_destination: bool,
    ) -> Result<Self, String> {
        let (kind, default_port) = match name.to_ascii_lowercase().as_str() {
            "http" => (SniffProtocol::Http, 80),
            "tls" => (SniffProtocol::Tls, 443),
            "quic" => (SniffProtocol::Quic, 443),
            _ => return Err(format!("not find the sniffer[{name}]")),
        };
        if ports.is_empty() {
            ports.push(default_port..=default_port);
        }
        Ok(Self {
            kind,
            ports,
            override_destination,
        })
    }

    fn supports(&self, port: u16) -> bool {
        self.ports.iter().any(|range| range.contains(&port))
    }
}

fn parse_ports(list: &[String]) -> Result<Vec<RangeInclusive<u16>>, String> {
    list.iter()
        .filter(|port| !port.is_empty())
        .map(|port| {
            let port = port.trim();
            if port.is_empty() {
                return Ok(0..=0);
            }
            let (start, end) = port.split_once('-').unwrap_or((port, port));
            let parse = |value: &str| {
                value
                    .trim_matches(['[', ']', ' '])
                    .parse::<u64>()
                    .map(|number| number as u16)
                    .map_err(|_| format!("invalid range: {port}"))
            };
            let (start, end) = (parse(start)?, parse(end)?);
            Ok(start.min(end)..=start.max(end))
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrefixRead {
    Ready,
    Closed,
    Timeout,
    Error,
}

async fn read_prefix(
    inbound: &mut (impl AsyncRead + Unpin),
    prefix: &mut Vec<u8>,
    want: usize,
    deadline: Instant,
) -> PrefixRead {
    if want > TCP_SNIFF_LIMIT {
        return PrefixRead::Error;
    }
    while prefix.len() < want {
        let remaining = TCP_SNIFF_LIMIT - prefix.len();
        prefix.reserve(remaining.min(READ_CHUNK.max(want - prefix.len())));
        let mut reader = (&mut *inbound).take(remaining as u64);
        match timeout_at(deadline, reader.read_buf(prefix)).await {
            Ok(Ok(1..)) => {}
            Ok(Ok(0)) => return PrefixRead::Closed,
            Ok(Err(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::NotConnected
                ) =>
            {
                return PrefixRead::Closed;
            }
            Ok(Err(_)) => return PrefixRead::Error,
            Err(_) => return PrefixRead::Timeout,
        }
    }
    PrefixRead::Ready
}

struct TcpCandidate<'a> {
    protocol: &'a Protocol,
    minimum: usize,
    http: HttpSniffer,
}

async fn sniff_more<'a>(
    inbound: &mut (impl AsyncRead + Unpin),
    prefix: &mut Vec<u8>,
    candidates: &mut Vec<TcpCandidate<'a>>,
) -> Option<(String, &'a Protocol)> {
    let deadline = Instant::now() + READ_WINDOW;
    let mut want = prefix.len();
    while read_prefix(inbound, prefix, want, deadline).await == PrefixRead::Ready {
        let mut result = None;
        candidates.retain_mut(|candidate| {
            if result.is_some() {
                return false;
            }
            if candidate.minimum > prefix.len() {
                return true;
            }
            let sniffed = match candidate.protocol.kind {
                SniffProtocol::Tls => sniff_tls(prefix),
                SniffProtocol::Http => candidate.http.sniff(prefix),
                SniffProtocol::Quic => return false,
            };
            match sniffed {
                Ok(domain) => {
                    result = Some((domain, candidate.protocol));
                    false
                }
                Err(SniffError::NeedMoreData(size)) if size > prefix.len() => {
                    candidate.minimum = size;
                    true
                }
                Err(_) => false,
            }
        });
        if result.is_some() {
            return result;
        }
        want = candidates.iter().map(|candidate| candidate.minimum).min()?;
    }
    None
}

#[derive(Default)]
struct DomainFilter {
    domains: Option<DomainSet>,
    extra: Vec<Arc<dyn DomainMatcher>>,
}

impl DomainFilter {
    fn new(
        patterns: &[String],
        field: &str,
        geo: &GeoRuntime,
        providers: &RuleProviders,
    ) -> Result<Self, String> {
        let mut builder = DomainSetBuilder::new();
        let mut extra: Vec<Arc<dyn DomainMatcher>> = Vec::new();
        for (index, pattern) in patterns.iter().enumerate() {
            let context = |error| format!("{field}[{index}] {pattern:?}: {error}");
            if let Some(values) = selector(pattern, "geosite") {
                for value in values {
                    extra.push(Arc::new(geo.sites.list(value).map_err(context)?));
                }
            } else if let Some(values) = selector(pattern, "rule-set") {
                for value in values {
                    extra.push(
                        find_provider(providers, value, RuleBehavior::IpCidr, "domain")
                            .map_err(context)?,
                    );
                }
            } else {
                builder
                    .insert(pattern)
                    .map_err(|error| format!("{field}[{index}]: {error}"))?;
            }
        }
        Ok(Self {
            domains: builder.build(),
            extra,
        })
    }

    fn matches(&self, domain: &str) -> bool {
        self.domains.as_ref().is_some_and(|set| set.has(domain))
            || self
                .extra
                .iter()
                .any(|matcher| matcher.apply_domain(domain))
    }
}

#[derive(Default)]
struct AddressFilter {
    addresses: IpCidrSet,
    countries: Vec<String>,
    providers: Vec<Arc<RuleProvider>>,
}

impl AddressFilter {
    fn new(
        patterns: &[String],
        geo: &GeoRuntime,
        providers: &RuleProviders,
    ) -> Result<Self, String> {
        let mut filter = Self::default();
        for pattern in patterns {
            if let Some(values) = selector(pattern, "geoip") {
                for country in values.map(str::to_ascii_lowercase) {
                    if country != "lan" {
                        geo.ips.prepare(&country)?;
                    }
                    filter.countries.push(country);
                }
            } else if let Some(values) = selector(pattern, "rule-set") {
                for value in values {
                    filter.providers.push(find_provider(
                        providers,
                        value,
                        RuleBehavior::Domain,
                        "ipcidr",
                    )?);
                }
            } else {
                filter
                    .addresses
                    .add_ip_cidr_str(pattern)
                    .map_err(|error| error.to_string())?;
            }
        }
        filter.addresses.merge();
        Ok(filter)
    }

    fn matches(&self, ip: Option<IpAddr>, geo: Option<&GeoRuntime>) -> bool {
        let Some(ip) = ip.map(|ip| ip.to_canonical()) else {
            return false;
        };
        self.addresses.match_ip(ip)
            || self.countries.iter().any(|country| {
                if country == "lan" {
                    is_lan(ip)
                } else {
                    geo.and_then(|geo| geo.ips.match_address(country, ip))
                        .unwrap_or(false)
                }
            })
            || self.providers.iter().any(|provider| {
                let mut metadata = Metadata {
                    dst_ip: Some(ip),
                    ..Default::default()
                };
                provider.matches(
                    &mut metadata,
                    &mut RuleMatchHelper {
                        match_geoip: Some(&|country, metadata, source| {
                            geo.is_some_and(|geo| geo.ips.matches(country, metadata, source))
                        }),
                        match_asn: Some(&|asn, metadata, source| {
                            geo.is_some_and(|geo| geo.asns.matches(asn, metadata, source))
                        }),
                        ..Default::default()
                    },
                )
            })
    }
}

pub(crate) fn selector<'a>(
    pattern: &'a str,
    expected: &str,
) -> Option<impl Iterator<Item = &'a str>> {
    let (prefix, values) = pattern.split_once(':')?;
    prefix.eq_ignore_ascii_case(expected).then(|| {
        values
            .split_once(':')
            .map_or(values, |(list, _)| list)
            .split(',')
    })
}

fn find_provider(
    providers: &RuleProviders,
    name: &str,
    excluded: RuleBehavior,
    expected: &str,
) -> Result<Arc<RuleProvider>, String> {
    let provider = providers
        .get(name)
        .ok_or_else(|| format!("not found rule-set: {name}"))?;
    if provider.behavior() == excluded {
        let actual = if excluded == RuleBehavior::IpCidr {
            "IPCIDR"
        } else {
            "Domain"
        };
        return Err(format!(
            "rule provider type error, expect {expected},actual {actual}",
        ));
    }
    Ok(provider.clone())
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::Ipv4Addr;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::ReadBuf;

    use super::*;

    struct ErrorReader(Option<io::ErrorKind>);

    impl AsyncRead for ErrorReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.0.take() {
                Some(kind) => Poll::Ready(Err(io::Error::from(kind))),
                None => Poll::Ready(Ok(())),
            }
        }
    }

    struct PendingReader;

    impl AsyncRead for PendingReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    fn tls_sniffer() -> Sniffer {
        Sniffer {
            protocols: vec![
                Protocol::new("TLS", std::iter::once(443..=443).collect(), true).unwrap(),
            ],
            ..Default::default()
        }
    }

    fn pure_ip_metadata(octet: u8) -> Metadata {
        Metadata {
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, octet))),
            dst_port: 443,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn zero_byte_closed_and_reset_connections_do_not_poison_failure_cache() {
        let sniffer = tls_sniffer();
        let target = (Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))), 443);
        for kind in [
            None,
            Some(io::ErrorKind::UnexpectedEof),
            Some(io::ErrorKind::ConnectionReset),
        ] {
            for _ in 0..8 {
                let mut reader = ErrorReader(kind);
                let mut metadata = pure_ip_metadata(1);
                let (prefix, applied) = sniffer.sniff_tcp(&mut reader, &mut metadata, None).await;
                assert_eq!(prefix, Some(Vec::new()));
                assert!(!applied);
                assert!(!sniffer.too_many_failures(target));
            }
        }
        assert_eq!(sniffer.failures.lock().unwrap().get(&target), None);
    }

    #[tokio::test]
    async fn truncated_payload_and_unrecognized_bytes_still_record_failures() {
        let sniffer = tls_sniffer();
        let target = (Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))), 443);
        for _ in 0..FAILURE_LIMIT {
            let mut reader: &[u8] = b"\x16\x03\x01";
            let mut metadata = pure_ip_metadata(2);
            let (_, applied) = sniffer.sniff_tcp(&mut reader, &mut metadata, None).await;
            assert!(!applied);
        }
        assert!(sniffer.too_many_failures(target));
        let mut reader: &[u8] = b"SSH-2.0-OpenSSH_9.0\r\n";
        let mut metadata = pure_ip_metadata(2);
        let (prefix, applied) = sniffer.sniff_tcp(&mut reader, &mut metadata, None).await;
        assert_eq!(prefix, None);
        assert!(!applied);
    }

    #[tokio::test]
    async fn read_timeout_still_records_failure() {
        let sniffer = tls_sniffer();
        let target = (Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3))), 443);
        let mut reader = PendingReader;
        let mut metadata = pure_ip_metadata(3);
        let (prefix, applied) = sniffer.sniff_tcp(&mut reader, &mut metadata, None).await;
        assert_eq!(prefix, Some(Vec::new()));
        assert!(!applied);
        assert_eq!(sniffer.failures.lock().unwrap().get(&target), Some(&1));
    }
}
