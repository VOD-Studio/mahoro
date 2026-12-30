//! Upstream racing, fallback selection, bootstrap address resolution, and protocol dispatch.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::RecordType;
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use mahoro_net::dialer::{DialOptions, Dialer};
use mahoro_net::interfaces::scoped_ipv6_socket;
use mahoro_tls::client::TlsClientOptions;

#[cfg(feature = "embed")]
use super::observation::{QueryObserver, QueryTrace};
#[cfg(feature = "embed")]
use super::request;
use super::scoped_request;
use super::transport::{
    UpstreamDial, connect_dot, exchange_doh, exchange_preferred_doh, exchange_quic_dns,
    exchange_tcp, exchange_udp, exchange_udp_addresses, tls_upstream,
};
use super::types::{
    BOOTSTRAP_IPV6_WAIT, DnsError, NameServer, NameServerProtocol, build_ip_response,
    build_query_message, dns_hosts, extract_ips_and_ttl, literal_endpoint,
};
#[cfg(feature = "embed")]
use super::{DnsResolver, IpFamily, QueryInitiator, ResolverConfig};
use crate::dhcp::DhcpPool;
use crate::doh::{DohPlainPool, DohTcpPool};
use crate::doh3::Doh3Pool;
use crate::doq::DoqPool;
use crate::dot::DotPool;
use crate::fallback::DnsFallback;
use crate::hosts::{HostValue, HostsTable};
use crate::picker::Picker;
use crate::system::SystemDns;
use crate::upstream::{RESPECT_RULES_TAG, UpstreamRouter};
use crate::wire_cache::{AnswerSource, WireAnswer, WireCache};

/// The configured upstream list and the original wire query are shared by
/// concurrent resolver tasks and the optional single background retry.
pub(super) struct UpstreamRace {
    pub(super) servers: Upstreams,
    pub(super) wire: Result<Vec<u8>, String>,
    pub(super) options: UpstreamOptions,
}

#[derive(Clone)]
pub(super) enum Upstreams {
    Configured(Arc<[NameServer]>),
    Fallback(Arc<DnsFallback>),
    Bootstrap,
}

pub(super) struct Comparison {
    pub(super) filter: Arc<DnsFallback>,
    pub(super) primary: Option<Box<WireAnswer>>,
    pub(super) secondary: Option<Box<WireAnswer>>,
}

impl UpstreamRace {
    pub(super) async fn run(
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

pub(super) fn acceptable_upstream_answer(answer: WireAnswer) -> Result<WireAnswer, DnsError> {
    match answer.message.metadata.response_code {
        ResponseCode::ServFail => Err(DnsError::UpstreamFailure("SERVFAIL")),
        ResponseCode::Refused => Err(DnsError::UpstreamFailure("REFUSED")),
        _ => Ok(answer),
    }
}

pub(super) async fn first_upstream_answer(
    set: Picker<WireAnswer, DnsError>,
) -> Result<WireAnswer, DnsError> {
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

pub(super) fn synthetic_response(servers: &[NameServer], req: &Message) -> Option<WireAnswer> {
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

pub(super) async fn resolve_bootstrap_addrs(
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
        .exchange_answer(query, false, || {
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
pub(super) struct BootstrapResolver {
    #[cfg(feature = "embed")]
    pub(super) observer: Arc<mahoro_common::observer::ObserverSlot<QueryObserver>>,
    #[cfg(feature = "embed")]
    pub(super) fake_ipv6: AtomicBool,
    pub(super) servers: Vec<NameServer>,
    pub(super) ipv6: Arc<AtomicBool>,
    pub(super) prefer_h3: bool,
    pub(super) dial_options: Arc<RwLock<DialOptions>>,
    pub(super) cache: Arc<WireCache>,
    pub(super) dhcp: DhcpPool,
    pub(super) doq: DoqPool,
    pub(super) dot: DotPool,
    pub(super) doh3: Doh3Pool,
    pub(super) doh_tcp: DohTcpPool,
    pub(super) doh_plain: DohPlainPool,
}

#[derive(Clone)]
pub(super) struct UpstreamOptions {
    pub(super) bootstrap_query: bool,
    pub(super) timeout: Duration,
    pub(super) dialer: Dialer,
    pub(super) tls: TlsClientOptions,
    pub(super) bootstrap: Arc<BootstrapResolver>,
    pub(super) hosts: Arc<HostsTable>,
    pub(super) router: Option<Arc<dyn UpstreamRouter>>,
    pub(super) host_router: Option<Arc<dyn UpstreamRouter>>,
    pub(super) system_dns: Arc<SystemDns>,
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
