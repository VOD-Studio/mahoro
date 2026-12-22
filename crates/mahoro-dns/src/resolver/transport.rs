//! Concrete DNS upstream wire transports (UDP, TCP, DoT, DoH, DoQ, DoH3, and UDP multi-target).

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use hickory_proto::op::{Header, Message, MessageType};
use hickory_proto::serialize::binary::BinDecodable;
use mahoro_net::dialer::Dialer;
use mahoro_tls::client::{TlsClient, TlsClientOptions};
use tokio::io::AsyncWriteExt;

use super::types::{DnsError, NameServer, NameServerProtocol};
use super::upstream::{
    UpstreamOptions, acceptable_upstream_answer, first_upstream_answer, resolve_bootstrap_addrs,
};
use crate::doh::{DohRequest, DohResponse};
use crate::picker::Picker;
use crate::quic_socket::{QuicSecurity, TlsUpstream, direct_endpoint, routed_endpoint};
use crate::upstream::{DnsStream, FramedDnsQuery, RESPECT_RULES_TAG, UpstreamRouter};
use crate::wire_cache::{AnswerSource, WireAnswer};

pub(super) struct UpstreamDial<'a> {
    pub(super) addrs: &'a [SocketAddr],
    pub(super) host: &'a str,
    pub(super) port: u16,
    pub(super) dialer: &'a Dialer,
    pub(super) route: Option<(&'a dyn UpstreamRouter, &'a str)>,
}

impl UpstreamDial<'_> {
    pub(super) async fn connect(&self) -> Result<Box<dyn DnsStream>, DnsError> {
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

    pub(super) fn resolved_addr(&self) -> Result<SocketAddr, DnsError> {
        self.addrs.first().copied().ok_or_else(|| {
            DnsError::ResolveFailed(format!("unresolved DNS endpoint {}", self.label()))
        })
    }

    pub(super) fn label(&self) -> String {
        self.addrs.first().map_or_else(
            || format!("{}:{}", self.host, self.port),
            ToString::to_string,
        )
    }
}

pub(super) async fn connect_dot(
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

pub(super) async fn exchange_quic_dns<F>(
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

pub(super) fn tls_upstream(server: &NameServer) -> TlsUpstream {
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

pub(super) async fn exchange_preferred_doh(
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

pub(super) async fn exchange_udp_addresses(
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

pub(super) async fn exchange_doh(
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

pub(super) async fn exchange_udp(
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

pub(super) async fn exchange_tcp(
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
