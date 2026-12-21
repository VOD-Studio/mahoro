//! Concrete outbound proxy adapters (`DIRECT`, `REJECT`, `REJECT-DROP`, `PASS`, `HTTP`,
//! `SOCKS5`, `Shadowsocks`, `Trojan`, `VLESS`, `VMess`) and YAML `proxies:` factory parser.
//!
//! Ported from `reference/mihomo/adapter/outbound/`.

use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use hickory_proto::op::Message;
use indexmap::IndexMap;
use mahoro_common::buffer_pool::UDP_RECEIVE_BUFFER_SIZE;
use mahoro_common::constant::LogLevel;
use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_common::safe_path::SafePath;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_common::trojan_ss::TrojanSsOptions;
use mahoro_dns::resolver::{DnsResolver, IpFamily, QueryInitiator, with_query_initiator};
use mahoro_net::dialer::{DEFAULT_TCP_TIMEOUT, DialOptions, TcpConnection};
use mahoro_net::interfaces::{canonical_socket_address, scoped_ipv6_socket};
use mahoro_net::loopback::{LoopbackDetector, LoopbackRegistration, LoopbackRejection};
use mahoro_tls::ca::parse_fingerprint;
use mahoro_tls::client::{TlsClient, TlsClientOptions, connect_with_finalized_hello};
use mahoro_tls::fingerprint;
use mahoro_tls::jls::{FingerprintedJlsClient, JlsClient};
use mahoro_tls::reality::{RealityClient, RealityClientConfig};
use mahoro_tls::record_tls::RecordTlsStream;
use mahoro_transport::grpc::{GrpcClient, GrpcOptions};
use mahoro_transport::h2stream::{Http2Options, close_empty_http2, connect_http2};
use mahoro_transport::http_connect::read_response as read_connect_response;
use mahoro_transport::http1stream::{Http1Options, Http1Stream};
use mahoro_transport::mkcp;
use mahoro_transport::packetaddr::{self, PacketAddr};
use mahoro_transport::restls::RestlsClient;
use mahoro_transport::shadow_tls::{
    V1ClientStream, V2ClientHandshake, V3ClientHandshake, finalize_client_hello,
};
use mahoro_transport::shadowsocks::embedded::EmbeddedCipher;
use mahoro_transport::shadowsocks::shadowstream::LegacyCipher;
use mahoro_transport::shadowsocks::{self, Ss2022Udp, SsCipherKind, SsStream};
use mahoro_transport::simple_obfs::{self, SimpleObfsMode};
use mahoro_transport::socks5::{
    CMD_CONNECT, CMD_UDP_ASSOCIATE, Socks5User, SocksAddr, client_handshake, decode_udp_packet,
    encode_udp_packet,
};
use mahoro_transport::ssr::http_obfs::{HttpMode as SsrHttpMode, HttpObfs as SsrHttpObfs};
use mahoro_transport::ssr::random_head as ssr_random_head;
use mahoro_transport::ssr::tls_ticket::{OVERHEAD as SSR_TLS_OVERHEAD, TlsTicket as SsrTlsTicket};
use mahoro_transport::ssr::{AuthProtocol, SsrAuth};
use mahoro_transport::trojan::{
    self, CMD_TCP as TROJAN_CMD_TCP, KEY_LEN as TROJAN_KEY_LEN, TrojanUdp,
};
use mahoro_transport::uot::{UotClient, UotVersion};
use mahoro_transport::vless::encryption::ClientInstance as VlessEncryptionClient;
use mahoro_transport::vless::vision::{self as vless_vision, VisionStream};
use mahoro_transport::vless::{
    CMD_MUX as VLESS_CMD_MUX, CMD_TCP as VLESS_CMD_TCP, CMD_UDP as VLESS_CMD_UDP,
    FLOW_VISION as VLESS_FLOW_VISION, VlessAddons, VlessStream, map_uuid as map_vless_uuid,
};
use mahoro_transport::vmess::{
    CMD_MUX as VMESS_CMD_MUX, CMD_TCP as VMESS_CMD_TCP, CMD_UDP as VMESS_CMD_UDP,
    VmessDatagramMode, VmessDatagrams, VmessOptions, VmessSecurity, VmessStream,
};
use mahoro_transport::ws::WsOptions;
use mahoro_transport::xudp::Xudp;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext,
    DirectIpPreference, OwnedDatagram, ProxyAdapter, ProxyType, RematchTarget, TrackedDatagram,
    discard_datagram, resolve_direct_udp_target, resolve_udp_target, terminal_stream,
    with_pending_handshake, with_remote_ip,
};

mod anytls;
mod dns;
#[cfg(feature = "proto-easytier")]
mod easytier;
mod ech;
mod gost;
mod hysteria;
mod hysteria2;
#[cfg(any(
    feature = "proto-wireguard",
    feature = "proto-masque",
    feature = "proto-openvpn",
    feature = "proto-zerotier"
))]
mod ip_stack_config;
mod kcptun;
#[cfg(feature = "proto-masque")]
mod masque;
mod mekya;
mod mieru;
#[cfg(feature = "proto-openvpn")]
mod openvpn;
mod quic_socket;
mod rematch;
mod shadowquic;
mod shadowsocks_plugin;
mod sing_mux;
mod snell;
#[cfg(feature = "proto-ssh")]
mod ssh;
mod sudoku;
#[cfg(native_tailscale)]
mod tailscale;
mod tlsmirror;
mod trusttunnel;
mod tuic;
mod websocket;
#[cfg(feature = "proto-wireguard")]
mod wireguard;
mod xhttp;
#[cfg(feature = "proto-zerotier")]
mod zerotier;

/// Resolves a destination `(host_or_ip, port)` into one or more [`SocketAddr`] targets.
async fn resolve_target_addrs(
    host: &str,
    ip: Option<std::net::IpAddr>,
    port: u16,
    resolver: &DnsResolver,
) -> io::Result<Vec<SocketAddr>> {
    if let Some(addr_ip) = ip {
        return Ok(vec![SocketAddr::new(addr_ip, port)]);
    }
    if let Ok(parsed) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![SocketAddr::new(parsed, port)]);
    }
    if host.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination has neither IP nor host",
        ));
    }
    let resolved = resolver
        .resolve_real_ip(host)
        .await
        .map_err(io::Error::other)?;
    Ok(resolved
        .ips
        .into_iter()
        .map(|addr| SocketAddr::new(addr, port))
        .collect())
}

// 未配置 proxy-server-nameserver 时，代理与业务复用同一个 resolver，不能按对象推断发起方。
async fn proxy_query<T>(lookup: impl Future<Output = T>) -> T {
    with_query_initiator(QueryInitiator::Proxy, lookup).await
}

async fn resolve_proxy_addrs(
    host: &str,
    port: u16,
    family: Option<IpFamily>,
    resolver: &DnsResolver,
) -> io::Result<Vec<SocketAddr>> {
    let Some(family) = family else {
        return proxy_query(resolve_target_addrs(
            host,
            None,
            port,
            resolver.proxy_server(),
        ))
        .await;
    };
    Ok(resolver
        .resolve_proxy_host(host, Some(family))
        .await
        .map_err(io::Error::other)?
        .ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip.to_canonical(), port))
        .collect())
}

async fn resolve_proxy_peer(
    host: &str,
    port: u16,
    preference: DirectIpPreference,
    resolver: &DnsResolver,
) -> io::Result<SocketAddr> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip.to_canonical(), port));
    }
    resolver
        .resolve_proxy_host(host, preference.only())
        .await
        .map_err(io::Error::other)?
        .choose_socket_addr(preference.preferred().unwrap_or(IpFamily::V4), port)
        .ok_or_else(|| io::Error::other("UDP destination did not resolve"))
}

fn metadata_to_socks_addr(metadata: &Metadata) -> io::Result<SocksAddr> {
    if !metadata.host.is_empty() {
        Ok(SocksAddr::parse_host_port(
            &metadata.host,
            metadata.dst_port,
        ))
    } else if let Some(ip) = metadata.dst_ip {
        Ok(SocksAddr::from_socket_addr(SocketAddr::new(
            ip,
            metadata.dst_port,
        )))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "metadata has neither host nor dst_ip",
        ))
    }
}

/// Optional stream transport wrapper (`tcp`, `ws`, `httpupgrade`, `http`, `h2`, `grpc`, or `xhttp`).
#[derive(Debug, Clone, Default)]
pub enum StreamNetwork {
    #[default]
    Tcp,
    Ws(WsOptions),
    HttpUpgrade(WsOptions),
    Http1(Http1Options),
    Http2(Http2Options),
    Grpc {
        client: Arc<GrpcClient>,
        authority: String,
    },
    Xhttp(Arc<xhttp::Network>),
}

#[derive(Clone, Copy)]
struct StreamTls<'a> {
    options: &'a TlsClientOptions,
    layer: &'a TlsLayer,
    /// The carrier is a WebSocket or HTTPUpgrade handshake.
    websocket: bool,
}

#[derive(Debug)]
enum TlsLayer {
    Standard,
    ShadowTls(ShadowTlsClient),
    Restls(RestlsClient),
    Jls(JlsTransport),
    Reality(RealityClient),
    TlsMirror(tlsmirror::Client),
}

#[derive(Debug)]
enum JlsTransport {
    Standard(JlsClient),
    Fingerprinted(FingerprintedJlsClient),
}

impl JlsTransport {
    async fn connect(
        &self,
        stream: BoxedStream,
        ctx: &DialContext,
    ) -> io::Result<(BoxedStream, bool)> {
        match self {
            Self::Standard(client) => {
                let stream = client.connect(stream).await?;
                let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                Ok((Box::new(stream), h2))
            }
            Self::Fingerprinted(client) => {
                let stream = client
                    .connect(stream, ctx.custom_trust_certificates())
                    .await?;
                let h2 = stream.alpn_protocol() == Some(b"h2");
                Ok((Box::new(stream), h2))
            }
        }
    }
}

impl<'a> From<&'a TlsClientOptions> for StreamTls<'a> {
    fn from(options: &'a TlsClientOptions) -> Self {
        Self {
            options,
            layer: &TlsLayer::Standard,
            websocket: false,
        }
    }
}

enum ShadowTlsClient {
    V1,
    V2(String),
    V3(String),
}

impl ShadowTlsClient {
    fn new(version: i64, password: String) -> Result<Self, String> {
        match version {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2(password)),
            3 => Ok(Self::V3(password)),
            _ => Err(format!("shadow-tls: unknown protocol version: {version}")),
        }
    }
}

impl std::fmt::Debug for ShadowTlsClient {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.write_str(match self {
            Self::V1 => "ShadowTlsClient::V1",
            Self::V2(_) => "ShadowTlsClient::V2",
            Self::V3(_) => "ShadowTlsClient::V3",
        })
    }
}

#[derive(Clone, Debug)]
struct ClientKeyFiles {
    home: PathBuf,
    certificate: PathBuf,
    private_key: PathBuf,
}

impl ClientKeyFiles {
    fn configure(
        tls: &mut TlsClientOptions,
        home: &Path,
        certificate: Option<String>,
        private_key: Option<String>,
        kind: &str,
    ) -> Result<Option<Self>, String> {
        match (
            certificate.filter(|pem| !pem.is_empty()),
            private_key.filter(|pem| !pem.is_empty()),
        ) {
            (Some(certificate), Some(private_key)) => {
                if certificate.contains("-----BEGIN ") || private_key.contains("-----BEGIN ") {
                    tls.client_cert_pem = Some(certificate);
                    tls.client_key_pem = Some(private_key);
                    Ok(None)
                } else {
                    Ok(Some(Self {
                        home: home.to_owned(),
                        certificate: PathBuf::from(certificate),
                        private_key: PathBuf::from(private_key),
                    }))
                }
            }
            (None, None) => Ok(None),
            _ => Err(format!(
                "{kind} certificate and private-key must both be set"
            )),
        }
    }

    fn read(self) -> io::Result<(String, String)> {
        let resolve = |path: &Path| {
            SafePath::new(&self.home, path)
                .and_then(|file| file.checked_path())
                .map_err(io::Error::other)
        };
        let certificate = resolve(&self.certificate)?;
        let key = resolve(&self.private_key)?;
        let pem = |path: &Path| {
            std::fs::read_to_string(path).map_err(|error| {
                io::Error::new(error.kind(), format!("read {}: {error}", path.display()))
            })
        };
        Ok((pem(&certificate)?, pem(&key)?))
    }

    async fn tls_options<'a>(
        tls: &'a TlsClientOptions,
        files: Option<&Self>,
    ) -> io::Result<Cow<'a, TlsClientOptions>> {
        let Some(files) = files.cloned() else {
            return Ok(Cow::Borrowed(tls));
        };
        let (certificate, key) = tokio::task::spawn_blocking(move || files.read())
            .await
            .map_err(io::Error::other)??;
        let mut tls = tls.clone();
        tls.client_cert_pem = Some(certificate);
        tls.client_key_pem = Some(key);
        Ok(Cow::Owned(tls))
    }
}

async fn dial_server_transport(
    server: &str,
    port: u16,
    tls: Option<StreamTls<'_>>,
    require_h2_alpn: bool,
    ctx: &DialContext,
) -> io::Result<(BoxedStream, Option<IpAddr>)> {
    let transport = dial_server_with_alpn(server, port, tls, require_h2_alpn, ctx).await?;
    Ok((transport.stream, transport.peer))
}

struct ServerTransport {
    stream: BoxedStream,
    peer: Option<IpAddr>,
    tls_h2: Option<bool>,
}

async fn dial_server_with_alpn(
    server: &str,
    port: u16,
    tls: Option<StreamTls<'_>>,
    require_h2_alpn: bool,
    ctx: &DialContext,
) -> io::Result<ServerTransport> {
    let tcp = if let Some(stream) = ctx.dial_via_proxy(server, port).await? {
        stream
    } else {
        let addrs = resolve_proxy_addrs(server, port, None, &ctx.resolver).await?;
        let tcp = ctx.dialer.dial_tcp_concurrent(&addrs, None).await?;
        ctx.capture_brutal_socket(&tcp);
        Box::new(tcp)
    };
    wrap_server_tls(tcp, server, tls, require_h2_alpn, ctx).await
}

async fn wrap_server_tls(
    tcp: BoxedStream,
    server: &str,
    tls: Option<StreamTls<'_>>,
    require_h2_alpn: bool,
    ctx: &DialContext,
) -> io::Result<ServerTransport> {
    let peer = tcp.as_ref().remote_ip();

    let (stream, tls_h2): (BoxedStream, _) = if let Some(tls) = tls {
        if let TlsLayer::Jls(jls) = tls.layer {
            let (stream, h2) = jls.connect(tcp, ctx).await?;
            if require_h2_alpn && !h2 {
                return Err(io::Error::other("gRPC proxy did not negotiate h2 ALPN"));
            }
            return Ok(ServerTransport {
                stream,
                peer,
                tls_h2: Some(h2),
            });
        }
        if let TlsLayer::Reality(reality) = tls.layer {
            let server_name = tls
                .options
                .server_name
                .as_deref()
                .filter(|name| !name.is_empty())
                .unwrap_or(server);
            let mut custom_ca = tls.options.custom_ca_pems.clone();
            custom_ca.extend_from_slice(ctx.custom_trust_certificates());
            let stream = reality
                .connect(
                    tcp,
                    server_name,
                    tls.options.client_fingerprint.as_deref(),
                    &custom_ca,
                )
                .await?;
            return Ok(ServerTransport {
                stream: Box::new(stream),
                peer,
                tls_h2: None,
            });
        }
        if let TlsLayer::Restls(restls) = tls.layer {
            let roots = ctx.custom_trust_certificates();
            let options = if roots.is_empty() {
                Cow::Borrowed(tls.options)
            } else {
                let mut options = tls.options.clone();
                options.custom_ca_pems.extend_from_slice(roots);
                Cow::Owned(options)
            };
            let stream = restls.connect(tcp, &options, server).await?;
            return Ok(ServerTransport {
                stream: Box::new(stream),
                peer,
                tls_h2: None,
            });
        }
        if let TlsLayer::TlsMirror(client) = tls.layer {
            let stream = client.connect(tcp, tls.options, server, ctx).await?;
            return Ok(ServerTransport {
                stream,
                peer,
                tls_h2: None,
            });
        }
        if let TlsLayer::ShadowTls(shadow_tls) = tls.layer {
            // Mihomo's ShadowTLS cover handshakes use the global pool on every carrier.
            let roots = ctx.custom_trust_certificates();
            let options = if !roots.is_empty() {
                let mut options = tls.options.clone();
                options.custom_ca_pems.extend_from_slice(roots);
                Cow::Owned(options)
            } else {
                Cow::Borrowed(tls.options)
            };
            let stream: BoxedStream = match shadow_tls {
                ShadowTlsClient::V1 => {
                    let client = TlsClient::new_tls12(&options).map_err(io::Error::other)?;
                    let stream = client
                        .connect(V1ClientStream::new(tcp), server)
                        .await
                        .map_err(io::Error::other)?;
                    stream.into_inner().0.into_inner()
                }
                ShadowTlsClient::V2(password) => {
                    connect_shadow_tls_v2(tcp, &options, server, password.as_bytes()).await?
                }
                ShadowTlsClient::V3(password) => {
                    let carrier = V3ClientHandshake::new(tcp, password.as_bytes());
                    let password = password.clone();
                    let stream =
                        connect_with_finalized_hello(carrier, &options, server, move |hello| {
                            finalize_client_hello(hello, password.as_bytes())
                        })
                        .await
                        .map_err(io::Error::other)?;
                    Box::new(stream.into_stream()?)
                }
            };
            return Ok(ServerTransport {
                stream,
                peer,
                tls_h2: None,
            });
        }
        let (stream, h2) = connect_standard_tls(
            tcp,
            tls.options,
            server,
            require_h2_alpn,
            tls.websocket,
            ctx,
        )
        .await?;
        (stream, Some(h2))
    } else {
        (tcp, None)
    };
    Ok(ServerTransport {
        stream,
        peer,
        tls_h2,
    })
}

async fn connect_shadow_tls_v2(
    tcp: BoxedStream,
    options: &TlsClientOptions,
    server: &str,
    password: &[u8],
) -> io::Result<BoxedStream> {
    let handshake = V2ClientHandshake::new(tcp, password);
    if options
        .client_fingerprint
        .as_deref()
        .is_some_and(fingerprint::supported)
    {
        let (stream, mut tls) = fingerprint::connect_shadow_tls_v2(handshake, options, server)
            .await
            .map_err(|(error, _)| io::Error::other(error))?
            .into_inner();
        return Ok(Box::new(stream.into_stream(move |mut record| {
            while !record.is_empty() {
                if !matches!(tls.read_tls(&mut record), Ok(count) if count != 0) {
                    return false;
                }
            }
            tls.process_new_packets().is_ok()
        })));
    }
    let client = TlsClient::new(options).map_err(io::Error::other)?;
    let (stream, mut tls) = client
        .connect(handshake, server)
        .await
        .map_err(io::Error::other)?
        .into_inner();
    Ok(Box::new(stream.into_stream(move |mut record| {
        while !record.is_empty() {
            if !matches!(tls.read_tls(&mut record), Ok(count) if count != 0) {
                return false;
            }
        }
        tls.process_new_packets().is_ok()
    })))
}

async fn connect_standard_tls(
    stream: BoxedStream,
    options: &TlsClientOptions,
    server: &str,
    require_h2_alpn: bool,
    websocket: bool,
    ctx: &DialContext,
) -> io::Result<(BoxedStream, bool)> {
    let mut options = ech::resolve(options, server, ctx).await?.into_owned();
    options
        .custom_ca_pems
        .extend_from_slice(ctx.custom_trust_certificates());
    let negotiated_h2 = |alpn: Option<&[u8]>| {
        let h2 = alpn == Some(b"h2");
        if require_h2_alpn && !h2 {
            let protocol = String::from_utf8_lossy(alpn.unwrap_or_default());
            return Err(io::Error::other(format!(
                "http2: unexpected ALPN protocol {protocol}, want h2"
            )));
        }
        Ok(h2)
    };
    if options
        .client_fingerprint
        .as_deref()
        .is_some_and(fingerprint::supported)
    {
        // As in Mihomo's uTLS client, the preset controls ClientHello ALPN.
        // WebSocket carriers offer only HTTP/1.1. Gun checks the peer's selection.
        let stream = if websocket {
            fingerprint::connect_websocket(stream, &options, server).await
        } else {
            fingerprint::connect(stream, &options, server, false).await
        }
        .map_err(|(error, _)| io::Error::other(error))?;
        let h2 = negotiated_h2(stream.alpn_protocol())?;
        return Ok((Box::new(stream), h2));
    }
    let stream = TlsClient::cached(&options)
        .map_err(io::Error::other)?
        .connect(stream, server)
        .await
        .map_err(io::Error::other)?;
    let h2 = negotiated_h2(stream.get_ref().1.alpn_protocol())?;
    Ok((Box::new(stream), h2))
}

fn stream_alpn(network: &StreamNetwork, wrapped_tls: bool) -> Option<&'static str> {
    match network {
        StreamNetwork::Http2(_) | StreamNetwork::Grpc { .. } => Some("h2"),
        StreamNetwork::Ws(_) | StreamNetwork::HttpUpgrade(_) if wrapped_tls => Some("http/1.1"),
        _ => None,
    }
}

/// Dials the configured peer over TCP and applies its TLS and stream transport.
async fn dial_server_stream(
    server: &str,
    port: u16,
    tls: Option<StreamTls<'_>>,
    network: &StreamNetwork,
    ctx: &DialContext,
) -> io::Result<BoxedStream> {
    if matches!(network, StreamNetwork::Xhttp(_)) {
        return Err(io::Error::other("XHTTP is only available for VLESS"));
    }
    let context;
    let ctx = if matches!(
        network,
        StreamNetwork::Grpc { .. } | StreamNetwork::Http2(_)
    ) {
        context = ctx.without_brutal_socket();
        context.as_ref()
    } else {
        ctx
    };
    let alpn = stream_alpn(
        network,
        tls.is_some_and(|tls| !matches!(tls.layer, TlsLayer::Standard | TlsLayer::TlsMirror(_))),
    );
    let override_options = tls.zip(alpn).map(|(tls, protocol)| {
        let mut options = tls.options.clone();
        options.alpn = vec![protocol.to_owned()];
        options
    });
    let tls = tls.map(|tls| StreamTls {
        options: override_options.as_ref().unwrap_or(tls.options),
        websocket: matches!(
            network,
            StreamNetwork::Ws(_) | StreamNetwork::HttpUpgrade(_)
        ),
        ..tls
    });
    if let StreamNetwork::Grpc { client, authority } = network {
        // The control dial can run while the main pool is opening its TLS carrier.
        let control = ctx.enrollment.map(|_| client.independent());
        let client = control.as_ref().unwrap_or(client);
        let (mut stream, peer) = tokio::time::timeout(
            DEFAULT_TCP_TIMEOUT,
            client.open(authority, || {
                dial_server_transport(server, port, tls, true, ctx)
            }),
        )
        .await??;
        if let Some(control) = control {
            stream.keep_client(control);
        }
        return Ok(with_remote_ip(Box::new(stream), peer));
    }
    let (mut stream, peer) = dial_server_transport(server, port, tls, false, ctx).await?;

    if let StreamNetwork::Ws(options) | StreamNetwork::HttpUpgrade(options) = network
        && options.max_early_data != 0
    {
        let raw = matches!(network, StreamNetwork::HttpUpgrade(_));
        let stream = websocket::EarlyWebSocket::new(stream, options.clone(), raw);
        return Ok(with_pending_handshake(Box::new(stream), peer));
    }
    stream = match network {
        StreamNetwork::Tcp => stream,
        StreamNetwork::Ws(ws_opts) => websocket::connect(stream, ws_opts, false).await?,
        StreamNetwork::HttpUpgrade(ws_opts) => websocket::connect(stream, ws_opts, true).await?,
        StreamNetwork::Http1(options) => Box::new(Http1Stream::new(stream, server, options)?),
        StreamNetwork::Http2(options) => Box::new(
            tokio::time::timeout(DEFAULT_TCP_TIMEOUT, connect_http2(stream, options)).await??,
        ),
        StreamNetwork::Grpc { .. } | StreamNetwork::Xhttp(_) => unreachable!(),
    };

    Ok(with_remote_ip(stream, peer))
}

// =============================================================================
// Built-in Adapters: DIRECT / REJECT / REJECT-DROP / PASS / COMPATIBLE
// =============================================================================

/// Direct outbound (`DIRECT`).
#[derive(Debug)]
pub struct DirectAdapter {
    name: String,
    kind: ProxyType,
    config: DirectConfig,
    delays: DelayStore,
    loopback: Option<LoopbackDetector>,
}

#[derive(Debug, Default)]
struct DirectConfig {
    interface: Option<String>,
    routing_mark: Option<u32>,
    ip_preference: DirectIpPreference,
}

impl DirectAdapter {
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(
            "DIRECT".to_owned(),
            ProxyType::Direct,
            DirectConfig::default(),
        )
    }

    pub fn compatible() -> Self {
        Self::with_config(
            "COMPATIBLE".to_owned(),
            ProxyType::Compatible,
            DirectConfig::default(),
        )
    }

    fn with_config(name: String, kind: ProxyType, config: DirectConfig) -> Self {
        Self {
            name,
            kind,
            config,
            delays: DelayStore::new(),
            loopback: LoopbackDetector::from_environment(),
        }
    }

    fn socket_options(&self, ctx: &DialContext, skip_interface: bool) -> Option<DialOptions> {
        let defaults = ctx.dialer.default_options();
        if self.config.interface.is_none()
            && self.config.routing_mark.is_none()
            && !(skip_interface && defaults.interface_name.is_some())
        {
            return None;
        }
        let mut options = defaults.clone();
        options.routing_mark = self.config.routing_mark.or(options.routing_mark);
        options.interface_name = if skip_interface {
            None
        } else {
            self.config.interface.clone().or(options.interface_name)
        };
        Some(options)
    }

    async fn tcp_targets(
        &self,
        metadata: &Metadata,
        ctx: &DialContext,
    ) -> io::Result<Vec<SocketAddr>> {
        let direct = ctx.resolver.direct();
        let ip = metadata.dst_ip.filter(|_| {
            direct.is_none()
                || metadata.host.is_empty()
                || metadata.inbound_type == InboundType::Inner
        });
        let resolver = direct.unwrap_or(&ctx.resolver);
        let preference = self.config.ip_preference;
        let addrs = if let Some(family) = preference.only() {
            let host = ip.map_or_else(|| metadata.host.clone(), |ip| ip.to_string());
            resolver
                .resolve_real_ip_family(&host, family)
                .await
                .map_err(io::Error::other)?
                .socket_addrs(metadata.dst_port)
                .map(canonical_socket_address)
                .collect()
        } else if ip.is_none() && !metadata.host.is_empty() {
            resolver
                .resolve_real_ip(&metadata.host)
                .await
                .map_err(io::Error::other)?
                .socket_addrs(metadata.dst_port)
                .collect()
        } else {
            resolve_target_addrs(&metadata.host, ip, metadata.dst_port, resolver).await?
        };
        if ip.is_some()
            && let Some(scope) = metadata.scoped_destination()
        {
            return Ok(vec![scoped_ipv6_socket(
                scope.address,
                &scope.zone,
                metadata.dst_port,
            )]);
        }
        Ok(addrs)
    }
}

impl Default for DirectAdapter {
    fn default() -> Self {
        Self::new()
    }
}

struct DirectDatagram {
    // Release loopback tracking before the underlying socket closes.
    _registration: Option<LoopbackRegistration<u16>>,
    socket: UdpSocket,
    dual_stack: bool,
}

impl DatagramSocket for DirectDatagram {
    fn recv_owned(&self) -> Option<BoxFuture<'_, io::Result<OwnedDatagram>>> {
        thread_local! {
            static SCRATCH: std::cell::RefCell<Vec<u8>> =
                std::cell::RefCell::new(vec![0; UDP_RECEIVE_BUFFER_SIZE]);
        }
        Some(Box::pin(std::future::poll_fn(|cx| {
            // Never hold the scratch borrow across Pending or expose a prior
            // datagram's tail. The task can resume on another worker.
            SCRATCH.with_borrow_mut(|storage| {
                let mut buf = ReadBuf::new(storage);
                let peer = std::task::ready!(self.socket.poll_recv_from(cx, &mut buf))?;
                Poll::Ready(Ok((buf.filled().to_vec(), canonical_socket_address(peer))))
            })
        })))
    }

    fn recv_buffer_size(&self) -> usize {
        UDP_RECEIVE_BUFFER_SIZE
    }

    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        let target = match target {
            SocketAddr::V4(addr) if self.dual_stack => {
                SocketAddrV6::new(addr.ip().to_ipv6_mapped(), addr.port(), 0, 0).into()
            }
            _ => target,
        };
        Box::pin(async move { self.socket.send_to(payload, target).await })
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let limit = buffer.len().min(self.recv_buffer_size());
            let (len, source) = self.socket.recv_from(&mut buffer[..limit]).await?;
            Ok((len, canonical_socket_address(source)))
        })
    }
}

struct DatagramRelay {
    socket: Box<dyn DatagramSocket>,
    address: SocketAddr,
}

impl DatagramRelay {
    async fn bind(address: SocketAddr, ctx: &DialContext) -> io::Result<Self> {
        let socket = match ctx.dial_datagram_via_proxy(address).await? {
            Some(socket) => socket,
            None => {
                let local = match address {
                    SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                    SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
                };
                Box::new(DirectDatagram {
                    socket: ctx.dialer.bind_udp_for(local, address, None)?,
                    dual_stack: false,
                    _registration: None,
                })
            }
        };
        Ok(Self { socket, address })
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.socket.send_to(packet, self.address).await?;
        Ok(())
    }

    async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let (size, peer) = self.socket.recv_from(buffer).await?;
            if peer == self.address {
                return Ok(size);
            }
        }
    }
}

impl mkcp::Datagram for DatagramRelay {
    fn send<'a>(&'a self, payload: &'a [u8]) -> BoxFuture<'a, io::Result<usize>> {
        self.socket.send_to(payload, self.address)
    }

    fn recv<'a>(&'a self, buffer: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(DatagramRelay::recv(self, buffer))
    }
}

pub(crate) struct DirectStream {
    _registration: LoopbackRegistration<SocketAddr>,
    stream: TcpConnection,
}

impl DirectStream {
    pub(crate) fn as_tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        self.stream.as_tcp_stream()
    }
}

impl AsyncRead for DirectStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for DirectStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

fn reject_loopback(metadata: &Metadata) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        LoopbackRejection(metadata.remote_address()),
    )
}

impl ProxyAdapter for DirectAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        self.kind
    }
    fn support_udp(&self) -> bool {
        true
    }
    fn is_l3_protocol(&self, _metadata: &Metadata) -> bool {
        true
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            if let (Some(detector), Some(ip)) = (&self.loopback, metadata.src_ip)
                && detector
                    .is_tcp_loopback(
                        SocketAddr::new(ip, metadata.src_port),
                        metadata
                            .in_ip
                            .map(|ip| SocketAddr::new(ip, metadata.in_port)),
                    )
                    .await?
            {
                return Err(reject_loopback(metadata));
            }
            let addrs =
                with_query_initiator(QueryInitiator::Direct, self.tcp_targets(metadata, ctx))
                    .await?;
            let preference = self.config.ip_preference;
            let pending = self
                .loopback
                .as_ref()
                .map(|detector| detector.begin_tcp(&addrs));
            let options = self.socket_options(ctx, false);
            let tcp = if let Some(family) = preference.preferred() {
                ctx.dialer
                    .dial_tcp_preferred(&addrs, family == IpFamily::V6, options.as_ref())
                    .await?
            } else {
                ctx.dialer
                    .dial_tcp_concurrent(&addrs, options.as_ref())
                    .await?
            };
            ctx.capture_brutal_socket(&tcp);
            if let (Some(detector), Ok(addr)) = (&self.loopback, tcp.local_addr()) {
                let peer = tcp.peer_addr().ip().to_canonical();
                let pending_handshake = tcp.needs_handshake();
                let tracked = DirectStream {
                    _registration: detector.register_tcp(addr),
                    stream: tcp,
                };
                drop(pending);
                if pending_handshake {
                    return Ok(with_pending_handshake(Box::new(tracked), Some(peer)));
                }
                return Ok(with_remote_ip(Box::new(tracked), Some(peer)));
            }
            Ok(Box::new(tcp) as BoxedStream)
        })
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            if let (Some(detector), Some(ip)) = (&self.loopback, metadata.src_ip)
                && detector.is_udp_loopback(SocketAddr::new(ip, metadata.src_port))?
            {
                return Err(reject_loopback(metadata));
            }
            let target = with_query_initiator(
                QueryInitiator::Direct,
                resolve_direct_udp_target(
                    ctx.resolver.direct().unwrap_or(&ctx.resolver),
                    metadata,
                    self.config.ip_preference,
                ),
            )
            .await?;
            let options = self.socket_options(ctx, target.ip().is_loopback());
            let bind_socket = || -> io::Result<(tokio::net::UdpSocket, bool)> {
                match ctx.dialer.bind_udp_for(
                    (Ipv6Addr::UNSPECIFIED, 0).into(),
                    target,
                    options.as_ref(),
                ) {
                    Ok(socket) => Ok((socket, true)),
                    Err(_) if target.is_ipv4() => Ok((
                        ctx.dialer.bind_udp_for(
                            (Ipv4Addr::UNSPECIFIED, 0).into(),
                            target,
                            options.as_ref(),
                        )?,
                        false,
                    )),
                    Err(err) => Err(err),
                }
            };
            let (socket, dual_stack) = {
                let first = bind_socket()?;
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                if metadata.src_port != 0
                    && first
                        .0
                        .local_addr()
                        .is_ok_and(|addr| addr.port() == metadata.src_port)
                {
                    // Keep the colliding socket open while rebinding so the kernel cannot
                    // assign the session's source port again and cause a TUN UDP self-loop.
                    let _conflict = first;
                    bind_socket()?
                } else {
                    first
                }
                #[cfg(not(any(target_os = "macos", target_os = "ios")))]
                {
                    first
                }
            };
            let registration = self.loopback.as_ref().and_then(|detector| {
                socket
                    .local_addr()
                    .ok()
                    .map(|addr| detector.register_udp(addr.port()))
            });
            Ok(TrackedDatagram {
                socket: Box::new(DirectDatagram {
                    _registration: registration,
                    socket,
                    dual_stack,
                }),
                destination: target,
                direct_ip_preference: Some(self.config.ip_preference),
                chain: crate::adapter::display_chain(self.name()),
                provider_chain: crate::adapter::provider_chain(self.provider_name()),
                remote_destination: String::new(),
            })
        })
    }
    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
}

/// Reject outbound (`REJECT`, `REJECT-DROP`, `PASS`).
#[derive(Debug)]
pub struct RejectAdapter {
    name: String,
    kind: ProxyType,
    delays: DelayStore,
}

impl RejectAdapter {
    #[must_use]
    pub fn reject() -> Self {
        Self::named("REJECT".to_owned())
    }

    fn named(name: String) -> Self {
        Self {
            name,
            kind: ProxyType::Reject,
            delays: DelayStore::new(),
        }
    }

    #[must_use]
    pub fn reject_drop() -> Self {
        Self {
            name: "REJECT-DROP".to_string(),
            kind: ProxyType::RejectDrop,
            delays: DelayStore::new(),
        }
    }

    #[must_use]
    pub fn pass() -> Self {
        Self {
            name: "PASS".to_string(),
            kind: ProxyType::Pass,
            delays: DelayStore::new(),
        }
    }
    pub fn pass_rule() -> Self {
        Self {
            name: "PASS-RULE".to_owned(),
            kind: ProxyType::PassRule,
            delays: DelayStore::new(),
        }
    }
}

impl ProxyAdapter for RejectAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        self.kind
    }
    fn support_udp(&self) -> bool {
        true
    }
    fn dial_tcp<'a>(
        &'a self,
        _metadata: &'a Metadata,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async {
            let delay = (self.kind == ProxyType::RejectDrop).then(|| 12 * DEFAULT_TCP_TIMEOUT);
            Ok(terminal_stream(delay))
        })
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async {
            let ip = metadata.dst_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            Ok(discard_datagram(
                self,
                SocketAddr::new(ip, metadata.dst_port),
            ))
        })
    }
    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
}

// =============================================================================
// HTTP CONNECT Outbound
// =============================================================================

#[derive(Debug)]
pub struct HttpAdapter {
    name: String,
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    tls: Option<TlsClientOptions>,
    headers: Vec<(String, String)>,
    delays: DelayStore,
}

impl HttpAdapter {
    #[must_use]
    pub fn new(
        name: String,
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        tls: Option<TlsClientOptions>,
        headers: Vec<(String, String)>,
    ) -> Self {
        Self {
            name,
            server,
            port,
            username,
            password,
            tls,
            headers,
            delays: DelayStore::new(),
        }
    }

    /// Checks the configured HTTP CONNECT header map during configuration validation.
    pub fn validate_headers(config: &StructureDecoder<'_>) -> Result<(), String> {
        parse_http_connect_headers(config).map(|_| ())
    }

    fn connect_request(&self, authority: &str) -> io::Result<String> {
        let mut headers = IndexMap::from([
            ("Host", authority),
            ("User-Agent", "Go-http-client/1.1"),
            ("Proxy-Connection", "Keep-Alive"),
        ]);
        for (name, value) in &self.headers {
            http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid HTTP outbound header name {name:?}"),
                )
            })?;
            http::HeaderValue::from_bytes(value.as_bytes()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid HTTP outbound header value for {name:?}"),
                )
            })?;
            headers.insert(name.as_str(), value.as_str());
        }
        let authorization = self
            .username
            .as_deref()
            .zip(self.password.as_deref())
            .filter(|(user, password)| !user.is_empty() && !password.is_empty())
            .map(|(user, password)| {
                let credentials = BASE64_STD.encode(format!("{user}:{password}"));
                format!("Basic {credentials}")
            });
        if let Some(authorization) = authorization.as_deref() {
            headers.insert("Proxy-Authorization", authorization);
        }

        let mut request = format!("CONNECT {authority} HTTP/1.1\r\n");
        for (name, value) in headers {
            request.push_str(name);
            request.push_str(": ");
            request.push_str(value);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        Ok(request)
    }
}

fn parse_http_connect_headers(
    config: &StructureDecoder<'_>,
) -> Result<Vec<(String, String)>, String> {
    let headers = match config.get("headers") {
        None | Some(DynValue::Null) => return Ok(Vec::new()),
        Some(DynValue::Map(headers)) => headers,
        Some(value) => {
            let kind = match value {
                DynValue::Seq(_) => "slice",
                _ => http_header_value_type(value),
            };
            return Err(format!("'headers' expected a map, got '{kind}'"));
        }
    };
    let decoded = StructureDecoder::new_weak(headers);
    headers
        .iter()
        .map(|(name, raw)| {
            if matches!(raw, DynValue::Null) {
                return Err(format!("filed headers[{name}] invalid"));
            }
            let value = decoded.get_string(name).map_err(|_| {
                format!(
                    "'headers[{name}]' expected type 'string', got unconvertible type '{}'",
                    http_header_value_type(raw),
                )
            })?;
            Ok((name.clone(), value))
        })
        .collect()
}

fn http_header_value_type(value: &DynValue) -> &'static str {
    match value {
        DynValue::Null => "nil",
        DynValue::Bool(_) => "bool",
        DynValue::Int(_) => "int",
        DynValue::Uint(_) => "uint64",
        DynValue::Float(_) => "float64",
        DynValue::String(_) | DynValue::ByteString(_) => "string",
        DynValue::Seq(_) => "[]interface {}",
        DynValue::Map(_) => "map[string]interface {}",
    }
}

impl ProxyAdapter for HttpAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::Http
    }
    fn support_udp(&self) -> bool {
        false
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let request = self.connect_request(&metadata.remote_address())?;
            let mut stream = dial_server_stream(
                &self.server,
                self.port,
                self.tls.as_ref().map(StreamTls::from),
                &StreamNetwork::Tcp,
                ctx,
            )
            .await?;

            stream.write_all(request.as_bytes()).await?;
            stream.flush().await?;

            let mut reader = BufReader::with_capacity(4096, stream);
            let response = read_connect_response(&mut reader).await?;
            let error = match response.status_code {
                200 => None,
                407 => Some("HTTP need auth".to_owned()),
                405 => Some("CONNECT method not allowed by proxy".to_owned()),
                code if code >= 500 => Some(match response.reason {
                    Some(reason) => format!("{code} {reason}"),
                    None => code.to_string(),
                }),
                code => Some(format!("can not connect remote err code: {code}")),
            };
            if let Some(error) = error {
                return Err(io::Error::new(io::ErrorKind::ConnectionRefused, error));
            }

            if reader.buffer().is_empty() {
                Ok(reader.into_inner())
            } else {
                let peer = reader.get_ref().as_ref().remote_ip();
                Ok(with_remote_ip(Box::new(reader), peer))
            }
        })
    }
    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
    fn alive(&self) -> bool {
        self.delays.alive()
    }
}

// =============================================================================
// SOCKS5 Outbound
// =============================================================================

#[derive(Debug)]
pub struct Socks5Adapter {
    name: String,
    server: String,
    port: u16,
    user: Option<Socks5User>,
    tls: Option<TlsClientOptions>,
    udp: bool,
    delays: DelayStore,
}

impl Socks5Adapter {
    #[must_use]
    pub fn new(
        name: String,
        server: String,
        port: u16,
        user: Option<Socks5User>,
        tls: Option<TlsClientOptions>,
        udp: bool,
    ) -> Self {
        Self {
            name,
            server,
            port,
            user,
            tls,
            udp,
            delays: DelayStore::new(),
        }
    }

    async fn connect(&self, ctx: &DialContext) -> io::Result<BoxedStream> {
        dial_server_stream(
            &self.server,
            self.port,
            self.tls.as_ref().map(StreamTls::from),
            &StreamNetwork::Tcp,
            ctx,
        )
        .await
    }

    async fn relay_address(&self, reply: SocksAddr, ctx: &DialContext) -> io::Result<SocketAddr> {
        let address = reply.to_socket_addr().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SOCKS5 UDP relay address",
            )
        })?;
        let mut ip = address.ip().to_canonical();
        if ip.is_unspecified() {
            ip = match self.server.parse::<IpAddr>() {
                Ok(ip) => ip,
                Err(_) => ctx
                    .resolver
                    .resolve_proxy_host(&self.server, None)
                    .await
                    .map_err(io::Error::other)?
                    .choose_ip(IpFamily::V4)
                    .ok_or_else(|| io::Error::other("SOCKS5 UDP relay server did not resolve"))?,
            };
        }
        Ok(SocketAddr::new(ip.to_canonical(), address.port()))
    }
}

struct Socks5Datagram {
    control: Mutex<BoxedStream>,
    relay: DatagramRelay,
}

impl DatagramSocket for Socks5Datagram {
    fn recv_buffer_size(&self) -> usize {
        self.relay.socket.recv_buffer_size()
    }

    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let packet = encode_udp_packet(&SocksAddr::from_socket_addr(target), payload)?;
            self.relay.send(&packet).await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let control_closed = async {
                let mut control = self.control.lock().await;
                tokio::io::copy(&mut *control, &mut tokio::io::sink()).await?;
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "SOCKS5 UDP control stream closed",
                ))
            };
            let size = tokio::select! {
                biased;
                closed = control_closed => return closed,
                datagram = self.relay.recv(buffer) => datagram?,
            };
            let (source, payload) = decode_udp_packet(&buffer[..size])?;
            let source = source.to_socket_addr().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid SOCKS5 UDP source address",
                )
            })?;
            let len = payload.len();
            buffer.copy_within(size - len..size, 0);
            Ok((
                len,
                SocketAddr::new(source.ip().to_canonical(), source.port()),
            ))
        })
    }
}

impl ProxyAdapter for Socks5Adapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::Socks5
    }
    fn support_udp(&self) -> bool {
        self.udp
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let mut stream = self.connect(ctx).await?;
            let target = metadata_to_socks_addr(metadata)?;
            let _bnd =
                client_handshake(&mut stream, &target, CMD_CONNECT, self.user.as_ref()).await?;
            Ok(stream)
        })
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let target = resolve_udp_target(&ctx.resolver, metadata).await?;
            let mut control = self.connect(ctx).await?;
            let bind = client_handshake(
                &mut control,
                &SocksAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
                CMD_UDP_ASSOCIATE,
                self.user.as_ref(),
            )
            .await?;
            let address = self.relay_address(bind, ctx).await?;
            let relay = DatagramRelay::bind(address, ctx).await?;
            Ok(TrackedDatagram {
                socket: Box::new(Socks5Datagram {
                    control: Mutex::new(control),
                    relay,
                }),
                destination: target,
                direct_ip_preference: None,
                chain: crate::adapter::display_chain(self.name()),
                provider_chain: crate::adapter::provider_chain(self.provider_name()),
                remote_destination: self.server.clone(),
            })
        })
    }
    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
    fn alive(&self) -> bool {
        self.delays.alive()
    }
}

// =============================================================================
// Shadowsocks (AEAD & SS-2022) Outbound
// =============================================================================

#[derive(Debug)]
pub struct ShadowsocksAdapter {
    name: String,
    server: String,
    port: u16,
    proxy_type: ProxyType,
    cipher: ShadowsocksCipher,
    udp: bool,
    udp_transport: ShadowsocksUdpTransport,
    plugin: Option<ShadowsocksPlugin>,
    ssr_auth: Option<Arc<SsrAuth>>,
    delays: DelayStore,
}

#[derive(Debug)]
enum ShadowsocksPlugin {
    WebSocket(Box<shadowsocks_plugin::WebSocketPlugin>),
    SimpleObfs(SimpleObfsOptions),
    SsrHttp(Arc<SsrHttpObfs>),
    SsrRandomHead,
    SsrTlsTicket(Arc<SsrTlsTicket>),
    Jls(JlsTransport),
    Tls(Box<TlsPlugin>),
    Kcptun(Box<kcptun::Client>),
}

#[derive(Debug)]
struct TlsPlugin {
    layer: TlsLayer,
    options: TlsClientOptions,
    key_files: Option<ClientKeyFiles>,
}

impl TlsPlugin {
    async fn dial(
        &self,
        server: &str,
        port: u16,
        ctx: &DialContext,
    ) -> io::Result<(BoxedStream, Option<IpAddr>)> {
        let options = ClientKeyFiles::tls_options(&self.options, self.key_files.as_ref()).await?;
        let tls = StreamTls {
            options: &options,
            layer: &self.layer,
            websocket: false,
        };
        dial_server_transport(server, port, Some(tls), false, ctx).await
    }
}

#[derive(Debug)]
enum ShadowsocksCipher {
    Aead {
        kind: SsCipherKind,
        key: Vec<u8>,
        identities: Vec<Vec<u8>>,
    },
    Stream(LegacyCipher),
    Plain,
}

#[derive(Debug)]
struct SimpleObfsOptions {
    mode: SimpleObfsMode,
    host: String,
}

impl SimpleObfsOptions {
    fn parse(options: Option<&DynValue>) -> Result<Self, String> {
        Self::parse_optional(options)?.ok_or_else(|| "obfs mode error: ".to_owned())
    }

    fn parse_optional(options: Option<&DynValue>) -> Result<Option<Self>, String> {
        let empty = IndexMap::new();
        let map = match options {
            Some(DynValue::Map(map)) => map,
            None | Some(DynValue::Null) => &empty,
            Some(_) => return Err("obfs plugin options must be a mapping".to_owned()),
        };
        let fields = StructureDecoder::new_weak(map);
        let mode = fields
            .get_string_opt("mode")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let host = fields
            .get_string_opt("host")
            .map_err(|error| error.to_string())?
            .unwrap_or_else(|| "bing.com".to_owned());
        if mode.is_empty() {
            return Ok(None);
        }
        let mode =
            SimpleObfsMode::parse(&mode).ok_or_else(|| format!("obfs mode error: {mode}"))?;
        Ok(Some(Self { mode, host }))
    }

    fn wrap(&self, stream: BoxedStream, port: u16) -> io::Result<BoxedStream> {
        match self.mode {
            SimpleObfsMode::Http => Ok(Box::new(simple_obfs::http::client(
                stream, &self.host, port,
            )?)),
            SimpleObfsMode::Tls => Ok(Box::new(simple_obfs::tls::TlsObfs::client(
                stream, &self.host,
            )?)),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum ShadowsocksUdpTransport {
    Datagram,
    Stream(UotVersion),
}

impl ShadowsocksAdapter {
    pub fn new(
        name: String,
        server: String,
        port: u16,
        cipher_name: &str,
        password: &str,
        udp: bool,
    ) -> Result<Self, String> {
        Self::new_with_password(name, server, port, cipher_name, password.as_bytes(), udp)
    }

    fn new_with_password(
        name: String,
        server: String,
        port: u16,
        cipher_name: &str,
        password: &[u8],
        udp: bool,
    ) -> Result<Self, String> {
        let cipher = match SsCipherKind::parse(cipher_name) {
            Ok(kind) => {
                let (identities, password) = if kind.supports_ss2022_identities() {
                    let mut keys = password.rsplitn(2, |byte| *byte == b':');
                    let key = keys.next().unwrap_or_default();
                    (keys.next(), key)
                } else {
                    (None, password)
                };
                let key = kind
                    .derive_master_key_bytes(password)
                    .map_err(|error| error.to_string())?;
                let identities = identities
                    .into_iter()
                    .flat_map(|keys| keys.split(|byte| *byte == b':'))
                    .map(|key| {
                        kind.derive_master_key_bytes(key)
                            .map_err(|error| error.to_string())
                    })
                    .collect::<Result<_, _>>()?;
                ShadowsocksCipher::Aead {
                    kind,
                    key,
                    identities,
                }
            }
            Err(_) if cipher_name == "none" => ShadowsocksCipher::Plain,
            Err(error) => {
                if cipher_name.bytes().any(|byte| byte.is_ascii_uppercase())
                    || !LegacyCipher::supports(cipher_name)
                {
                    return Err(error.to_string());
                }
                if password.is_empty() {
                    return Err("missing password".to_owned());
                }
                let cipher =
                    LegacyCipher::parse(cipher_name, password).ok_or_else(|| error.to_string())?;
                ShadowsocksCipher::Stream(cipher)
            }
        };
        Ok(Self::with_cipher(
            name,
            server,
            port,
            ProxyType::Shadowsocks,
            cipher,
            udp,
        ))
    }

    fn new_ssr(
        name: String,
        server: String,
        port: u16,
        fields: &StructureDecoder<'_>,
    ) -> Result<Self, String> {
        let string = |key| fields.get_string(key).map_err(|error| error.to_string());
        let method = string("cipher")?;
        let password = match fields.get("password") {
            Some(DynValue::ByteString(bytes)) => std::borrow::Cow::Borrowed(bytes.as_slice()),
            _ => std::borrow::Cow::Owned(string("password")?.into_bytes()),
        };
        let obfs = string("obfs")?;
        let protocol = string("protocol")?;
        let udp = fields
            .get_bool_opt("udp")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let address = || {
            if server.contains(':') {
                format!("[{server}]:{port}")
            } else {
                format!("{server}:{port}")
            }
        };
        let embedded_name = if method == "none" {
            "dummy"
        } else {
            method.as_str()
        };
        let embedded =
            EmbeddedCipher::pick(embedded_name, &[], password.as_ref()).map_err(|error| {
                format!(
                    "ssr {} cipher: {method} initialize error: {error}",
                    address()
                )
            })?;
        let cipher = match embedded {
            EmbeddedCipher::Plain if embedded_name == "dummy" => ShadowsocksCipher::Plain,
            EmbeddedCipher::Legacy(cipher) => ShadowsocksCipher::Stream(cipher),
            _ => {
                return Err(format!(
                    "{method} is not none or a supported stream cipher in ssr"
                ));
            }
        };
        let legacy = match &cipher {
            ShadowsocksCipher::Stream(cipher) => Some(cipher),
            _ => None,
        };
        let parameter = |key| match fields.get(key) {
            Some(DynValue::ByteString(bytes)) => Ok(std::borrow::Cow::Borrowed(bytes.as_slice())),
            _ => fields
                .get_string_opt(key)
                .map(|value| std::borrow::Cow::Owned(value.unwrap_or_default().into_bytes()))
                .map_err(|error| error.to_string()),
        };
        let plugin = if let Some(mode) = SsrHttpMode::parse(&obfs) {
            let param = parameter("obfs-param")?;
            Some(ShadowsocksPlugin::SsrHttp(Arc::new(SsrHttpObfs::new(
                mode,
                &server,
                port,
                param.as_ref(),
                legacy,
            ))))
        } else {
            match obfs.as_str() {
                "plain" => None,
                "random_head" => Some(ShadowsocksPlugin::SsrRandomHead),
                "tls1.2_ticket_auth" | "tls1.2_ticket_fastauth" => {
                    let param = parameter("obfs-param")?;
                    Some(ShadowsocksPlugin::SsrTlsTicket(Arc::new(
                        SsrTlsTicket::new(&server, param.as_ref(), legacy, password.as_ref()),
                    )))
                }
                _ => {
                    return Err(format!(
                        "ssr {} initialize obfs error: Obfs {obfs} not supported",
                        address()
                    ));
                }
            }
        };
        let protocol = match protocol.as_str() {
            "origin" => None,
            "auth_sha1_v4" => Some(AuthProtocol::Sha1V4),
            "auth_aes128_md5" => Some(AuthProtocol::Aes128Md5),
            "auth_aes128_sha1" => Some(AuthProtocol::Aes128Sha1),
            "auth_chain_a" => Some(AuthProtocol::ChainA),
            "auth_chain_b" => Some(AuthProtocol::ChainB),
            _ => {
                return Err(format!(
                    "ssr {} initialize protocol error: protocol {protocol} not supported",
                    address()
                ));
            }
        };
        let auth = if let Some(protocol) = protocol {
            let param = parameter("protocol-param")?;
            let overhead = if matches!(plugin, Some(ShadowsocksPlugin::SsrTlsTicket(_))) {
                SSR_TLS_OVERHEAD
            } else {
                0
            };
            Some(Arc::new(SsrAuth::with_obfs_overhead(
                protocol,
                legacy,
                password.as_ref(),
                param.as_ref(),
                overhead,
            )))
        } else {
            None
        };
        let mut adapter =
            Self::with_cipher(name, server, port, ProxyType::ShadowsocksR, cipher, udp);
        adapter.plugin = plugin;
        adapter.ssr_auth = auth;
        Ok(adapter)
    }

    fn with_cipher(
        name: String,
        server: String,
        port: u16,
        proxy_type: ProxyType,
        cipher: ShadowsocksCipher,
        udp: bool,
    ) -> Self {
        Self {
            name,
            server,
            port,
            proxy_type,
            cipher,
            udp,
            udp_transport: ShadowsocksUdpTransport::Datagram,
            plugin: None,
            ssr_auth: None,
            delays: DelayStore::new(),
        }
    }

    async fn connect_stream(
        &self,
        target: &SocksAddr,
        ctx: &DialContext,
    ) -> io::Result<BoxedStream> {
        let (stream, peer) = match &self.plugin {
            Some(ShadowsocksPlugin::WebSocket(plugin)) => {
                let context;
                let ctx = if plugin.mux {
                    context = ctx.without_brutal_socket();
                    context.as_ref()
                } else {
                    ctx
                };
                let tls = plugin.tls_for_connection().await?;
                let stream = dial_server_stream(
                    &self.server,
                    self.port,
                    tls.as_deref().map(StreamTls::from),
                    &plugin.network,
                    ctx,
                )
                .await?;
                let peer = stream.as_ref().remote_ip();
                (stream, peer)
            }
            Some(ShadowsocksPlugin::Tls(plugin)) => {
                plugin.dial(&self.server, self.port, ctx).await?
            }
            Some(ShadowsocksPlugin::Kcptun(plugin)) => {
                plugin.open(&self.server, self.port, ctx).await?
            }
            _ => dial_server_transport(&self.server, self.port, None, false, ctx).await?,
        };
        let mut stream: BoxedStream = match &self.plugin {
            Some(ShadowsocksPlugin::WebSocket(plugin)) if plugin.mux => {
                plugin.wrap_mux(stream).await?
            }
            Some(ShadowsocksPlugin::SimpleObfs(obfs)) => obfs.wrap(stream, self.port)?,
            Some(ShadowsocksPlugin::SsrHttp(obfs)) => Box::new(obfs.wrap(stream)),
            Some(ShadowsocksPlugin::SsrRandomHead) => {
                Box::new(ssr_random_head::connect(stream).await?)
            }
            Some(ShadowsocksPlugin::SsrTlsTicket(ticket)) => {
                Box::new(ticket.connect(stream).await?)
            }
            Some(ShadowsocksPlugin::Jls(jls)) => jls.connect(stream, ctx).await?.0,
            _ => stream,
        };
        let stream: BoxedStream = match &self.cipher {
            ShadowsocksCipher::Aead {
                kind,
                key,
                identities,
            } => Box::new(SsStream::connect(stream, *kind, key.clone(), identities, target).await?),
            ShadowsocksCipher::Stream(cipher) => {
                if let Some(auth) = &self.ssr_auth {
                    Box::new(auth.connect_encrypted(stream, cipher, target).await?)
                } else {
                    Box::new(cipher.connect(stream, target).await?)
                }
            }
            ShadowsocksCipher::Plain => {
                if let Some(auth) = &self.ssr_auth {
                    Box::new(auth.connect_plain(stream, target).await?)
                } else {
                    stream.write_all(&target.to_bytes()?).await?;
                    stream.flush().await?;
                    stream
                }
            }
        };
        Ok(with_remote_ip(stream, peer))
    }
}

struct ShadowsocksDatagram {
    relay: DatagramRelay,
    cipher: ShadowsocksUdpCipher,
    domain_source_fallback: Option<SocketAddr>,
}

enum ShadowsocksUdpCipher {
    Aead {
        kind: SsCipherKind,
        key: Vec<u8>,
    },
    Stream(LegacyCipher),
    Ss2022(Box<Ss2022Udp>),
    SsrAuth {
        cipher: Option<LegacyCipher>,
        auth: Arc<SsrAuth>,
    },
    Plain,
}

impl DatagramSocket for UotClient<BoxedStream> {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(UotClient::send_to(self, payload, target))
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(UotClient::recv_from(self, buffer))
    }
}

impl DatagramSocket for ShadowsocksDatagram {
    fn recv_buffer_size(&self) -> usize {
        self.relay.socket.recv_buffer_size()
    }

    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let target = SocksAddr::from_socket_addr(target);
            let packet = match &self.cipher {
                ShadowsocksUdpCipher::Aead { kind, key } => {
                    shadowsocks::encrypt_udp_packet(*kind, key, &target, payload)?
                }
                ShadowsocksUdpCipher::Stream(cipher) => cipher.encrypt_udp(&target, payload)?,
                ShadowsocksUdpCipher::Ss2022(session) => session.encrypt(&target, payload)?,
                ShadowsocksUdpCipher::SsrAuth { cipher, auth } => {
                    let mut packet = target.to_bytes()?;
                    packet.extend_from_slice(payload);
                    auth.encode_udp(&mut packet);
                    match cipher {
                        Some(cipher) => cipher.encrypt_udp_bytes(&packet)?,
                        None => packet,
                    }
                }
                ShadowsocksUdpCipher::Plain => {
                    let mut packet = target.to_bytes()?;
                    packet.extend_from_slice(payload);
                    packet
                }
            };
            self.relay.send(&packet).await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let size = self.relay.recv(buffer).await?;
            let (source, payload_len) = match &self.cipher {
                ShadowsocksUdpCipher::Aead { kind, key } => {
                    let (source, payload) =
                        shadowsocks::decrypt_udp_packet(*kind, key, &buffer[..size])?;
                    buffer[..payload.len()].copy_from_slice(&payload);
                    (source, payload.len())
                }
                ShadowsocksUdpCipher::Stream(cipher) => {
                    let body = cipher.decrypt_udp_in_place(&mut buffer[..size])?;
                    let body_start = size - body.len();
                    unpack_shadowsocks_datagram(buffer, body_start..size)?
                }
                ShadowsocksUdpCipher::Ss2022(session) => {
                    let (source, payload) = session.decrypt(&buffer[..size])?;
                    buffer[..payload.len()].copy_from_slice(&payload);
                    (source, payload.len())
                }
                ShadowsocksUdpCipher::SsrAuth { cipher, auth } => {
                    let body = if let Some(cipher) = cipher {
                        cipher.decrypt_udp_in_place(&mut buffer[..size])?
                    } else {
                        &mut buffer[..size]
                    };
                    let start = size - body.len();
                    let end = start + auth.decode_udp(body)?.len();
                    unpack_shadowsocks_datagram(buffer, start..end)?
                }
                ShadowsocksUdpCipher::Plain => unpack_shadowsocks_datagram(buffer, 0..size)?,
            };
            let source = source
                .to_socket_addr()
                .or(self.domain_source_fallback)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid Shadowsocks UDP source")
                })?;
            Ok((
                payload_len,
                SocketAddr::new(source.ip().to_canonical(), source.port()),
            ))
        })
    }
}

fn unpack_shadowsocks_datagram(
    buffer: &mut [u8],
    body: std::ops::Range<usize>,
) -> io::Result<(SocksAddr, usize)> {
    let (source, addr_len) = SocksAddr::decode_slice(&buffer[body.clone()])?;
    let payload = body.start + addr_len..body.end;
    let payload_len = payload.len();
    buffer.copy_within(payload, 0);
    Ok((source, payload_len))
}

impl ProxyAdapter for ShadowsocksAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        self.proxy_type
    }
    fn support_udp(&self) -> bool {
        self.udp
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let target = metadata_to_socks_addr(metadata)?;
            self.connect_stream(&target, ctx).await
        })
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let target = resolve_udp_target(&ctx.resolver, metadata).await?;
            let socket: Box<dyn DatagramSocket> = match self.udp_transport {
                ShadowsocksUdpTransport::Stream(version) => {
                    let stream = self.connect_stream(&version.destination(), ctx).await?;
                    Box::new(UotClient::connect(stream, version, target).await?)
                }
                ShadowsocksUdpTransport::Datagram => {
                    let ip = ctx
                        .resolver
                        .resolve_proxy_host(&self.server, None)
                        .await
                        .map_err(io::Error::other)?
                        .choose_ip(IpFamily::V4)
                        .ok_or_else(|| {
                            io::Error::other("Shadowsocks UDP relay server did not resolve")
                        })?;
                    let relay =
                        DatagramRelay::bind(SocketAddr::new(ip.to_canonical(), self.port), ctx)
                            .await?;
                    let auth = self.ssr_auth.as_ref().filter(|auth| auth.has_udp_auth());
                    let cipher = match (&self.cipher, auth) {
                        (ShadowsocksCipher::Stream(cipher), Some(auth)) => {
                            ShadowsocksUdpCipher::SsrAuth {
                                cipher: Some(cipher.clone()),
                                auth: auth.clone(),
                            }
                        }
                        (ShadowsocksCipher::Plain, Some(auth)) => ShadowsocksUdpCipher::SsrAuth {
                            cipher: None,
                            auth: auth.clone(),
                        },
                        (
                            ShadowsocksCipher::Aead {
                                kind,
                                key,
                                identities,
                            },
                            _,
                        ) if kind.is_ss2022() => ShadowsocksUdpCipher::Ss2022(Box::new(
                            Ss2022Udp::new(*kind, key, identities)?,
                        )),
                        (ShadowsocksCipher::Aead { kind, key, .. }, _) => {
                            ShadowsocksUdpCipher::Aead {
                                kind: *kind,
                                key: key.clone(),
                            }
                        }
                        (ShadowsocksCipher::Stream(cipher), None) => {
                            ShadowsocksUdpCipher::Stream(cipher.clone())
                        }
                        (ShadowsocksCipher::Plain, None) => ShadowsocksUdpCipher::Plain,
                    };
                    Box::new(ShadowsocksDatagram {
                        relay,
                        cipher,
                        // Mihomo uses the first resolved target for a reply from a domain.
                        domain_source_fallback: (self.proxy_type == ProxyType::Shadowsocks)
                            .then_some(target),
                    })
                }
            };
            Ok(TrackedDatagram {
                socket,
                destination: target,
                direct_ip_preference: None,
                chain: crate::adapter::display_chain(self.name()),
                provider_chain: crate::adapter::provider_chain(self.provider_name()),
                remote_destination: self.server.clone(),
            })
        })
    }
    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
    fn alive(&self) -> bool {
        self.delays.alive()
    }
}

// =============================================================================
// Trojan Outbound
// =============================================================================

#[derive(Debug)]
pub struct TrojanAdapter {
    name: String,
    server: String,
    port: u16,
    hex_key: [u8; TROJAN_KEY_LEN],
    tls: TlsClientOptions,
    tls_layer: TlsLayer,
    client_key_files: Option<ClientKeyFiles>,
    network: StreamNetwork,
    ss_cipher: Option<trojan::TrojanCipher>,
    udp: bool,
    delays: DelayStore,
}

impl TrojanAdapter {
    #[must_use]
    pub fn new(
        name: String,
        server: String,
        port: u16,
        password: &str,
        tls: TlsClientOptions,
        network: StreamNetwork,
        udp: bool,
    ) -> Self {
        Self {
            name,
            server,
            port,
            hex_key: trojan::key_from_password(password),
            tls,
            tls_layer: TlsLayer::Standard,
            client_key_files: None,
            network,
            ss_cipher: None,
            udp,
            delays: DelayStore::new(),
        }
    }

    async fn connect_stream(&self, ctx: &DialContext) -> io::Result<BoxedStream> {
        let context;
        let ctx = if self
            .ss_cipher
            .as_ref()
            .and_then(trojan::TrojanCipher::encryption)
            .is_some()
        {
            context = ctx.without_brutal_socket();
            context.as_ref()
        } else {
            ctx
        };
        let options =
            ClientKeyFiles::tls_options(&self.tls, self.client_key_files.as_ref()).await?;
        let tls = StreamTls {
            options: &options,
            layer: &self.tls_layer,
            websocket: false,
        };
        let stream =
            dial_server_stream(&self.server, self.port, Some(tls), &self.network, ctx).await?;
        if let Some(cipher) = &self.ss_cipher {
            let peer = stream.as_ref().remote_ip();
            Ok(with_remote_ip(Box::new(cipher.wrap(stream)), peer))
        } else {
            Ok(stream)
        }
    }
}

impl DatagramSocket for TrojanUdp<BoxedStream> {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(TrojanUdp::send_to(self, payload, target))
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(TrojanUdp::recv_from(self, buffer))
    }
}

impl ProxyAdapter for TrojanAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::Trojan
    }
    fn support_udp(&self) -> bool {
        self.udp
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let mut stream = self.connect_stream(ctx).await?;
            let target = metadata_to_socks_addr(metadata)?;
            trojan::write_header(&mut stream, &self.hex_key, TROJAN_CMD_TCP, &target).await?;
            if self.ss_cipher.is_some() {
                stream.flush().await?;
            }
            Ok(stream)
        })
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let destination = resolve_udp_target(&ctx.resolver, metadata).await?;
            let target = metadata_to_socks_addr(metadata)?;
            let stream = self.connect_stream(ctx).await?;
            let socket = TrojanUdp::connect(stream, &self.hex_key, &target).await?;
            Ok(TrackedDatagram {
                socket: Box::new(socket),
                destination,
                direct_ip_preference: None,
                chain: crate::adapter::display_chain(self.name()),
                provider_chain: crate::adapter::provider_chain(self.provider_name()),
                remote_destination: self.server.clone(),
            })
        })
    }
    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
    fn alive(&self) -> bool {
        self.delays.alive()
    }
}

// =============================================================================
// VLESS Outbound
// =============================================================================

#[derive(Debug)]
pub struct VlessAdapter {
    name: String,
    server: String,
    port: u16,
    uuid: Uuid,
    addons: Option<VlessAddons>,
    encryption: Option<Arc<VlessEncryptionClient>>,
    tls: Option<TlsClientOptions>,
    client_key_files: Option<ClientKeyFiles>,
    tls_layer: Arc<TlsLayer>,
    network: StreamNetwork,
    udp: bool,
    udp_mode: VlessUdpMode,
    delays: DelayStore,
}

#[derive(Debug, Clone, Copy)]
enum VlessUdpMode {
    Xudp,
    PacketAddr,
}

impl VlessAdapter {
    #[expect(clippy::too_many_arguments, reason = "VLESS config fields")]
    pub fn new(
        name: String,
        server: String,
        port: u16,
        uuid_str: &str,
        flow: Option<String>,
        encryption: Option<&str>,
        tls: Option<TlsClientOptions>,
        network: StreamNetwork,
        udp: bool,
    ) -> Result<Self, String> {
        let uuid = map_vless_uuid(uuid_str);
        let addons = match flow {
            Some(raw) if raw.len() >= 16 => {
                let truncated = String::from_utf8_lossy(&raw.as_bytes()[..16]).into_owned();
                if truncated != VLESS_FLOW_VISION {
                    return Err(format!("unsupported xtls flow type: {truncated}"));
                }
                Some(VlessAddons {
                    flow: truncated,
                    seed: Vec::new(),
                })
            }
            _ => None,
        };
        let encryption = encryption
            .map(VlessEncryptionClient::parse)
            .transpose()?
            .flatten()
            .map(Arc::new);
        Ok(Self {
            name,
            server,
            port,
            uuid,
            addons,
            encryption,
            tls,
            client_key_files: None,
            tls_layer: Arc::new(TlsLayer::Standard),
            network,
            udp,
            udp_mode: VlessUdpMode::Xudp,
            delays: DelayStore::new(),
        })
    }

    fn is_vision(&self) -> bool {
        self.addons
            .as_ref()
            .is_some_and(|addons| addons.flow == VLESS_FLOW_VISION)
    }

    fn restls_vision_wrapper(&self) -> Option<&'static str> {
        let uses_restls = matches!(self.tls_layer.as_ref(), TlsLayer::Restls(_))
            || matches!(&self.network, StreamNetwork::Xhttp(network) if network.uses_restls());
        uses_restls.then_some(match &self.network {
            StreamNetwork::Tcp => "*restls.Restls",
            StreamNetwork::Ws(_) => "*deadline.Conn",
            StreamNetwork::HttpUpgrade(options) if options.max_early_data != 0 => "*deadline.Conn",
            StreamNetwork::HttpUpgrade(options) if options.httpupgrade_fast_open => {
                "*net.earlyConn"
            }
            StreamNetwork::HttpUpgrade(_) => "*net.BufferedConn",
            StreamNetwork::Http1(_) => "*vmess.httpConn",
            StreamNetwork::Http2(_) => "*vmess.h2Conn",
            StreamNetwork::Grpc { .. } => "*gun.Conn",
            StreamNetwork::Xhttp(_) => "*xhttp.Conn",
        })
    }

    async fn connect_stream(&self, ctx: &DialContext) -> io::Result<BoxedStream> {
        if let StreamNetwork::Xhttp(network) = &self.network {
            return network.connect(ctx).await;
        }
        let tls_options = match &self.tls {
            Some(options) => {
                Some(ClientKeyFiles::tls_options(options, self.client_key_files.as_ref()).await?)
            }
            None => None,
        };
        let network = if tls_options.is_none()
            && let StreamNetwork::Ws(ws) | StreamNetwork::HttpUpgrade(ws) = &self.network
            && ws.host.is_empty()
        {
            let mut ws = ws.clone();
            ws.set_random_host();
            Cow::Owned(if matches!(self.network, StreamNetwork::HttpUpgrade(_)) {
                StreamNetwork::HttpUpgrade(ws)
            } else {
                StreamNetwork::Ws(ws)
            })
        } else {
            Cow::Borrowed(&self.network)
        };
        dial_server_stream(
            &self.server,
            self.port,
            tls_options.as_deref().map(|options| StreamTls {
                options,
                layer: &self.tls_layer,
                websocket: false,
            }),
            &network,
            ctx,
        )
        .await
    }

    async fn connect_vision_tls(
        &self,
        ctx: &DialContext,
    ) -> io::Result<(RecordTlsStream<BoxedStream>, Option<IpAddr>)> {
        if let Some(wrapper) = self.restls_vision_wrapper() {
            if let StreamNetwork::Http2(_) = self.network
                && let Some(mut options) = self.tls.clone()
            {
                // The reference initializes HTTP/2 before Vision, but starts PUT on first I/O.
                options.alpn = vec!["h2".to_owned()];
                let scoped = ctx.without_brutal_socket();
                let tls = StreamTls {
                    options: &options,
                    layer: &self.tls_layer,
                    websocket: false,
                };
                let (carrier, _) = dial_server_transport(
                    &self.server,
                    self.port,
                    Some(tls),
                    false,
                    scoped.as_ref(),
                )
                .await?;
                tokio::time::timeout(DEFAULT_TCP_TIMEOUT, close_empty_http2(carrier)).await??;
            } else {
                drop(self.connect_stream(ctx).await?);
            }
            ctx.log(LogLevel::Warning, || {
                format!("vision: not a valid supported TLS connection: {wrapper}")
            });
            let endpoint = Metadata {
                host: self.server.clone(),
                dst_port: self.port,
                ..Metadata::default()
            }
            .remote_address();
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{endpoint} connect error: {}",
                    vless_vision::ERR_UNSUPPORTED_OUTER
                ),
            ));
        }
        let Some(tls) = &self.tls else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                vless_vision::ERR_UNSUPPORTED_OUTER,
            ));
        };
        if !matches!(self.network, StreamNetwork::Tcp)
            || !matches!(*self.tls_layer, TlsLayer::Standard | TlsLayer::Reality(_))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                vless_vision::ERR_UNSUPPORTED_OUTER,
            ));
        }
        let tcp = if let Some(stream) = ctx.dial_via_proxy(&self.server, self.port).await? {
            stream
        } else {
            let addrs = resolve_proxy_addrs(&self.server, self.port, None, &ctx.resolver).await?;
            let tcp = ctx.dialer.dial_tcp_concurrent(&addrs, None).await?;
            ctx.capture_brutal_socket(&tcp);
            Box::new(tcp)
        };
        let peer = tcp.as_ref().remote_ip();
        let options = ClientKeyFiles::tls_options(tls, self.client_key_files.as_ref()).await?;
        let mut options = ech::resolve(&options, &self.server, ctx)
            .await?
            .into_owned();
        options
            .custom_ca_pems
            .extend_from_slice(ctx.custom_trust_certificates());
        let stream = if let TlsLayer::Reality(reality) = self.tls_layer.as_ref() {
            let server_name = options
                .server_name
                .as_deref()
                .filter(|name| !name.is_empty())
                .unwrap_or(&self.server);
            reality
                .connect_record_tls(
                    tcp,
                    server_name,
                    options.client_fingerprint.as_deref(),
                    &options.custom_ca_pems,
                )
                .await?
        } else if options
            .client_fingerprint
            .as_deref()
            .is_some_and(fingerprint::supported)
        {
            RecordTlsStream::connect_shaped(tcp, &options, &self.server)
                .await
                .map_err(io::Error::other)?
        } else {
            RecordTlsStream::connect_client(tcp, &options, &self.server)
                .await
                .map_err(io::Error::other)?
        };
        Ok((stream, peer))
    }
}

impl<IO: AsyncRead + AsyncWrite + Send + Unpin> DatagramSocket for PacketAddr<IO> {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(PacketAddr::send_to(self, payload, target))
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(PacketAddr::recv_from(self, buffer))
    }
}

impl<IO: AsyncRead + AsyncWrite + Send + Unpin> DatagramSocket for Xudp<IO> {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(Xudp::send_to(self, payload, target))
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(Xudp::recv_from(self, buffer))
    }
}

fn xudp_source(metadata: &Metadata) -> Option<SocketAddr> {
    metadata
        .src_ip
        .filter(|_| metadata.source_valid())
        .map(|ip| SocketAddr::new(ip, metadata.src_port))
}

impl ProxyAdapter for VlessAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::Vless
    }
    fn support_udp(&self) -> bool {
        self.udp
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let target = metadata_to_socks_addr(metadata)?;
            if let Some(encryption) = &self.encryption {
                let stream = self.connect_stream(ctx).await?;
                let peer = stream.as_ref().remote_ip();
                let enc = encryption.handshake(stream).await?;
                if self.is_vision() {
                    let addons = self
                        .addons
                        .as_ref()
                        .ok_or_else(|| io::Error::other("missing VLESS Vision addons"))?;
                    let vision =
                        VisionStream::client(enc, self.uuid, VLESS_CMD_TCP, Some(&target), addons)?;
                    return Ok(with_pending_handshake(Box::new(vision), peer));
                }
                let vless = VlessStream::new(
                    enc,
                    self.uuid,
                    VLESS_CMD_TCP,
                    Some(&target),
                    self.addons.as_ref(),
                )?;
                return Ok(with_pending_handshake(Box::new(vless), peer));
            }
            if self.is_vision() {
                let (tls_stream, peer) = self.connect_vision_tls(ctx).await?;
                let addons = self
                    .addons
                    .as_ref()
                    .ok_or_else(|| io::Error::other("missing VLESS Vision addons"))?;
                let vision = VisionStream::client(
                    tls_stream,
                    self.uuid,
                    VLESS_CMD_TCP,
                    Some(&target),
                    addons,
                )?;
                return Ok(with_pending_handshake(Box::new(vision), peer));
            }
            let stream = self.connect_stream(ctx).await?;
            let peer = stream.as_ref().remote_ip();
            let vless = VlessStream::new(
                stream,
                self.uuid,
                VLESS_CMD_TCP,
                Some(&target),
                self.addons.as_ref(),
            )?;
            Ok(with_pending_handshake(Box::new(vless), peer))
        })
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let target = resolve_udp_target(&ctx.resolver, metadata).await?;
            let socket: Box<dyn DatagramSocket> = if let Some(encryption) = &self.encryption {
                let stream = self.connect_stream(ctx).await?;
                let enc = encryption.handshake(stream).await?;
                if self.is_vision() {
                    let addons = self
                        .addons
                        .as_ref()
                        .ok_or_else(|| io::Error::other("missing VLESS Vision addons"))?;
                    match self.udp_mode {
                        VlessUdpMode::Xudp => {
                            let stream =
                                VisionStream::client(enc, self.uuid, VLESS_CMD_MUX, None, addons)?;
                            Box::new(Xudp::new(stream, target, xudp_source(metadata)))
                        }
                        VlessUdpMode::PacketAddr => {
                            let magic =
                                SocksAddr::Domain(packetaddr::MAGIC_ADDRESS.to_owned(), 443);
                            let stream = VisionStream::client(
                                enc,
                                self.uuid,
                                VLESS_CMD_UDP,
                                Some(&magic),
                                addons,
                            )?;
                            Box::new(PacketAddr::new(stream))
                        }
                    }
                } else {
                    match self.udp_mode {
                        VlessUdpMode::Xudp => {
                            let stream = VlessStream::new(
                                enc,
                                self.uuid,
                                VLESS_CMD_MUX,
                                None,
                                self.addons.as_ref(),
                            )?;
                            Box::new(Xudp::new(stream, target, xudp_source(metadata)))
                        }
                        VlessUdpMode::PacketAddr => {
                            let magic =
                                SocksAddr::Domain(packetaddr::MAGIC_ADDRESS.to_owned(), 443);
                            let stream = VlessStream::new(
                                enc,
                                self.uuid,
                                VLESS_CMD_UDP,
                                Some(&magic),
                                self.addons.as_ref(),
                            )?;
                            Box::new(PacketAddr::new(stream))
                        }
                    }
                }
            } else if self.is_vision() {
                let (tls_stream, _) = self.connect_vision_tls(ctx).await?;
                let addons = self
                    .addons
                    .as_ref()
                    .ok_or_else(|| io::Error::other("missing VLESS Vision addons"))?;
                match self.udp_mode {
                    VlessUdpMode::Xudp => {
                        let stream = VisionStream::client(
                            tls_stream,
                            self.uuid,
                            VLESS_CMD_MUX,
                            None,
                            addons,
                        )?;
                        Box::new(Xudp::new(stream, target, xudp_source(metadata)))
                    }
                    VlessUdpMode::PacketAddr => {
                        let magic = SocksAddr::Domain(packetaddr::MAGIC_ADDRESS.to_owned(), 443);
                        let stream = VisionStream::client(
                            tls_stream,
                            self.uuid,
                            VLESS_CMD_UDP,
                            Some(&magic),
                            addons,
                        )?;
                        Box::new(PacketAddr::new(stream))
                    }
                }
            } else {
                let stream = self.connect_stream(ctx).await?;
                match self.udp_mode {
                    VlessUdpMode::Xudp => {
                        let stream = VlessStream::new(
                            stream,
                            self.uuid,
                            VLESS_CMD_MUX,
                            None,
                            self.addons.as_ref(),
                        )?;
                        Box::new(Xudp::new(stream, target, xudp_source(metadata)))
                    }
                    VlessUdpMode::PacketAddr => {
                        let magic = SocksAddr::Domain(packetaddr::MAGIC_ADDRESS.to_owned(), 443);
                        let stream = VlessStream::new(
                            stream,
                            self.uuid,
                            VLESS_CMD_UDP,
                            Some(&magic),
                            self.addons.as_ref(),
                        )?;
                        Box::new(PacketAddr::new(stream))
                    }
                }
            };
            Ok(TrackedDatagram {
                socket,
                destination: target,
                direct_ip_preference: None,
                chain: crate::adapter::display_chain(self.name()),
                provider_chain: crate::adapter::provider_chain(self.provider_name()),
                remote_destination: self.server.clone(),
            })
        })
    }
    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
    fn alive(&self) -> bool {
        self.delays.alive()
    }
}

// =============================================================================
// VMess AEAD Outbound
// =============================================================================

#[derive(Debug)]
pub struct VmessAdapter {
    name: String,
    server: String,
    port: u16,
    uuid: Uuid,
    security: VmessSecurity,
    options: VmessOptions,
    tls: Option<TlsClientOptions>,
    tls_layer: Arc<TlsLayer>,
    client_key_files: Option<ClientKeyFiles>,
    network: StreamNetwork,
    mkcp: Option<(mkcp::Config, DirectIpPreference)>,
    mekya: Option<mekya::Client>,
    udp: bool,
    udp_mode: VmessUdpMode,
    delays: DelayStore,
}

#[derive(Debug, Clone, Copy)]
enum VmessUdpMode {
    Fixed,
    PacketAddr,
    Xudp,
}

impl VmessAdapter {
    #[expect(clippy::too_many_arguments, reason = "VMess config fields")]
    pub fn new(
        name: String,
        server: String,
        port: u16,
        uuid_str: &str,
        cipher: &str,
        tls: Option<TlsClientOptions>,
        network: StreamNetwork,
        udp: bool,
    ) -> Result<Self, String> {
        let uuid = mahoro_transport::uuid::map_uuid(uuid_str);
        let security = VmessSecurity::parse(cipher).map_err(|e| e.to_string())?;
        Ok(Self {
            name,
            server,
            port,
            uuid,
            security,
            options: VmessOptions::default(),
            tls,
            tls_layer: Arc::new(TlsLayer::Standard),
            client_key_files: None,
            network,
            mkcp: None,
            mekya: None,
            udp,
            udp_mode: VmessUdpMode::Fixed,
            delays: DelayStore::new(),
        })
    }

    fn configure_tls_layer(
        &mut self,
        fields: &StructureDecoder<'_>,
        home: &Path,
    ) -> Result<(), String> {
        let mirror = tlsmirror::Client::decode(fields)?;
        let host = v2ray_tls_host(&self.network, &self.server);
        let (mut layer, name, key) = if let Some(shadow) = parse_shadow_tls(fields)? {
            (TlsLayer::ShadowTls(shadow), "ShadowTLS", "shadow-tls-opts")
        } else if let Some(restls) = parse_restls(fields, true)? {
            (TlsLayer::Restls(restls), "Restls", "restls-opts")
        } else if let Some(jls) = parse_v2ray_jls(
            fields,
            host,
            stream_alpn(&self.network, true),
            ProxyType::Vmess,
        )? {
            (jls, "JLS", "jls-opts")
        } else if let Some(reality) = parse_reality(fields)? {
            (TlsLayer::Reality(reality), "REALITY", "reality-opts")
        } else if let Some(mirror) = mirror {
            (TlsLayer::TlsMirror(mirror), "TLSMirror", "tlsmirror-opts")
        } else {
            return Ok(());
        };
        let is_mirror = matches!(layer, TlsLayer::TlsMirror(_));
        let is_reality = matches!(layer, TlsLayer::Reality(_));
        if is_mirror {
            reject_conflicting_tls_options(fields, key, &[("reality-opts", &["public-key"])])?;
        } else {
            reject_conflicting_tls_options(fields, key, &[("tlsmirror-opts", &["primary-key"])])?;
        }
        let tls = self
            .tls
            .as_mut()
            .ok_or_else(|| format!("{name} requires TLS"))?;
        let text = |key| {
            fields
                .get_string_opt(key)
                .map(|value| value.filter(|text| !text.is_empty()))
                .map_err(|error| error.to_string())
        };
        if self.mkcp.is_some() && !is_mirror && !is_reality {
            return Err(format!("{name} only supports TCP transports"));
        }
        let default_host = if is_mirror || is_reality {
            &self.server
        } else {
            host
        };
        tls.server_name = text("servername")?.or_else(|| Some(default_host.to_owned()));
        tls.certificate_name = text("name-cert-verify")?;
        if matches!(layer, TlsLayer::ShadowTls(_)) {
            tls.ech = None;
            tls.alpn = fields
                .get_string_slice_opt("alpn")
                .map_err(|error| error.to_string())?
                .unwrap_or_else(|| vec!["h2".to_owned(), "http/1.1".to_owned()]);
        } else if is_mirror {
            tls.alpn = parse_alpn(fields)?.unwrap_or_default();
            tls.fingerprint = text("fingerprint")?;
            tls.skip_cert_verify = fields
                .get_bool_opt("skip-cert-verify")
                .map_err(|error| error.to_string())?
                .unwrap_or_default();
        }
        if matches!(layer, TlsLayer::ShadowTls(_) | TlsLayer::TlsMirror(_)) {
            self.client_key_files = ClientKeyFiles::configure(
                tls,
                home,
                text("certificate")?,
                text("private-key")?,
                name,
            )?;
        }
        if let TlsLayer::Restls(restls) = layer {
            tls.ech = None;
            layer = TlsLayer::Restls(restls_for_carrier(restls, tls, &self.network)?);
        }
        self.tls_layer = Arc::new(layer);
        Ok(())
    }

    async fn connect_stream(&self, ctx: &DialContext) -> io::Result<BoxedStream> {
        if let Some(client) = &self.mekya {
            return client.connect(self, ctx);
        }
        let options = match &self.tls {
            Some(tls) => {
                Some(ClientKeyFiles::tls_options(tls, self.client_key_files.as_ref()).await?)
            }
            None => None,
        };
        if let Some((config, preference)) = &self.mkcp {
            let stream = dial_mkcp(&self.server, self.port, config, *preference, ctx).await?;
            let peer = stream.peer_addr().ip();
            let mut stream: BoxedStream = Box::new(stream);
            if let Some(options) = options.as_deref() {
                stream = tokio::time::timeout(DEFAULT_TCP_TIMEOUT, async {
                    if let TlsLayer::TlsMirror(client) = self.tls_layer.as_ref() {
                        return client.connect(stream, options, &self.server, ctx).await;
                    }
                    if let TlsLayer::Reality(client) = self.tls_layer.as_ref() {
                        let server_name = options
                            .server_name
                            .as_deref()
                            .filter(|name| !name.is_empty())
                            .unwrap_or(&self.server);
                        let mut custom_ca = options.custom_ca_pems.clone();
                        custom_ca.extend_from_slice(ctx.custom_trust_certificates());
                        let s = client
                            .connect(
                                stream,
                                server_name,
                                options.client_fingerprint.as_deref(),
                                &custom_ca,
                            )
                            .await?;
                        return Ok::<BoxedStream, io::Error>(Box::new(s));
                    }
                    let (stream, _) =
                        connect_standard_tls(stream, options, &self.server, false, false, ctx)
                            .await?;
                    Ok::<_, io::Error>(stream)
                })
                .await??;
            }
            return Ok(with_remote_ip(stream, Some(peer)));
        }
        dial_server_stream(
            &self.server,
            self.port,
            options.as_deref().map(|options| StreamTls {
                options,
                layer: &self.tls_layer,
                websocket: false,
            }),
            &self.network,
            ctx,
        )
        .await
    }
}

async fn dial_mkcp(
    server: &str,
    port: u16,
    config: &mkcp::Config,
    preference: DirectIpPreference,
    ctx: &DialContext,
) -> io::Result<mkcp::Stream> {
    enum Carrier {
        Direct(UdpSocket),
        Proxy(DatagramRelay),
    }

    let resolved = ctx
        .resolver
        .resolve_proxy_host(server, preference.only())
        .await
        .map_err(io::Error::other)?;
    let addresses: Vec<_> = resolved
        .socket_addrs(port)
        .map(canonical_socket_address)
        .collect();
    let prefer_v6 = preference.preferred().map(|family| family == IpFamily::V6);
    // The Go dialer races the connected UDP sockets using the same policy
    // as TCP. Start a conversation only on the winning socket.
    let carrier = ctx
        .dialer
        .dial_tcp_with(&addresses, prefer_v6, |address| {
            let ctx = ctx.clone();
            async move {
                if let Some(socket) = ctx.dial_datagram_via_proxy(address).await? {
                    return Ok(Carrier::Proxy(DatagramRelay { socket, address }));
                }
                let local = match address {
                    SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                    SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
                };
                let socket = ctx.dialer.bind_udp_for(local, address, None)?;
                socket.connect(address).await?;
                Ok(Carrier::Direct(socket))
            }
        })
        .await?;
    match carrier {
        Carrier::Direct(socket) => mkcp::Stream::connect(socket, config),
        Carrier::Proxy(relay) => {
            let address = relay.address;
            mkcp::Stream::connect_datagram(Box::new(relay), address, config)
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Send + Unpin> DatagramSocket for VmessDatagrams<IO> {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(VmessDatagrams::send_to(self, payload, target))
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(VmessDatagrams::recv_from(self, buffer))
    }
}

impl ProxyAdapter for VmessAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::Vmess
    }
    fn support_udp(&self) -> bool {
        self.udp
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let stream = self.connect_stream(ctx).await?;
            let target = metadata_to_socks_addr(metadata)?;
            let peer = stream.as_ref().remote_ip();
            let pending_handshake = stream.as_ref().needs_handshake();
            let mut vmess = VmessStream::client_with_options(
                stream,
                self.uuid,
                self.security,
                VMESS_CMD_TCP,
                &target,
                self.options,
            )?;
            if pending_handshake {
                return Ok(with_pending_handshake(Box::new(vmess), peer));
            }
            vmess.flush().await?;
            Ok(Box::new(vmess) as BoxedStream)
        })
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let target = resolve_udp_target(&ctx.resolver, metadata).await?;
            let (command, destination) = match self.udp_mode {
                VmessUdpMode::Fixed => (VMESS_CMD_UDP, SocksAddr::from_socket_addr(target)),
                VmessUdpMode::PacketAddr => (
                    VMESS_CMD_UDP,
                    SocksAddr::Domain(packetaddr::MAGIC_ADDRESS.to_owned(), 443),
                ),
                VmessUdpMode::Xudp => (VMESS_CMD_MUX, SocksAddr::from_socket_addr(target)),
            };
            let stream = VmessStream::client_with_options(
                self.connect_stream(ctx).await?,
                self.uuid,
                self.security,
                command,
                &destination,
                self.options,
            )?;
            let socket: Box<dyn DatagramSocket> = match self.udp_mode {
                VmessUdpMode::Fixed => Box::new(VmessDatagrams::new(
                    stream,
                    VmessDatagramMode::Fixed(target),
                )),
                VmessUdpMode::PacketAddr => {
                    Box::new(VmessDatagrams::new(stream, VmessDatagramMode::PacketAddr))
                }
                VmessUdpMode::Xudp => Box::new(Xudp::new(stream, target, xudp_source(metadata))),
            };
            Ok(TrackedDatagram {
                socket,
                destination: target,
                direct_ip_preference: None,
                chain: crate::adapter::display_chain(self.name()),
                provider_chain: crate::adapter::provider_chain(self.provider_name()),
                remote_destination: self.server.clone(),
            })
        })
    }
    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
    fn alive(&self) -> bool {
        self.delays.alive()
    }
}

// =============================================================================
// YAML `proxies:` Factory Parser (`adapter.ParseProxy`)
// =============================================================================

fn get_str(map: &IndexMap<String, DynValue>, key: &str) -> Option<String> {
    match map.get(key)? {
        DynValue::String(s) => Some(s.clone()),
        DynValue::Int(i) => Some(i.to_string()),
        DynValue::Uint(u) => Some(u.to_string()),
        _ => None,
    }
}

fn get_u16(map: &IndexMap<String, DynValue>, key: &str) -> Option<u16> {
    StructureDecoder::new_proxy_or_inbound(map)
        .get_i64_opt(key)
        .ok()
        .flatten()
        .and_then(|value| u16::try_from(value).ok())
}

fn get_bool(map: &IndexMap<String, DynValue>, key: &str, default: bool) -> bool {
    match map.get(key) {
        Some(DynValue::Bool(b)) => *b,
        Some(DynValue::String(s)) => {
            matches!(s.to_ascii_lowercase().as_str(), "true" | "1" | "yes")
        }
        _ => default,
    }
}

fn get_str_list(map: &IndexMap<String, DynValue>, key: &str) -> Vec<String> {
    match map.get(key) {
        Some(DynValue::Seq(items)) => items
            .iter()
            .filter_map(|v| match v {
                DynValue::String(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_tls_opts(map: &IndexMap<String, DynValue>, server: &str) -> TlsClientOptions {
    let sni = get_str(map, "servername")
        .or_else(|| get_str(map, "sni"))
        .filter(|s| !s.is_empty())
        .or_else(|| Some(server.to_string()));
    TlsClientOptions {
        server_name: sni,
        alpn: get_str_list(map, "alpn"),
        skip_cert_verify: get_bool(map, "skip-cert-verify", false),
        fingerprint: get_str(map, "fingerprint"),
        client_fingerprint: get_str(map, "client-fingerprint"),
        ..Default::default()
    }
}

/// HTTP and SOCKS5 use Mihomo's standard TLS client, which has no browser presets.
fn plain_tls_opts(map: &IndexMap<String, DynValue>, server: &str) -> TlsClientOptions {
    TlsClientOptions {
        client_fingerprint: None,
        ..parse_tls_opts(map, server)
    }
}

fn parse_shadow_tls(fields: &StructureDecoder<'_>) -> Result<Option<ShadowTlsClient>, String> {
    let client = parse_shadow_tls_options(fields)?;
    if client.is_some() {
        reject_conflicting_tls_options(
            fields,
            "shadow-tls-opts",
            &[
                (
                    "restls-opts",
                    &["password", "version-hint", "restls-script"],
                ),
                ("jls-opts", &["username", "password"]),
                ("reality-opts", &["public-key"]),
            ],
        )?;
    }
    Ok(client)
}

fn parse_shadow_tls_options(
    fields: &StructureDecoder<'_>,
) -> Result<Option<ShadowTlsClient>, String> {
    let options = match fields.get("shadow-tls-opts") {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Map(options)) => StructureDecoder::new_proxy_or_inbound(options),
        Some(_) => return Err("'shadow-tls-opts' is not a map".to_owned()),
    };
    let version = options
        .get_i64_opt("version")
        .map_err(|error| error.to_string())?
        .unwrap_or_default();
    let password = options
        .get_string_opt("password")
        .map_err(|error| error.to_string())?
        .unwrap_or_default();
    if version == 0 && password.is_empty() {
        return Ok(None);
    }
    ShadowTlsClient::new(if version == 0 { 2 } else { version }, password).map(Some)
}

fn security_mode_label(layer: &str) -> &str {
    match layer {
        "shadow-tls-opts" => "ShadowTLS",
        "restls-opts" => "Restls",
        "jls-opts" => "JLS",
        "reality-opts" => "REALITY",
        "tlsmirror-opts" => "TLSMirror",
        other => other,
    }
}

fn reject_conflicting_tls_options(
    fields: &StructureDecoder<'_>,
    selected: &str,
    alternatives: &[(&str, &[&str])],
) -> Result<(), String> {
    let mut modes = vec![security_mode_label(selected)];
    for &(layer, keys) in alternatives {
        let other = match fields.get(layer) {
            None | Some(DynValue::Null) => continue,
            Some(DynValue::Map(options)) => StructureDecoder::new_proxy_or_inbound(options),
            Some(_) => return Err(format!("'{layer}' is not a map")),
        };
        for key in keys {
            let value = other
                .get_string_opt(key)
                .map_err(|error| error.to_string())?;
            if value.is_some_and(|value| !value.is_empty()) {
                modes.push(security_mode_label(layer));
                break;
            }
        }
    }
    if modes.len() > 1 {
        return Err(format!(
            "security modes are mutually exclusive: {}",
            modes.join(", ")
        ));
    }
    Ok(())
}

fn parse_reality(fields: &StructureDecoder<'_>) -> Result<Option<RealityClient>, String> {
    let options = match fields.get("reality-opts") {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Map(options)) => StructureDecoder::new_proxy_or_inbound(options),
        Some(_) => return Err("'reality-opts' is not a map".to_owned()),
    };
    let text = |key| {
        options
            .get_string_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())
    };
    let public_key = text("public-key")?;
    let short_id = text("short-id")?;
    let support_x25519mlkem768 = options
        .get_bool_opt("support-x25519mlkem768")
        .map(Option::unwrap_or_default)
        .map_err(|error| error.to_string())?;
    Ok(
        RealityClientConfig::parse(&public_key, &short_id, support_x25519mlkem768)?
            .map(RealityClient::new),
    )
}

fn parse_restls(
    fields: &StructureDecoder<'_>,
    browser_profile: bool,
) -> Result<Option<RestlsClient>, String> {
    let options = match fields.get("restls-opts") {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Map(options)) => StructureDecoder::new_proxy_or_inbound(options),
        Some(_) => return Err("'restls-opts' is not a map".to_owned()),
    };
    let text = |key| {
        options
            .get_string_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())
    };
    let (password, hint, script) = (
        text("password")?,
        text("version-hint")?,
        text("restls-script")?,
    );
    if password.is_empty() && hint.is_empty() && script.is_empty() {
        return Ok(None);
    }
    if !browser_profile {
        validate_restls_fingerprint(fields)?;
    }
    reject_conflicting_tls_options(
        fields,
        "restls-opts",
        &[
            ("jls-opts", &["username", "password"]),
            ("reality-opts", &["public-key"]),
        ],
    )?;
    RestlsClient::new(&password, &script, &hint, false).map(Some)
}

fn restls_for_carrier(
    client: RestlsClient,
    tls: &TlsClientOptions,
    network: &StreamNetwork,
) -> Result<RestlsClient, String> {
    let mut options = tls.clone();
    if let Some(alpn) = stream_alpn(network, true) {
        options.alpn = vec![alpn.to_owned()];
    }
    client.with_browser_profile(&options)
}

fn parse_restls_plugin(
    options: &StructureDecoder<'_>,
    fields: &StructureDecoder<'_>,
) -> Result<TlsPlugin, String> {
    let unset: Vec<_> = ["host", "password", "version-hint"]
        .into_iter()
        .filter(|key| options.get(key).is_none())
        .collect();
    if !unset.is_empty() {
        return Err(format!("'' has unset fields: {}", unset.join(", ")));
    }
    let text = |key| {
        options
            .get_string_opt(key)
            .map_err(|error| error.to_string())
    };
    let flag = |key| {
        options
            .get_bool_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())
    };
    let force_tls12 = flag("force-tls12")?;
    let client = RestlsClient::new(
        &text("password")?.unwrap_or_default(),
        &text("restls-script")?.unwrap_or_default(),
        &text("version-hint")?.unwrap_or_default(),
        force_tls12,
    )?;
    let fingerprint = text("fingerprint")?.filter(|value| !value.is_empty());
    if let Some(value) = &fingerprint {
        parse_fingerprint(value).map_err(|error| error.to_string())?;
    }
    let options = TlsClientOptions {
        server_name: Some(
            options
                .get_string("host")
                .map_err(|error| error.to_string())?,
        ),
        certificate_name: text("name-cert-verify")?.filter(|name| !name.is_empty()),
        alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
        skip_cert_verify: flag("skip-cert-verify")?,
        client_fingerprint: fields
            .get_string_opt("client-fingerprint")
            .map_err(|error| error.to_string())?,
        fingerprint,
        ..TlsClientOptions::default()
    };
    let client = client.with_plugin_browser_profile(&options)?;
    Ok(TlsPlugin {
        layer: TlsLayer::Restls(client),
        options,
        key_files: None,
    })
}

fn parse_shadow_tls_plugin(
    options: &StructureDecoder<'_>,
    fields: &StructureDecoder<'_>,
    home: &Path,
) -> Result<TlsPlugin, String> {
    let text = |key| {
        options
            .get_string_opt(key)
            .map_err(|error| error.to_string())
    };
    if options.get("host").is_none() {
        return Err("'' has unset fields: host".to_owned());
    }
    let version = options
        .get_i64_opt("version")
        .map_err(|error| error.to_string())?
        .unwrap_or(2);
    let client = ShadowTlsClient::new(version, text("password")?.unwrap_or_default())?;
    let alpn = parse_alpn(options)?.unwrap_or_else(|| vec!["h2".to_owned(), "http/1.1".to_owned()]);
    let mut tls = TlsClientOptions {
        server_name: text("host")?,
        certificate_name: text("name-cert-verify")?.filter(|name| !name.is_empty()),
        alpn,
        skip_cert_verify: options
            .get_bool_opt("skip-cert-verify")
            .map_err(|error| error.to_string())?
            .unwrap_or_default(),
        fingerprint: text("fingerprint")?,
        client_fingerprint: fields
            .get_string_opt("client-fingerprint")
            .map_err(|error| error.to_string())?,
        ..TlsClientOptions::default()
    };
    let key_files = ClientKeyFiles::configure(
        &mut tls,
        home,
        text("certificate")?,
        text("private-key")?,
        "ShadowTLS",
    )?;
    Ok(TlsPlugin {
        layer: TlsLayer::ShadowTls(client),
        options: tls,
        key_files,
    })
}

fn parse_proxy_jls(
    fields: &StructureDecoder<'_>,
    server: &str,
    carrier_alpn: Option<&str>,
    proxy_type: ProxyType,
) -> Result<Option<TlsLayer>, String> {
    let options = match fields.get("jls-opts") {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Map(options)) => StructureDecoder::new_proxy_or_inbound(options),
        Some(_) => return Err("'jls-opts' is not a map".to_owned()),
    };
    let text = |key| {
        options
            .get_string_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())
    };
    let (username, password) = (text("username")?, text("password")?);
    if username.is_empty() && password.is_empty() {
        return Ok(None);
    }
    reject_conflicting_tls_options(fields, "jls-opts", &[("reality-opts", &["public-key"])])?;
    let sni_key = if matches!(proxy_type, ProxyType::Vmess | ProxyType::Vless) {
        "servername"
    } else {
        "sni"
    };
    let sni = fields
        .get_string_opt(sni_key)
        .map_err(|error| error.to_string())?
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| server.to_owned());
    let configured_alpn = fields
        .get_string_slice_opt("alpn")
        .map_err(|error| error.to_string())?;
    let alpn = carrier_alpn
        .map(|protocol| vec![protocol.to_owned()])
        .or(configured_alpn)
        .or_else(|| {
            (proxy_type == ProxyType::Trojan).then(|| {
                trojan::DEFAULT_ALPN
                    .iter()
                    .copied()
                    .map(str::to_owned)
                    .collect()
            })
        });
    parse_jls_transport(sni, &username, &password, alpn, fields)
        .map(TlsLayer::Jls)
        .map(Some)
}

fn parse_jls_transport(
    sni: String,
    username: &str,
    password: &str,
    alpn: Option<Vec<String>>,
    fields: &StructureDecoder<'_>,
) -> Result<JlsTransport, String> {
    if let Some(profile) = fields
        .get_string_opt("client-fingerprint")
        .map_err(|error| error.to_string())?
        .filter(|profile| mahoro_tls::fingerprint::supported(profile))
    {
        FingerprintedJlsClient::new(&sni, username, password, alpn, profile)
            .map(JlsTransport::Fingerprinted)
    } else {
        JlsClient::new(sni, username, password, alpn).map(JlsTransport::Standard)
    }
}

fn v2ray_tls_host<'a>(network: &'a StreamNetwork, server: &'a str) -> &'a str {
    match network {
        StreamNetwork::Ws(ws) | StreamNetwork::HttpUpgrade(ws) if !ws.host.is_empty() => &ws.host,
        _ => server,
    }
}

fn parse_v2ray_jls(
    fields: &StructureDecoder<'_>,
    host: &str,
    carrier_alpn: Option<&str>,
    proxy_type: ProxyType,
) -> Result<Option<TlsLayer>, String> {
    if let Some(DynValue::Map(options)) = fields.get("jls-opts") {
        let options = StructureDecoder::new_proxy_or_inbound(options);
        let unset: Vec<_> = ["password", "username"]
            .into_iter()
            .filter(|key| options.get(key).is_none())
            .collect();
        if !unset.is_empty() {
            return Err(format!("'jls-opts' has unset fields: {}", unset.join(", ")));
        }
    }
    parse_proxy_jls(fields, host, carrier_alpn, proxy_type)
}

fn parse_jls_plugin(
    options: &StructureDecoder<'_>,
    fields: &StructureDecoder<'_>,
) -> Result<JlsTransport, String> {
    let text = |key| {
        options
            .get_string_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())
    };
    parse_jls_transport(
        text("host")?,
        &text("username")?,
        &text("password")?,
        parse_alpn(options)?,
        fields,
    )
}

fn parse_alpn(options: &StructureDecoder<'_>) -> Result<Option<Vec<String>>, String> {
    if !matches!(
        options.get("alpn"),
        None | Some(DynValue::Null | DynValue::Seq(_))
    ) {
        return Err("'alpn' is not a slice".to_owned());
    }
    options
        .get_string_slice_opt("alpn")
        .map_err(|error| error.to_string())
}

fn validate_restls_fingerprint(fields: &StructureDecoder<'_>) -> Result<(), String> {
    let fingerprint = fields
        .get_string_opt("client-fingerprint")
        .map_err(|error| error.to_string())?;
    if matches!(
        fingerprint.as_deref(),
        Some("chrome" | "firefox" | "safari" | "ios")
    ) {
        return Err("requested Restls client fingerprint is unavailable".to_owned());
    }
    Ok(())
}

fn configured_browser_fingerprint(fields: &StructureDecoder<'_>) -> Result<bool, String> {
    let fingerprint = fields
        .get_string_opt("client-fingerprint")
        .map_err(|error| error.to_string())?;
    Ok(matches!(
        fingerprint.as_deref(),
        Some(
            "chrome"
                | "firefox"
                | "safari"
                | "ios"
                | "android"
                | "edge"
                | "360"
                | "qq"
                | "random"
                | "chrome120"
                | "firefox120"
                | "safari16"
                | "chrome_psk"
                | "chrome_psk_shuffle"
                | "chrome_padding_psk_shuffle"
                | "chrome_pq"
                | "chrome_pq_psk"
                | "randomized"
        )
    ))
}

fn parse_v2ray_tls_opts(
    map: &IndexMap<String, DynValue>,
    server: &str,
    network: &StreamNetwork,
) -> Result<Option<TlsClientOptions>, String> {
    let ech = ech::parse(map.get("ech-opts"))?;
    if !get_bool(map, "tls", false) {
        return Ok(None);
    }
    let mut tls = if ech.is_some()
        && let StreamNetwork::Ws(ws) | StreamNetwork::HttpUpgrade(ws) = network
    {
        let host = if ws.host.is_empty() { server } else { &ws.host };
        let mut tls = parse_tls_opts(map, host);
        tls.alpn = vec!["http/1.1".to_owned()];
        tls
    } else {
        parse_tls_opts(map, server)
    };
    if matches!(network, StreamNetwork::Grpc { .. }) {
        tls.server_name = Some(
            get_str(map, "servername")
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| server.to_owned()),
        );
    }
    tls.ech = ech;
    Ok(Some(tls))
}

/// Matches the cover handshake Mihomo's `StreamTLSConn` builds for VLESS ShadowTLS.
fn configure_vless_shadow_tls(
    fields: &StructureDecoder<'_>,
    home: &Path,
    tls: &mut TlsClientOptions,
    host: String,
) -> Result<Option<ClientKeyFiles>, String> {
    let text = |key| {
        fields
            .get_string_opt(key)
            .map(|value| value.filter(|text| !text.is_empty()))
            .map_err(|error| error.to_string())
    };
    tls.server_name = text("servername")?.or(Some(host));
    tls.certificate_name = text("name-cert-verify")?;
    tls.alpn = fields
        .get_string_slice_opt("alpn")
        .map_err(|error| error.to_string())?
        .unwrap_or_else(|| vec!["h2".to_owned(), "http/1.1".to_owned()]);
    ClientKeyFiles::configure(
        tls,
        home,
        text("certificate")?,
        text("private-key")?,
        "ShadowTLS",
    )
}

fn configure_gun_tls(
    fields: &StructureDecoder<'_>,
    home: &Path,
    tls: &mut TlsClientOptions,
) -> Result<Option<ClientKeyFiles>, String> {
    let text = |key| {
        fields
            .get_string_opt(key)
            .map_err(|error| error.to_string())
    };
    tls.certificate_name = text("name-cert-verify")?.filter(|name| !name.is_empty());
    ClientKeyFiles::configure(
        tls,
        home,
        text("certificate")?,
        text("private-key")?,
        "gRPC",
    )
}

fn parse_stream_network(
    map: &IndexMap<String, DynValue>,
    server: &str,
) -> Result<StreamNetwork, String> {
    let net = get_str(map, "network")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let parse_ws_opts = || -> Result<WsOptions, String> {
        let mut opts = WsOptions {
            path: "/".to_string(),
            host: server.to_string(),
            ..Default::default()
        };
        if let Some(DynValue::Map(ws_map)) = map.get("ws-opts") {
            if let Some(p) = get_str(ws_map, "path") {
                opts.path = p;
            }
            if let Some(DynValue::Map(hdrs)) = ws_map.get("headers") {
                for (k, v) in hdrs {
                    if let DynValue::String(val) = v {
                        if k.eq_ignore_ascii_case("host") {
                            if !val.is_empty() {
                                opts.host.clone_from(val);
                            }
                        } else {
                            opts.headers.push((k.clone(), val.clone()));
                        }
                    }
                }
            }
            opts.early_data_header = get_str(ws_map, "early-data-header-name");
            let decoder = StructureDecoder::new_weak(ws_map);
            opts.max_early_data = decoder
                .get_i64_opt("max-early-data")
                .map_err(|error| error.to_string())?
                .and_then(|size| usize::try_from(size).ok())
                .unwrap_or_default();
            opts.httpupgrade_fast_open = decoder
                .get_bool_opt("v2ray-http-upgrade-fast-open")
                .map_err(|error| error.to_string())?
                .unwrap_or_default();
        }
        opts.apply_early_data_query();
        Ok(opts)
    };

    let v2ray_upgrade = match map.get("ws-opts") {
        Some(DynValue::Map(options)) => get_bool(options, "v2ray-http-upgrade", false),
        _ => false,
    };
    match net.as_str() {
        "ws" if v2ray_upgrade => parse_ws_opts().map(StreamNetwork::HttpUpgrade),
        "ws" => parse_ws_opts().map(StreamNetwork::Ws),
        "httpupgrade" => parse_ws_opts().map(StreamNetwork::HttpUpgrade),
        _ => Ok(StreamNetwork::Tcp),
    }
}

fn parse_v2ray_stream_network(
    map: &IndexMap<String, DynValue>,
    server: &str,
    port: u16,
    default_ws_host: &str,
) -> Result<StreamNetwork, String> {
    match get_str(map, "network")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "http" => return parse_http1_options(map.get("http-opts")).map(StreamNetwork::Http1),
        "h2" => {}
        "grpc" => {
            let authority = get_str(map, "servername")
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| {
                    Metadata {
                        host: server.to_owned(),
                        dst_port: port,
                        ..Default::default()
                    }
                    .remote_address()
                });
            return parse_grpc_network(map, authority);
        }
        _ => return parse_stream_network(map, default_ws_host),
    }
    let options = match map.get("h2-opts") {
        Some(DynValue::Map(fields)) => {
            if !matches!(
                fields.get("host"),
                None | Some(DynValue::Null | DynValue::Seq(_))
            ) {
                return Err("'h2-opts.host' is not a slice".to_owned());
            }
            let decoder = StructureDecoder::new_weak(fields);
            Http2Options {
                hosts: decoder
                    .get_string_slice_opt("host")
                    .map_err(|error| error.to_string())?
                    .unwrap_or_default(),
                path: decoder
                    .get_string_opt("path")
                    .map_err(|error| error.to_string())?
                    .unwrap_or_default(),
            }
        }
        Some(DynValue::Null) | None => Http2Options::default(),
        Some(_) => return Err("h2-opts must be a mapping".to_owned()),
    };
    Ok(StreamNetwork::Http2(options))
}

fn parse_grpc_network(
    map: &IndexMap<String, DynValue>,
    authority: String,
) -> Result<StreamNetwork, String> {
    let options = match map.get("grpc-opts") {
        Some(DynValue::Map(fields)) => {
            let decoder = StructureDecoder::new_weak(fields);
            let string = |key| {
                decoder
                    .get_string_opt(key)
                    .map(|value| value.unwrap_or_default())
                    .map_err(|error| error.to_string())
            };
            let number = |key| {
                decoder
                    .get_i64_opt(key)
                    .map(|value| value.unwrap_or_default())
                    .map_err(|error| error.to_string())
            };
            GrpcOptions {
                service_name: string("grpc-service-name")?,
                user_agent: string("grpc-user-agent")?,
                ping_interval: Duration::from_nanos(
                    number("ping-interval")?
                        .saturating_mul(1_000_000_000)
                        .max(0) as u64,
                ),
                max_connections: number("max-connections")?,
                min_streams: number("min-streams")?,
                max_streams: number("max-streams")?,
            }
        }
        Some(DynValue::Null) | None => GrpcOptions::default(),
        Some(_) => return Err("grpc-opts must be a mapping".to_owned()),
    };
    Ok(StreamNetwork::Grpc {
        client: Arc::new(GrpcClient::new(options)),
        authority,
    })
}

fn parse_http1_options(options: Option<&DynValue>) -> Result<Http1Options, String> {
    let fields = match options {
        Some(DynValue::Map(fields)) => fields,
        None | Some(DynValue::Null) => return Ok(Http1Options::default()),
        Some(_) => return Err("http-opts must be a mapping".to_owned()),
    };
    let decoder = StructureDecoder::new_weak(fields);
    let method = decoder
        .get_string_opt("method")
        .map_err(|error| error.to_string())?
        .unwrap_or_default();
    if !matches!(
        fields.get("path"),
        None | Some(DynValue::Null | DynValue::Seq(_))
    ) {
        return Err("'http-opts.path' is not a slice".to_owned());
    }
    let paths = decoder
        .get_string_slice_opt("path")
        .map_err(|error| error.to_string())?
        .unwrap_or_default();
    let mut headers = Vec::new();
    match fields.get("headers") {
        Some(DynValue::Map(values)) => {
            let decoder = StructureDecoder::new_weak(values);
            for (key, value) in values {
                match value {
                    DynValue::Null => {
                        return Err(format!("filed http-opts.headers[{key}] invalid"));
                    }
                    DynValue::Seq(_) => {}
                    _ => return Err(format!("'http-opts.headers[{key}]' is not a slice")),
                }
                let choices = decoder
                    .get_string_slice_opt(key)
                    .map_err(|error| error.to_string())?
                    .unwrap_or_default();
                headers.push((key.clone(), choices));
            }
        }
        None | Some(DynValue::Null) => {}
        Some(_) => return Err("http-opts.headers must be a mapping".to_owned()),
    }
    Ok(Http1Options {
        method,
        paths,
        headers,
    })
}

struct ConfiguredProxy {
    adapter: Arc<dyn ProxyAdapter>,
    upstream: Option<Arc<crate::adapter::DialHop>>,
    multipath: bool,
    fast_open: bool,
}

impl ConfiguredProxy {
    fn wrap(
        adapter: Arc<dyn ProxyAdapter>,
        upstream: Option<String>,
        multipath: bool,
        fast_open: bool,
    ) -> Arc<dyn ProxyAdapter> {
        if multipath || fast_open || upstream.is_some() {
            Arc::new(Self {
                upstream: upstream.map(|name| {
                    Arc::new(crate::adapter::DialHop {
                        name: name.into(),
                        landing: Arc::downgrade(&adapter),
                    })
                }),
                adapter,
                multipath,
                fast_open,
            })
        } else {
            adapter
        }
    }

    fn dial_context(&self, context: &DialContext) -> DialContext {
        if let Some(upstream) = &self.upstream {
            return context.via_proxy(upstream);
        }
        // This adapter opens the transport itself. Named upstreams use their
        // own socket options when they dial the transport.
        let mut context = context.clone();
        if self.multipath || self.fast_open {
            context.dialer = Arc::new(
                context
                    .dialer
                    .as_ref()
                    .clone()
                    .with_tcp_options(self.multipath, self.fast_open),
            );
        }
        context
    }
}

impl ProxyAdapter for ConfiguredProxy {
    fn name(&self) -> &str {
        self.adapter.name()
    }

    fn proxy_type(&self) -> ProxyType {
        self.adapter.proxy_type()
    }

    fn support_udp(&self) -> bool {
        self.adapter.support_udp()
    }

    fn is_l3_protocol(&self, metadata: &Metadata) -> bool {
        self.adapter.is_l3_protocol(metadata)
    }

    fn dialer_proxy(&self) -> Option<&str> {
        self.upstream.as_ref().map(|hop| hop.name.as_ref())
    }

    #[cfg(feature = "embed")]
    fn watch_tailscale_login<'a>(
        &'a self,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<crate::adapter::TailscaleLoginStream>> {
        Box::pin(async move {
            self.adapter
                .watch_tailscale_login(&self.dial_context(ctx))
                .await
        })
    }

    fn exchange_dns<'a>(
        &'a self,
        request: &'a Message,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<Message>> {
        Box::pin(async move {
            self.adapter
                .exchange_dns(request, &self.dial_context(ctx))
                .await
        })
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            self.adapter
                .dial_tcp(metadata, &self.dial_context(ctx))
                .await
        })
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            self.adapter
                .dial_datagram(metadata, &self.dial_context(ctx))
                .await
        })
    }

    fn record_delay(&self, delay: u16) {
        self.adapter.record_delay(delay);
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.adapter.delay_history()
    }

    fn delay_store(&self) -> Option<&DelayStore> {
        self.adapter.delay_store()
    }

    fn info(&self) -> crate::adapter::ProxyInfo {
        let mut info = self.adapter.info();
        info.mptcp = self.multipath;
        info.tfo = self.fast_open;
        info
    }
}

/// Parses a mihomo YAML `proxies:` mapping entry into a live [`ProxyAdapter`].
pub fn parse_proxy(map: &IndexMap<String, DynValue>) -> Result<Arc<dyn ProxyAdapter>, String> {
    parse_proxy_at(map, Path::new("."))
}

/// Collects ZeroTier option errors before the shared proxy option errors.
pub fn zerotier_field_errors(fields: &StructureDecoder<'_>, errors: &mut Vec<String>) {
    #[cfg(feature = "proto-zerotier")]
    zerotier::config::field_errors(fields, errors);
    #[cfg(not(feature = "proto-zerotier"))]
    let _ = (fields, errors);
}

/// Checks the profile and its optional planet file without opening sockets or creating state.
pub fn validate_zerotier(
    name: &str,
    fields: &StructureDecoder<'_>,
    home: Option<&Path>,
) -> Result<(), String> {
    #[cfg(feature = "proto-zerotier")]
    return zerotier::ZeroTier::validate(name, fields, home);
    #[cfg(not(feature = "proto-zerotier"))]
    {
        let _ = (name, fields, home);
        Err("zerotier outbound is unavailable".to_owned())
    }
}

/// Runs the EasyTier checks mihomo applies while it builds the proxy list. State paths are checked
/// later, when the configuration home is known.
pub fn validate_easytier(name: &str, decoder: &StructureDecoder<'_>) -> Result<(), String> {
    #[cfg(feature = "proto-easytier")]
    return easytier::EasyTier::validate(name, decoder);
    #[cfg(not(feature = "proto-easytier"))]
    {
        let _ = (name, decoder);
        Ok(())
    }
}

/// Validates the pinned SSH profile without opening a connection.
pub fn validate_ssh(fields: &StructureDecoder<'_>, home: Option<&Path>) -> Result<(), String> {
    #[cfg(feature = "proto-ssh")]
    return ssh::validate(fields, home);
    #[cfg(not(feature = "proto-ssh"))]
    {
        let _ = (fields, home);
        Err("ssh outbound is unavailable".to_owned())
    }
}

/// Validates the supported private native Tailscale profile without opening a connection.
pub fn validate_tailscale(
    map: &IndexMap<String, DynValue>,
    home: Option<&Path>,
) -> Result<(), String> {
    #[cfg(native_tailscale)]
    return tailscale::Tailscale::validate(map, home);
    #[cfg(not(native_tailscale))]
    {
        let _ = (map, home);
        Err("tailscale outbound is unavailable".to_owned())
    }
}

/// Validates TrustTunnel's required ALPN for the selected HTTP version.
pub fn validate_trusttunnel(decoder: &StructureDecoder<'_>) -> Result<(), String> {
    trusttunnel::parse_alpn(decoder).map(drop)
}

/// Validates the supported Mieru outbound profile without opening its carrier.
pub fn validate_mieru(name: &str, decoder: &StructureDecoder<'_>) -> Result<(), String> {
    mieru::Config::parse(name, decoder).map(drop)
}

/// Uses the caller's string quoting rules for Mieru option diagnostics.
pub fn validate_mieru_with_quote(
    name: &str,
    decoder: &StructureDecoder<'_>,
    quote: fn(&str) -> String,
) -> Result<(), String> {
    mieru::Config::parse_with_quote(name, decoder, quote).map(drop)
}

/// Validates OpenVPN's local configuration without negotiating with its peer.
pub fn validate_openvpn(decoder: &StructureDecoder<'_>) -> Result<(), String> {
    #[cfg(feature = "proto-openvpn")]
    return openvpn::OpenVpn::validate(decoder);
    #[cfg(not(feature = "proto-openvpn"))]
    {
        let _ = decoder;
        Err("openvpn outbound is unavailable".to_owned())
    }
}

/// Parses a proxy whose relative file references use the configuration home.
pub fn parse_proxy_at(
    map: &IndexMap<String, DynValue>,
    home: &Path,
) -> Result<Arc<dyn ProxyAdapter>, String> {
    parse_proxy_in_scope(map, home, None)
}

pub fn parse_proxy_from_provider(
    map: &IndexMap<String, DynValue>,
    home: &Path,
    provider_name: &str,
) -> Result<Arc<dyn ProxyAdapter>, String> {
    parse_proxy_in_scope(map, home, Some(provider_name))
}

fn parse_proxy_in_scope(
    map: &IndexMap<String, DynValue>,
    home: &Path,
    provider_name: Option<&str>,
) -> Result<Arc<dyn ProxyAdapter>, String> {
    let adapter = sing_mux::SingMuxAdapter::wrap(
        parse_base_proxy(map, home, provider_name)?,
        &StructureDecoder::new_proxy_or_inbound(map),
        provider_name.unwrap_or_default(),
    )?;
    #[cfg(feature = "embed")]
    adapter
        .delay_store()
        .ok_or("configured proxy has no node storage")?
        .capture_definition(map)?;
    Ok(adapter)
}

fn parse_base_proxy(
    map: &IndexMap<String, DynValue>,
    home: &Path,
    provider_name: Option<&str>,
) -> Result<Arc<dyn ProxyAdapter>, String> {
    #[cfg(not(feature = "proto-ssh"))]
    let _ = provider_name;
    let name = get_str(map, "name").ok_or("proxy entry missing `name`")?;
    let proxy_type = get_str(map, "type")
        .ok_or_else(|| format!("proxy `{name}` missing `type`"))?
        .to_ascii_lowercase();
    let decoder = StructureDecoder::new_proxy_or_inbound(map);
    let multipath = decoder
        .get_bool_opt("mptcp")
        .map_err(|error| error.to_string())?
        .unwrap_or(false);
    let fast_open = decoder
        .get_bool_opt(if matches!(proxy_type.as_str(), "hysteria" | "tuic") {
            "fast-open"
        } else {
            "tfo"
        })
        .map_err(|error| error.to_string())?
        .unwrap_or(false);
    if proxy_type == "reject" {
        return Ok(Arc::new(RejectAdapter::named(name)));
    }
    if proxy_type == "rematch" {
        let target = RematchTarget::from_config(&name, &decoder)?;
        return Ok(Arc::new(rematch::RematchAdapter::new(name, target)));
    }
    if proxy_type == "dns" {
        decoder
            .get_string_opt("interface-name")
            .map_err(|error| error.to_string())?;
        decoder
            .get_i64_opt("routing-mark")
            .map_err(|error| error.to_string())?;
        decoder
            .get_string_opt("ip-version")
            .map_err(|error| error.to_string())?;
        decoder
            .get_string_opt("dialer-proxy")
            .map_err(|error| error.to_string())?;
        return Ok(ConfiguredProxy::wrap(
            Arc::new(dns::DnsAdapter::new(name)),
            None,
            multipath,
            fast_open,
        ));
    }
    if proxy_type == "gost-relay" {
        let adapter = gost::GostRelay::from_config(name, &decoder, home)?;
        let upstream = get_str(map, "dialer-proxy").filter(|name| !name.is_empty());
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            upstream,
            multipath,
            fast_open,
        ));
    }
    if proxy_type == "sudoku" {
        let adapter = sudoku::SudokuAdapter::from_config(name, &decoder)?;
        let upstream = get_str(map, "dialer-proxy").filter(|name| !name.is_empty());
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            upstream,
            multipath,
            fast_open,
        ));
    }
    if proxy_type == "mieru" {
        let adapter = mieru::Mieru::from_config(name, &decoder)?;
        let upstream = decoder
            .get_string_opt("dialer-proxy")
            .map_err(|error| error.to_string())?
            .filter(|name| !name.is_empty());
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            upstream,
            multipath,
            fast_open,
        ));
    }
    #[cfg(feature = "proto-openvpn")]
    if proxy_type == "openvpn" {
        let adapter = openvpn::OpenVpn::from_config(name, &decoder)?;
        let upstream = decoder
            .get_string_opt("dialer-proxy")
            .map_err(|error| error.to_string())?
            .filter(|name| !name.is_empty());
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            upstream,
            multipath,
            fast_open,
        ));
    }
    #[cfg(feature = "proto-wireguard")]
    if proxy_type == "wireguard" {
        let adapter = wireguard::WireGuard::from_config(name, &decoder)?;
        let upstream = get_str(map, "dialer-proxy").filter(|name| !name.is_empty());
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            upstream,
            multipath,
            fast_open,
        ));
    }
    #[cfg(feature = "proto-easytier")]
    if proxy_type == "easytier" {
        let adapter = easytier::EasyTier::from_config(name, &decoder, home)?;
        let upstream = get_str(map, "dialer-proxy").filter(|name| !name.is_empty());
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            upstream,
            multipath,
            fast_open,
        ));
    }
    #[cfg(native_tailscale)]
    if proxy_type == "tailscale" {
        let adapter = tailscale::Tailscale::from_config(name, map, home)?;
        let upstream = decoder
            .get_string_opt("dialer-proxy")
            .map_err(|error| error.to_string())?
            .filter(|name| !name.is_empty());
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            upstream,
            multipath,
            fast_open,
        ));
    }
    #[cfg(feature = "proto-zerotier")]
    if proxy_type == "zerotier" {
        let adapter = zerotier::ZeroTier::from_config(&name, &decoder, home)?;
        let upstream = decoder
            .get_string_opt("dialer-proxy")
            .map_err(|error| error.to_string())?
            .filter(|name| !name.is_empty());
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            upstream,
            multipath,
            fast_open,
        ));
    }
    if (!crate::ZEROTIER_ENABLED && proxy_type == "zerotier")
        || (!crate::SSH_ENABLED && proxy_type == "ssh")
        || (!crate::TAILSCALE_ENABLED && proxy_type == "tailscale")
        || (!cfg!(feature = "proto-openvpn") && proxy_type == "openvpn")
        || (!cfg!(feature = "proto-wireguard") && proxy_type == "wireguard")
        || (!cfg!(feature = "proto-easytier") && proxy_type == "easytier")
        || (!cfg!(feature = "proto-masque") && proxy_type == "masque")
    {
        return Err(format!("{proxy_type} outbound is unavailable"));
    }
    if proxy_type == "direct" {
        let string = |key| {
            decoder
                .get_string_opt(key)
                .map_err(|error| error.to_string())
        };
        let config = DirectConfig {
            interface: string("interface-name")?.filter(|value| !value.is_empty()),
            routing_mark: decoder
                .get_i64_opt("routing-mark")
                .map_err(|error| error.to_string())?
                .map(|mark| mark as u32)
                .filter(|mark| *mark != 0),
            ip_preference: DirectIpPreference::from_config(
                &string("ip-version")?.unwrap_or_default(),
            ),
        };
        let adapter = DirectAdapter::with_config(name, ProxyType::Direct, config);
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            None,
            multipath,
            fast_open,
        ));
    }
    let server =
        get_str(map, "server").ok_or_else(|| format!("proxy `{name}` missing `server`"))?;
    let port = get_u16(map, "port")
        .or_else(|| {
            (matches!(proxy_type.as_str(), "hysteria" | "hysteria2")
                && matches!(decoder.get("port"), None | Some(DynValue::Null)))
            .then_some(0)
        })
        .ok_or_else(|| format!("proxy `{name}` missing valid `port`"))?;
    let udp = get_bool(map, "udp", false);

    let adapter: Arc<dyn ProxyAdapter> = match proxy_type.as_str() {
        "anytls" => Arc::new(anytls::AnyTlsAdapter::from_config(
            name, server, port, map, home,
        )?),
        "hysteria" => Arc::new(hysteria::Hysteria::from_config(
            name, server, port, &decoder, home,
        )?),
        "hysteria2" => Arc::new(hysteria2::Hysteria2::from_config(
            name, server, port, &decoder, home,
        )?),
        "trusttunnel" => Arc::new(trusttunnel::TrustTunnel::from_config(
            name, server, port, &decoder, home,
        )?),
        #[cfg(feature = "proto-masque")]
        "masque" => masque::from_config(name, server, port, &decoder)?,
        "snell" => Arc::new(snell::SnellAdapter::from_config(
            name, server, port, &decoder, home,
        )?),
        "http" => {
            let tls = get_bool(map, "tls", false).then(|| plain_tls_opts(map, &server));
            Arc::new(HttpAdapter::new(
                name,
                server,
                port,
                get_str(map, "username"),
                get_str(map, "password"),
                tls,
                parse_http_connect_headers(&decoder)?,
            ))
        }
        "socks5" => {
            let user = get_str(map, "username")
                .filter(|username| !username.is_empty())
                .map(|username| Socks5User {
                    username,
                    password: get_str(map, "password").unwrap_or_default(),
                });
            let tls = get_bool(map, "tls", false).then(|| plain_tls_opts(map, &server));
            Arc::new(Socks5Adapter::new(name, server, port, user, tls, udp))
        }
        "ssr" => Arc::new(ShadowsocksAdapter::new_ssr(name, server, port, &decoder)?),
        "ss" => {
            let cipher = get_str(map, "cipher")
                .ok_or_else(|| format!("ss proxy `{name}` missing `cipher`"))?;
            let password = match map.get("password") {
                Some(DynValue::ByteString(bytes)) => Cow::Borrowed(bytes.as_slice()),
                _ => Cow::Owned(
                    get_str(map, "password")
                        .ok_or_else(|| format!("ss proxy `{name}` missing `password`"))?
                        .into_bytes(),
                ),
            };
            let mut adapter =
                ShadowsocksAdapter::new_with_password(name, server, port, &cipher, &password, udp)?;
            let plugin = get_str(map, "plugin");
            adapter.plugin = match plugin.as_deref() {
                Some(plugin @ ("v2ray-plugin" | "gost-plugin")) => {
                    use shadowsocks_plugin::{WebSocketPlugin, WebSocketPluginKind};
                    let kind = if plugin == "gost-plugin" {
                        WebSocketPluginKind::Gost
                    } else {
                        WebSocketPluginKind::V2ray
                    };
                    Some(ShadowsocksPlugin::WebSocket(Box::new(
                        WebSocketPlugin::parse(
                            kind,
                            map.get("plugin-opts"),
                            &adapter.server,
                            port,
                            home,
                        )?,
                    )))
                }
                Some("obfs") => Some(ShadowsocksPlugin::SimpleObfs(SimpleObfsOptions::parse(
                    map.get("plugin-opts"),
                )?)),
                Some("kcptun") => Some(ShadowsocksPlugin::Kcptun(Box::new(kcptun::Client::parse(
                    map.get("plugin-opts"),
                    &decoder,
                    &adapter.server,
                    port,
                )?))),
                Some("jls") => {
                    let empty = IndexMap::new();
                    let options = match map.get("plugin-opts") {
                        None | Some(DynValue::Null) => &empty,
                        Some(DynValue::Map(options)) => options,
                        Some(_) => return Err("JLS plugin options must be a mapping".to_owned()),
                    };
                    let fields = StructureDecoder::new_weak(map);
                    Some(ShadowsocksPlugin::Jls(parse_jls_plugin(
                        &StructureDecoder::new_weak(options),
                        &fields,
                    )?))
                }
                Some(mode @ ("restls" | "shadow-tls")) => {
                    let empty = IndexMap::new();
                    let options = match map.get("plugin-opts") {
                        None | Some(DynValue::Null) => &empty,
                        Some(DynValue::Map(options)) => options,
                        Some(_) => return Err(format!("{mode} plugin options must be a mapping")),
                    };
                    let address = if adapter.server.contains(':') {
                        format!("[{}]:{port}", adapter.server)
                    } else {
                        format!("{}:{port}", adapter.server)
                    };
                    let options = StructureDecoder::new_weak(options);
                    let fields = StructureDecoder::new_weak(map);
                    let tls = if mode == "restls" {
                        parse_restls_plugin(&options, &fields)
                    } else {
                        parse_shadow_tls_plugin(&options, &fields, home)
                    }
                    .map_err(|error| {
                        format!("ss {address} initialize {mode}-plugin error: {error}")
                    })?;
                    Some(ShadowsocksPlugin::Tls(Box::new(tls)))
                }
                _ => None,
            };
            let version = StructureDecoder::new_weak(map)
                .get_i64_opt("udp-over-tcp-version")
                .map_err(|error| error.to_string())?
                .unwrap_or_default();
            let version = match version {
                0 | 1 => UotVersion::Legacy,
                2 => UotVersion::V2,
                _ => return Err(format!("unknown udp over tcp protocol version: {version}")),
            };
            adapter.udp_transport =
                if plugin.as_deref() == Some("kcptun") || get_bool(map, "udp-over-tcp", false) {
                    ShadowsocksUdpTransport::Stream(version)
                } else {
                    ShadowsocksUdpTransport::Datagram
                };
            Arc::new(adapter)
        }
        "trojan" => {
            let password = get_str(map, "password")
                .ok_or_else(|| format!("trojan proxy `{name}` missing `password`"))?;
            let mut tls = parse_tls_opts(map, &server);
            tls.ech = ech::parse(map.get("ech-opts"))?;
            let network = if get_str(map, "network")
                .is_some_and(|value| value.eq_ignore_ascii_case("grpc"))
            {
                let sni = get_str(map, "sni")
                    .filter(|name| !name.is_empty())
                    .unwrap_or_else(|| server.clone());
                tls.server_name = Some(sni.clone());
                let authority = if sni.parse::<Ipv6Addr>().is_ok() {
                    format!("[{sni}]")
                } else {
                    sni
                };
                parse_grpc_network(map, authority)?
            } else {
                let host = get_str(map, "sni")
                    .filter(|name| !name.is_empty())
                    .unwrap_or_else(|| server.clone());
                parse_stream_network(map, &host)?
            };
            if !map.contains_key("alpn") {
                let alpn = match network {
                    StreamNetwork::Tcp
                    | StreamNetwork::Http1(_)
                    | StreamNetwork::Http2(_)
                    | StreamNetwork::Grpc { .. }
                    | StreamNetwork::Xhttp(_) => trojan::DEFAULT_ALPN,
                    StreamNetwork::Ws(_) | StreamNetwork::HttpUpgrade(_) => trojan::DEFAULT_WS_ALPN,
                };
                tls.alpn = alpn.iter().map(|value| (*value).to_owned()).collect();
            }
            let gun = matches!(network, StreamNetwork::Grpc { .. });
            let restls_browser = matches!(
                network,
                StreamNetwork::Tcp
                    | StreamNetwork::Grpc { .. }
                    | StreamNetwork::Ws(_)
                    | StreamNetwork::HttpUpgrade(_)
            );
            let mut adapter = TrojanAdapter::new(name, server, port, &password, tls, network, udp);
            let fields = StructureDecoder::new_proxy_or_inbound(map);
            if let Some(shadow_tls) = parse_shadow_tls(&fields)? {
                adapter.tls_layer = TlsLayer::ShadowTls(shadow_tls);
                let text = |key| {
                    fields
                        .get_string_opt(key)
                        .map_err(|error| error.to_string())
                };
                adapter.tls.ech = None;
                adapter.tls.certificate_name =
                    text("name-cert-verify")?.filter(|name| !name.is_empty());
                adapter.client_key_files = ClientKeyFiles::configure(
                    &mut adapter.tls,
                    home,
                    text("certificate")?,
                    text("private-key")?,
                    "ShadowTLS",
                )?;
            } else if let Some(restls) = parse_restls(&fields, restls_browser)? {
                adapter.tls.server_name = fields
                    .get_string_opt("sni")
                    .map_err(|error| error.to_string())?;
                adapter.tls.certificate_name = fields
                    .get_string_opt("name-cert-verify")
                    .map_err(|error| error.to_string())?
                    .filter(|name| !name.is_empty());
                let restls = if restls_browser {
                    restls_for_carrier(restls, &adapter.tls, &adapter.network)?
                } else {
                    restls
                };
                adapter.tls_layer = TlsLayer::Restls(restls);
            } else if let Some(jls) = parse_proxy_jls(
                &fields,
                &adapter.server,
                stream_alpn(&adapter.network, true),
                ProxyType::Trojan,
            )? {
                adapter.tls_layer = jls;
            } else if let Some(reality) = parse_reality(&fields)? {
                adapter.tls_layer = TlsLayer::Reality(reality);
            } else if gun {
                adapter.client_key_files = configure_gun_tls(&fields, home, &mut adapter.tls)?;
            }
            if let Some(ss) = TrojanSsOptions::parse(fields.get("ss-opts"), "ss-opts")? {
                adapter.ss_cipher = Some(trojan::TrojanCipher::new(&ss.method, &ss.password)?);
            }
            Arc::new(adapter)
        }
        "vless" => {
            let uuid = get_str(map, "uuid")
                .ok_or_else(|| format!("vless proxy `{name}` missing `uuid`"))?;
            // An unspecified plaintext VLESS WebSocket Host is generated for each dial.
            let ws_host = if get_bool(map, "tls", false) {
                &server
            } else {
                ""
            };
            let mut network = parse_v2ray_stream_network(map, &server, port, ws_host)?;
            let tls = parse_v2ray_tls_opts(map, &server, &network)?;
            if let StreamNetwork::Ws(ws) | StreamNetwork::HttpUpgrade(ws) = &mut network
                && (tls.is_some() || !ws.host.is_empty())
            {
                // Mihomo's HTTP writer uses its default only when the header is absent.
                let is_user_agent =
                    |(name, _): &(String, String)| name.eq_ignore_ascii_case("User-Agent");
                let user_agent = ws
                    .headers
                    .iter()
                    .find(|header| is_user_agent(header))
                    .map_or_else(
                        || "Go-http-client/1.1".to_owned(),
                        |(_, value)| value.clone(),
                    );
                ws.headers.retain(|header| !is_user_agent(header));
                if !user_agent.is_empty() {
                    ws.headers.push(("User-Agent".to_owned(), user_agent));
                }
            }
            let fields = StructureDecoder::new_proxy_or_inbound(map);
            let host = v2ray_tls_host(&network, &server);
            let carrier_host = host.to_owned();
            let gun = matches!(network, StreamNetwork::Grpc { .. });
            // The XHTTP network is attached after the TLS layer is configured.
            let xhttp = get_str(map, "network").as_deref() == Some("xhttp");
            let xhttp_version = xhttp.then(|| {
                mahoro_transport::xhttp::HttpVersion::from_alpn(&get_str_list(map, "alpn"))
            });
            let jls_alpn = if xhttp_version == Some(mahoro_transport::xhttp::HttpVersion::Http2) {
                Some("h2")
            } else {
                stream_alpn(&network, true)
            };
            let jls = parse_v2ray_jls(&fields, host, jls_alpn, ProxyType::Vless)?;
            let reality = parse_reality(&fields)?;
            let flow = get_str(map, "flow");
            let encryption = fields
                .get_string_opt("encryption")
                .map_err(|error| error.to_string())?;
            if jls.is_some() {
                reject_conflicting_tls_options(
                    &fields,
                    "jls-opts",
                    &[
                        ("shadow-tls-opts", &["password"]),
                        ("restls-opts", &["password"]),
                        ("reality-opts", &["public-key"]),
                    ],
                )?;
                if tls.is_none() {
                    return Err("JLS requires TLS".to_owned());
                }
            } else if reality.is_some() {
                reject_conflicting_tls_options(
                    &fields,
                    "reality-opts",
                    &[
                        ("shadow-tls-opts", &["password"]),
                        ("restls-opts", &["password"]),
                        ("jls-opts", &["username", "password"]),
                    ],
                )?;
                if tls.is_none() {
                    return Err("REALITY requires TLS".to_owned());
                }
            }
            let mut adapter = VlessAdapter::new(
                name,
                server,
                port,
                &uuid,
                flow,
                encryption.as_deref(),
                tls,
                network,
                udp,
            )?;
            if let Some(jls) = jls {
                adapter.tls_layer = Arc::new(jls);
            } else if let Some(reality) = reality {
                adapter.tls_layer = Arc::new(TlsLayer::Reality(reality));
            } else if let Some(shadow) = parse_shadow_tls(&fields)? {
                let tls = adapter.tls.as_mut().ok_or("ShadowTLS requires TLS")?;
                tls.ech = None;
                adapter.client_key_files = if gun {
                    configure_gun_tls(&fields, home, tls)?
                } else {
                    configure_vless_shadow_tls(&fields, home, tls, carrier_host)?
                };
                adapter.tls_layer = Arc::new(TlsLayer::ShadowTls(shadow));
            } else if let Some(restls) = parse_restls(&fields, true)? {
                let tls = adapter.tls.as_mut().ok_or("Restls requires TLS")?;
                tls.certificate_name =
                    get_str(map, "name-cert-verify").filter(|name| !name.is_empty());
                if !gun {
                    // VLESS passes its carrier host to Restls when servername is absent.
                    tls.server_name = get_str(map, "servername")
                        .filter(|name| !name.is_empty())
                        .or(Some(carrier_host));
                    tls.ech = None;
                }
                let restls = if let Some(version) = xhttp_version {
                    restls.with_browser_profile(&xhttp::version_tls(tls.clone(), version))?
                } else {
                    restls_for_carrier(restls, tls, &adapter.network)?
                };
                adapter.tls_layer = Arc::new(TlsLayer::Restls(restls));
            } else if let Some(tls) = &mut adapter.tls {
                let text = |key| {
                    fields
                        .get_string_opt(key)
                        .map_err(|error| error.to_string())
                };
                tls.certificate_name = text("name-cert-verify")?.filter(|name| !name.is_empty());
                adapter.client_key_files = ClientKeyFiles::configure(
                    tls,
                    home,
                    text("certificate")?,
                    text("private-key")?,
                    "VLESS",
                )?;
            }
            if get_str(map, "network").as_deref() == Some("xhttp") {
                adapter.network =
                    StreamNetwork::Xhttp(Arc::new(xhttp::Network::decode(map, &adapter, home)?));
            }
            if matches!(
                get_str(map, "packet-encoding").as_deref(),
                Some("packetaddr" | "packet")
            ) || (get_bool(map, "packet-addr", false) && !get_bool(map, "xudp", false))
            {
                adapter.udp_mode = VlessUdpMode::PacketAddr;
            }
            Arc::new(adapter)
        }
        "vmess" => {
            let uuid = get_str(map, "uuid")
                .ok_or_else(|| format!("vmess proxy `{name}` missing `uuid`"))?;
            let cipher = get_str(map, "cipher").unwrap_or_else(|| "auto".to_string());
            let network = parse_v2ray_stream_network(map, &server, port, &server)?;
            let tls = parse_v2ray_tls_opts(map, &server, &network)?;
            let mut adapter =
                VmessAdapter::new(name, server, port, &uuid, &cipher, tls, network, udp)?;
            let fields = StructureDecoder::new_proxy_or_inbound(map);
            let mkcp = match fields.get("mkcp-opts") {
                None | Some(DynValue::Null) => mkcp::Config::default(),
                Some(DynValue::Map(options)) => {
                    mkcp::Config::decode(&StructureDecoder::new_proxy_or_inbound(options))
                        .map_err(|error| format!("mkcp-opts: {error}"))?
                }
                Some(_) => return Err("'mkcp-opts' is not a map".to_owned()),
            };
            if matches!(get_str(map, "network").as_deref(), Some("mkcp" | "kcp")) {
                mkcp.validate().map_err(|error| error.to_string())?;
                let preference = fields
                    .get_string_opt("ip-version")
                    .map_err(|error| error.to_string())?
                    .unwrap_or_default();
                adapter.mkcp = Some((mkcp, DirectIpPreference::from_config(&preference)));
            }
            adapter.configure_tls_layer(&fields, home)?;
            if matches!(adapter.network, StreamNetwork::Grpc { .. })
                && matches!(adapter.tls_layer.as_ref(), TlsLayer::Standard)
                && let Some(tls) = &mut adapter.tls
            {
                adapter.client_key_files = configure_gun_tls(&fields, home, tls)?;
            }
            if get_str(map, "network").as_deref() == Some("mekya") {
                adapter.mekya = Some(mekya::Client::decode(&fields, &adapter.server, port)?);
                if let Some(tls) = &mut adapter.tls {
                    if tls.alpn.is_empty() {
                        tls.alpn = vec!["h2".to_owned(), "http/1.1".to_owned()];
                    }
                    if matches!(adapter.tls_layer.as_ref(), TlsLayer::Standard) {
                        let text = |key| {
                            fields
                                .get_string_opt(key)
                                .map_err(|error| error.to_string())
                        };
                        tls.certificate_name =
                            text("name-cert-verify")?.filter(|name| !name.is_empty());
                        adapter.client_key_files = ClientKeyFiles::configure(
                            tls,
                            home,
                            text("certificate")?,
                            text("private-key")?,
                            "VMess Mekya",
                        )?;
                    }
                }
            }
            adapter.options.global_padding = get_bool(map, "global-padding", false);
            adapter.options.authenticated_length = get_bool(map, "authenticated-length", false);
            if let Some(raw) = get_str(map, "alterId") {
                adapter.options.alter_id = raw
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid VMess alterId `{raw}`"))?;
            }
            let encoding = get_str(map, "packet-encoding");
            adapter.udp_mode =
                if encoding.as_deref() == Some("xudp") || get_bool(map, "xudp", false) {
                    VmessUdpMode::Xudp
                } else if matches!(encoding.as_deref(), Some("packetaddr" | "packet"))
                    || get_bool(map, "packet-addr", false)
                {
                    VmessUdpMode::PacketAddr
                } else {
                    VmessUdpMode::Fixed
                };
            let adapter = Arc::new(adapter);
            if let TlsLayer::TlsMirror(client) = adapter.tls_layer.as_ref() {
                client.bind_adapter(&adapter);
            }
            adapter
        }
        #[cfg(feature = "proto-ssh")]
        "ssh" => Arc::new(ssh::Ssh::from_config(
            name,
            server,
            port,
            &decoder,
            home,
            provider_name,
        )?),
        "shadowquic" => Arc::new(shadowquic::ShadowQuic::from_config(
            name, server, port, &decoder,
        )?),
        "tuic" => Arc::new(tuic::Tuic::from_config(name, server, port, &decoder, home)?),
        other => return Err(format!("unsupported proxy type `{other}` for `{name}`")),
    };
    let upstream = get_str(map, "dialer-proxy").filter(|name| !name.is_empty());
    Ok(ConfiguredProxy::wrap(
        adapter, upstream, multipath, fast_open,
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use indexmap::IndexMap;
    use mahoro_common::metadata::{Metadata, Network};
    use mahoro_common::structure::DynValue;
    use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
    use mahoro_net::dialer::{DialOptions, Dialer};
    use mahoro_transport::socks5::{SocksAddr, server_handshake};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::adapter::{DialContext, ProxyAdapter, ProxyType, url_test_delay};
    use crate::outbound::{
        DirectAdapter, RejectAdapter, Socks5Adapter, parse_proxy, parse_proxy_at,
    };

    #[test]
    fn zerotier_selection_controls_availability_without_starting_the_node() {
        let map: IndexMap<String, DynValue> = [
            ("name".to_owned(), DynValue::String("vpn".to_owned())),
            ("type".to_owned(), DynValue::String("zerotier".to_owned())),
            (
                "network".to_owned(),
                DynValue::String("ff0050ffff000000".to_owned()),
            ),
            ("udp".to_owned(), DynValue::Bool(true)),
        ]
        .into_iter()
        .collect();
        let result = parse_proxy_at(&map, std::path::Path::new("."));
        if crate::ZEROTIER_ENABLED {
            let adapter = result.unwrap();
            assert_eq!(adapter.proxy_type(), ProxyType::ZeroTier);
            assert_eq!(adapter.proxy_type().as_str(), "ZeroTier");
            assert!(adapter.support_udp());
            assert!(adapter.is_l3_protocol(&Metadata::default()));
        } else {
            assert_eq!(result.err().unwrap(), "zerotier outbound is unavailable");
        }
    }

    #[test]
    fn vless_security_layers_are_selected_for_supported_carriers() {
        let text = |value: &str| DynValue::String(value.to_owned());
        let map = |extra: &[(&str, DynValue)]| -> IndexMap<String, DynValue> {
            let mut map: IndexMap<String, DynValue> = [
                ("name", text("vless")),
                ("type", text("vless")),
                ("server", text("127.0.0.1")),
                ("port", DynValue::Int(443)),
                ("uuid", text("b831381d-6324-4d53-ad4f-8cda48b30811")),
                ("tls", DynValue::Bool(true)),
                ("servername", text("example.com")),
            ]
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect();
            map.extend(
                extra
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), value.clone())),
            );
            map
        };
        let options = |pairs: &[(&str, DynValue)]| {
            DynValue::Map(
                pairs
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), value.clone()))
                    .collect(),
            )
        };
        let shadow_tls = options(&[
            ("password", DynValue::String("secret".to_owned())),
            ("version", DynValue::Int(3)),
        ]);
        let restls = options(&[
            ("password", DynValue::String("secret".to_owned())),
            ("version-hint", DynValue::String("tls13".to_owned())),
        ]);
        let xhttp = DynValue::String("xhttp".to_owned());
        let websocket = DynValue::String("ws".to_owned());
        let upgrade = options(&[("v2ray-http-upgrade", DynValue::Bool(true))]);
        for extra in [
            vec![("restls-opts", restls.clone())],
            vec![("network", text("tcp")), ("restls-opts", restls.clone())],
            vec![("network", text("http")), ("restls-opts", restls.clone())],
            vec![("network", text("h2")), ("restls-opts", restls.clone())],
            vec![("network", xhttp.clone()), ("restls-opts", restls.clone())],
            vec![
                ("network", xhttp.clone()),
                ("shadow-tls-opts", shadow_tls.clone()),
            ],
            vec![
                ("network", xhttp.clone()),
                ("shadow-tls-opts", shadow_tls.clone()),
                (
                    "xhttp-opts",
                    options(&[("download-settings", options(&[]))]),
                ),
            ],
            vec![
                ("flow", text("xtls-rprx-vision")),
                ("restls-opts", restls.clone()),
            ],
            vec![
                ("network", xhttp.clone()),
                ("restls-opts", options(&[("version-hint", text("tls13"))])),
                (
                    "xhttp-opts",
                    options(&[("download-settings", options(&[]))]),
                ),
            ],
            vec![
                ("network", websocket.clone()),
                ("restls-opts", restls.clone()),
            ],
            vec![
                ("network", websocket),
                ("restls-opts", restls.clone()),
                ("ws-opts", upgrade),
            ],
        ] {
            assert!(parse_proxy_at(&map(&extra), std::path::Path::new(".")).is_ok());
        }
        for (config, expected) in [
            (
                map(&[
                    ("network", xhttp.clone()),
                    ("shadow-tls-opts", options(&[("version", DynValue::Int(1))])),
                    (
                        "xhttp-opts",
                        options(&[(
                            "download-settings",
                            options(&[("tls", DynValue::Bool(false))]),
                        )]),
                    ),
                ]),
                "xhttp download-settings: ShadowTLS requires TLS",
            ),
            (
                map(&[
                    ("tls", DynValue::Bool(false)),
                    ("restls-opts", restls.clone()),
                ]),
                "Restls requires TLS",
            ),
            (
                map(&[
                    ("network", xhttp),
                    ("restls-opts", restls),
                    (
                        "xhttp-opts",
                        options(&[(
                            "download-settings",
                            options(&[("tls", DynValue::Bool(false))]),
                        )]),
                    ),
                ]),
                "xhttp download-settings: Restls requires TLS",
            ),
        ] {
            let error = parse_proxy_at(&config, std::path::Path::new("."))
                .err()
                .expect("Go fallback");
            assert_eq!(error, expected);
        }
    }

    fn test_ctx() -> DialContext {
        DialContext::new(
            Arc::new(Dialer::new(DialOptions::default())),
            Arc::new(DnsResolver::new(ResolverConfig::default())),
        )
    }

    #[tokio::test]
    async fn direct_reject_socks5_and_url_test_work_end_to_end() {
        let ctx = test_ctx();

        // Start a loopback HTTP/echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        if buf[..n].starts_with(b"HEAD ") {
                            let _ = s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
                        } else {
                            let _ = s.write_all(&buf[..n]).await;
                        }
                    }
                });
            }
        });

        // Direct dial + url_test_delay
        let direct = DirectAdapter::new();
        let meta = Metadata {
            network: Network::Tcp,
            dst_ip: Some(echo_addr.ip()),
            dst_port: echo_addr.port(),
            ..Default::default()
        };
        let mut st = direct.dial_tcp(&meta, &ctx).await.unwrap();
        st.write_all(b"hello").await.unwrap();
        let mut resp = [0u8; 5];
        st.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"hello");

        let delay = url_test_delay(
            &direct,
            &ctx,
            &format!("http://127.0.0.1:{}/generate_204", echo_addr.port()),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(delay >= 1);
        assert_eq!(direct.delay_history().len(), 1);

        let reject = RejectAdapter::reject();
        let mut rejected = reject.dial_tcp(&meta, &ctx).await.unwrap();
        assert_eq!(rejected.read(&mut resp).await.unwrap(), 0);
        assert!(rejected.write_all(b"blocked").await.is_err());

        // SOCKS5 proxy adapter through a loopback SOCKS5 server
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = socks_listener.accept().await.unwrap();
            let (target, _cmd, _) = server_handshake(&mut s, socks_addr, None).await.unwrap();
            if let SocksAddr::Ipv4(ip, port) = target {
                let mut upstream = tokio::net::TcpStream::connect((ip, port)).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut s, &mut upstream).await;
            }
        });

        let socks = Socks5Adapter::new(
            "local-socks".to_string(),
            "127.0.0.1".to_string(),
            socks_addr.port(),
            None,
            None,
            true,
        );
        let mut s2 = socks.dial_tcp(&meta, &ctx).await.unwrap();
        s2.write_all(b"via5!").await.unwrap();
        let mut out2 = [0u8; 5];
        s2.read_exact(&mut out2).await.unwrap();
        assert_eq!(&out2, b"via5!");
    }

    #[test]
    fn parses_yaml_proxy_mappings() {
        let mut map = IndexMap::new();
        map.insert("name".into(), DynValue::String("hk-ss".into()));
        map.insert("type".into(), DynValue::String("ss".into()));
        map.insert("server".into(), DynValue::String("1.2.3.4".into()));
        map.insert("port".into(), DynValue::Uint(8388));
        map.insert("cipher".into(), DynValue::String("aes-256-gcm".into()));
        map.insert("password".into(), DynValue::String("pw".into()));
        map.insert("udp".into(), DynValue::Bool(true));

        let proxy = parse_proxy(&map).unwrap();
        assert_eq!(proxy.name(), "hk-ss");
        assert_eq!(proxy.proxy_type(), ProxyType::Shadowsocks);
        assert!(proxy.support_udp());
    }
}
