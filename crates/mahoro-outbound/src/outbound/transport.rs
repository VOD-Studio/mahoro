//! Shared dialer, DNS resolution, TLS layer, and stream transport helpers for outbound adapters.

use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use indexmap::IndexMap;
use mahoro_common::metadata::Metadata;
use mahoro_common::safe_path::SafePath;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::{DnsResolver, IpFamily, QueryInitiator, with_query_initiator};
use mahoro_net::dialer::DEFAULT_TCP_TIMEOUT;
use mahoro_tls::client::{TlsClient, TlsClientOptions, connect_with_finalized_hello};
use mahoro_tls::fingerprint;
use mahoro_tls::jls::{FingerprintedJlsClient, JlsClient};
use mahoro_tls::reality::RealityClient;
use mahoro_transport::grpc::GrpcClient;
use mahoro_transport::h2stream::{Http2Options, connect_http2};
use mahoro_transport::http1stream::{Http1Options, Http1Stream};
use mahoro_transport::restls::RestlsClient;
use mahoro_transport::shadow_tls::{
    V1ClientStream, V2ClientHandshake, V3ClientHandshake, finalize_client_hello,
};
use mahoro_transport::simple_obfs::{self, SimpleObfsMode};
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::ws::WsOptions;

use super::{ech, tlsmirror, websocket, xhttp};
use crate::adapter::{
    BoxedStream, DialContext, DirectIpPreference, with_pending_handshake, with_remote_ip,
};

/// Resolves a destination `(host_or_ip, port)` into one or more [`SocketAddr`] targets.
pub(super) async fn resolve_target_addrs(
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
pub(super) async fn proxy_query<T>(lookup: impl Future<Output = T>) -> T {
    with_query_initiator(QueryInitiator::Proxy, lookup).await
}

pub(super) async fn resolve_proxy_addrs(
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

pub(super) async fn resolve_proxy_peer(
    host: &str,
    port: u16,
    preference: DirectIpPreference,
    resolver: &DnsResolver,
) -> io::Result<SocketAddr> {
    if preference.only().is_none()
        && let Ok(ip) = host.parse::<IpAddr>()
    {
        return Ok(SocketAddr::new(ip.to_canonical(), port));
    }
    resolver
        .resolve_proxy_host(host, preference.only())
        .await
        .map_err(io::Error::other)?
        .choose_socket_addr(preference.preferred().unwrap_or(IpFamily::V4), port)
        .ok_or_else(|| io::Error::other("UDP destination did not resolve"))
}

pub(super) fn metadata_to_socks_addr(metadata: &Metadata) -> io::Result<SocksAddr> {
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
pub(super) struct StreamTls<'a> {
    pub(super) options: &'a TlsClientOptions,
    pub(super) layer: &'a TlsLayer,
    /// The carrier is a WebSocket or HTTPUpgrade handshake.
    pub(super) websocket: bool,
}

#[derive(Debug)]
pub(super) enum TlsLayer {
    Standard,
    ShadowTls(ShadowTlsClient),
    Restls(RestlsClient),
    Jls(JlsTransport),
    Reality(RealityClient),
    TlsMirror(tlsmirror::Client),
}

#[derive(Debug)]
pub(super) enum JlsTransport {
    Standard(JlsClient),
    Fingerprinted(FingerprintedJlsClient),
}

impl JlsTransport {
    pub(super) async fn connect(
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

pub(super) enum ShadowTlsClient {
    V1,
    V2(String),
    V3(String),
}

impl ShadowTlsClient {
    pub(super) fn new(version: i64, password: String) -> Result<Self, String> {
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
pub(super) struct ClientKeyFiles {
    home: PathBuf,
    certificate: PathBuf,
    private_key: PathBuf,
}

impl ClientKeyFiles {
    pub(super) fn configure(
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

    pub(super) async fn tls_options<'a>(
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

#[derive(Debug)]
pub(super) struct TlsPlugin {
    pub(super) layer: TlsLayer,
    pub(super) options: TlsClientOptions,
    pub(super) key_files: Option<ClientKeyFiles>,
}

impl TlsPlugin {
    pub(super) async fn dial(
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
pub(super) struct SimpleObfsOptions {
    pub(super) mode: SimpleObfsMode,
    host: String,
}

impl SimpleObfsOptions {
    pub(super) fn parse(options: Option<&DynValue>) -> Result<Self, String> {
        Self::parse_optional(options)?.ok_or_else(|| "obfs mode error: ".to_owned())
    }

    pub(super) fn parse_optional(options: Option<&DynValue>) -> Result<Option<Self>, String> {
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

    pub(super) fn wrap(&self, stream: BoxedStream, port: u16) -> io::Result<BoxedStream> {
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

pub(super) async fn dial_server_transport(
    server: &str,
    port: u16,
    tls: Option<StreamTls<'_>>,
    require_h2_alpn: bool,
    ctx: &DialContext,
) -> io::Result<(BoxedStream, Option<IpAddr>)> {
    let transport = dial_server_with_alpn(server, port, tls, require_h2_alpn, ctx).await?;
    Ok((transport.stream, transport.peer))
}

pub(super) struct ServerTransport {
    pub(super) stream: BoxedStream,
    pub(super) peer: Option<IpAddr>,
    pub(super) tls_h2: Option<bool>,
}

pub(super) async fn dial_server_with_alpn(
    server: &str,
    port: u16,
    tls: Option<StreamTls<'_>>,
    require_h2_alpn: bool,
    ctx: &DialContext,
) -> io::Result<ServerTransport> {
    let tcp = connect_server(server, port, ctx).await?;
    wrap_server_tls(tcp, server, tls, require_h2_alpn, ctx).await
}

pub(super) async fn connect_server(
    server: &str,
    port: u16,
    ctx: &DialContext,
) -> io::Result<BoxedStream> {
    if let Some(stream) = ctx.dial_via_proxy(server, port).await? {
        return Ok(stream);
    }
    let addrs = resolve_proxy_addrs(server, port, ctx.ip_preference.only(), &ctx.resolver).await?;
    let tcp = match ctx.ip_preference.preferred() {
        Some(family) => {
            ctx.dialer
                .dial_tcp_preferred(&addrs, family == IpFamily::V6, None)
                .await?
        }
        None => ctx.dialer.dial_tcp_dual_stack(&addrs, None).await?,
    };
    ctx.capture_brutal_socket(&tcp);
    Ok(Box::new(tcp))
}

pub(super) async fn wrap_server_tls(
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

pub(super) async fn connect_standard_tls(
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

pub(super) fn stream_alpn(network: &StreamNetwork, wrapped_tls: bool) -> Option<&'static str> {
    match network {
        StreamNetwork::Http2(_) | StreamNetwork::Grpc { .. } => Some("h2"),
        StreamNetwork::Ws(_) | StreamNetwork::HttpUpgrade(_) if wrapped_tls => Some("http/1.1"),
        _ => None,
    }
}

/// Dials the configured peer over TCP and applies its TLS and stream transport.
pub(super) async fn dial_server_stream(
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
