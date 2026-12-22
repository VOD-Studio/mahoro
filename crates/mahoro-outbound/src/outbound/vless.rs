//! VLESS outbound adapter (including XTLS Vision, XHTTP, XUDP, and PacketAddr).

use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use indexmap::IndexMap;
use mahoro_common::constant::LogLevel;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_net::dialer::DEFAULT_TCP_TIMEOUT;
use mahoro_tls::client::TlsClientOptions;
use mahoro_tls::fingerprint;
use mahoro_tls::record_tls::RecordTlsStream;
use mahoro_transport::h2stream::close_empty_http2;
use mahoro_transport::packetaddr::{self, PacketAddr};
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::vless::encryption::ClientInstance as VlessEncryptionClient;
use mahoro_transport::vless::vision::{self as vless_vision, VisionStream};
use mahoro_transport::vless::{
    CMD_MUX as VLESS_CMD_MUX, CMD_TCP as VLESS_CMD_TCP, CMD_UDP as VLESS_CMD_UDP,
    FLOW_VISION as VLESS_FLOW_VISION, VlessAddons, VlessStream, map_uuid as map_vless_uuid,
};
use mahoro_transport::xudp::Xudp;
use tokio::io::{AsyncRead, AsyncWrite};
use uuid::Uuid;

use super::config::{
    configure_gun_tls, parse_v2ray_stream_network, reject_conflicting_tls_options,
    restls_for_carrier, v2ray_tls_host,
};
use super::{
    ClientKeyFiles, StreamNetwork, StreamTls, TlsLayer, configure_vless_shadow_tls,
    dial_server_stream, dial_server_transport, ech, get_bool, get_str, get_str_list,
    metadata_to_socks_addr, parse_reality, parse_restls, parse_shadow_tls, parse_v2ray_jls,
    parse_v2ray_tls_opts, resolve_proxy_addrs, stream_alpn, xhttp,
};
use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext, ProxyAdapter,
    ProxyType, TrackedDatagram, resolve_udp_target, with_pending_handshake,
};

#[derive(Debug)]
pub struct VlessAdapter {
    name: String,
    pub(super) server: String,
    pub(super) port: u16,
    uuid: Uuid,
    addons: Option<VlessAddons>,
    encryption: Option<Arc<VlessEncryptionClient>>,
    pub(super) tls: Option<TlsClientOptions>,
    pub(super) client_key_files: Option<ClientKeyFiles>,
    pub(super) tls_layer: Arc<TlsLayer>,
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

    pub(super) fn from_config(
        name: String,
        server: String,
        port: u16,
        udp: bool,
        map: &IndexMap<String, DynValue>,
        home: &Path,
    ) -> Result<Self, String> {
        let uuid =
            get_str(map, "uuid").ok_or_else(|| format!("vless proxy `{name}` missing `uuid`"))?;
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
        let xhttp_version = xhttp
            .then(|| mahoro_transport::xhttp::HttpVersion::from_alpn(&get_str_list(map, "alpn")));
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
        let mut adapter = Self::new(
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
            tls.certificate_name = get_str(map, "name-cert-verify").filter(|name| !name.is_empty());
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
        Ok(adapter)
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

pub(super) fn xudp_source(metadata: &Metadata) -> Option<SocketAddr> {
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
