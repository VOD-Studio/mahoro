//! VMess AEAD outbound adapter (including mKCP, Mekya, TLSMirror, XUDP, and PacketAddr).

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use indexmap::IndexMap;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::IpFamily;
use mahoro_net::dialer::DEFAULT_TCP_TIMEOUT;
use mahoro_net::interfaces::canonical_socket_address;
use mahoro_tls::client::TlsClientOptions;
use mahoro_transport::mkcp;
use mahoro_transport::packetaddr;
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::vmess::{
    CMD_MUX as VMESS_CMD_MUX, CMD_TCP as VMESS_CMD_TCP, CMD_UDP as VMESS_CMD_UDP,
    VmessDatagramMode, VmessDatagrams, VmessOptions, VmessSecurity, VmessStream,
};
use mahoro_transport::xudp::Xudp;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use uuid::Uuid;

use super::config::{
    configure_gun_tls, parse_alpn, parse_v2ray_stream_network, reject_conflicting_tls_options,
    restls_for_carrier, v2ray_tls_host,
};
use super::vless::xudp_source;
use super::{
    ClientKeyFiles, DatagramRelay, StreamNetwork, StreamTls, TlsLayer, connect_standard_tls,
    dial_server_stream, get_bool, get_str, mekya, metadata_to_socks_addr, parse_reality,
    parse_restls, parse_shadow_tls, parse_v2ray_jls, parse_v2ray_tls_opts, stream_alpn, tlsmirror,
};
use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext,
    DirectIpPreference, ProxyAdapter, ProxyType, TrackedDatagram, resolve_udp_target,
    with_pending_handshake, with_remote_ip,
};

#[derive(Debug)]
pub struct VmessAdapter {
    name: String,
    pub(super) server: String,
    pub(super) port: u16,
    uuid: Uuid,
    security: VmessSecurity,
    options: VmessOptions,
    pub(super) tls: Option<TlsClientOptions>,
    pub(super) tls_layer: Arc<TlsLayer>,
    pub(super) client_key_files: Option<ClientKeyFiles>,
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

    pub(super) fn from_config(
        name: String,
        server: String,
        port: u16,
        udp: bool,
        map: &IndexMap<String, DynValue>,
        home: &Path,
    ) -> Result<Arc<Self>, String> {
        let uuid =
            get_str(map, "uuid").ok_or_else(|| format!("vmess proxy `{name}` missing `uuid`"))?;
        let cipher = get_str(map, "cipher").unwrap_or_else(|| "auto".to_string());
        let network = parse_v2ray_stream_network(map, &server, port, &server)?;
        let tls = parse_v2ray_tls_opts(map, &server, &network)?;
        let mut adapter = Self::new(name, server, port, &uuid, &cipher, tls, network, udp)?;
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
        adapter.udp_mode = if encoding.as_deref() == Some("xudp") || get_bool(map, "xudp", false) {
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
        Ok(adapter)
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
