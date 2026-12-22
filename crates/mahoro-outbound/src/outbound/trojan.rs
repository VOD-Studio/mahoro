//! Trojan outbound adapter.

use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::path::Path;

use indexmap::IndexMap;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_common::trojan_ss::TrojanSsOptions;
use mahoro_tls::client::TlsClientOptions;
use mahoro_transport::trojan::{
    self, CMD_TCP as TROJAN_CMD_TCP, KEY_LEN as TROJAN_KEY_LEN, TrojanUdp,
};
use tokio::io::AsyncWriteExt;

use super::config::{
    configure_gun_tls, parse_grpc_network, parse_stream_network, restls_for_carrier,
};
use super::{
    ClientKeyFiles, StreamNetwork, StreamTls, TlsLayer, dial_server_stream, ech, get_str,
    metadata_to_socks_addr, parse_proxy_jls, parse_reality, parse_restls, parse_shadow_tls,
    parse_tls_opts, stream_alpn,
};
use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext, ProxyAdapter,
    ProxyType, TrackedDatagram, resolve_udp_target, with_remote_ip,
};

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

    pub(super) fn from_config(
        name: String,
        server: String,
        port: u16,
        udp: bool,
        map: &IndexMap<String, DynValue>,
        home: &Path,
    ) -> Result<Self, String> {
        let password = get_str(map, "password")
            .ok_or_else(|| format!("trojan proxy `{name}` missing `password`"))?;
        let mut tls = parse_tls_opts(map, &server);
        tls.ech = ech::parse(map.get("ech-opts"))?;
        let network =
            if get_str(map, "network").is_some_and(|value| value.eq_ignore_ascii_case("grpc")) {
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
        let mut adapter = Self::new(name, server, port, &password, tls, network, udp);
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
        Ok(adapter)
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
