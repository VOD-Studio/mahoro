use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::StructureDecoder;
use mahoro_dns::resolver::DnsResolver;
use mahoro_tls::jls::client_trust_roots;
use mahoro_tls::time::NtpTime;
use mahoro_transport::shadowquic::{Association, Client};
use mahoro_transport::socks5::SocksAddr;
use quinn_jls::congestion::{CubicConfig, NewRenoConfig};
use quinn_jls::crypto::rustls::QuicClientConfig;
use quinn_jls::{
    ClientConfig, Endpoint, EndpointConfig, TokioRuntime, TransportConfig, VarInt, rustls,
};
use quinn_proto_jls::QUIC_VERSION_2;
use tokio::sync::Mutex;

use super::metadata_to_socks_addr;
use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext,
    DirectIpPreference, PooledDialContext, ProxyAdapter, ProxyType, TrackedDatagram,
    resolve_direct_udp_target, resolve_udp_target, with_remote_ip,
};

pub(super) struct ShadowQuic {
    name: String,
    server: String,
    port: u16,
    username: String,
    password: String,
    sni: String,
    alpn: Vec<Vec<u8>>,
    version: u32,
    udp_over_stream: bool,
    transport: Arc<TransportConfig>,
    interface: Option<String>,
    mark: Option<u32>,
    preference: DirectIpPreference,
    active: Mutex<Option<(PooledDialContext, Arc<Client>)>>,
    delays: DelayStore,
}

impl ShadowQuic {
    pub(super) fn from_config(
        name: String,
        server: String,
        port: u16,
        fields: &StructureDecoder<'_>,
    ) -> Result<Self, String> {
        let text = |key| {
            fields
                .get_string_opt(key)
                .map_err(|error| error.to_string())
        };
        let flag = |key| {
            fields
                .get_bool_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let integer = |key| fields.get_i64_opt(key).map_err(|error| error.to_string());
        let strings = |key| {
            fields
                .get_string_slice_opt(key)
                .map_err(|error| error.to_string())
        };
        let size = |key, default| {
            let value = integer(key)?.filter(|value| *value != 0).unwrap_or(default);
            u64::try_from(value)
                .ok()
                .and_then(|value| VarInt::from_u64(value).ok())
                .ok_or_else(|| format!("invalid ShadowQUIC {key}: {value}"))
        };

        for option in ["up", "down"] {
            if text(option)?.is_some_and(|value| !value.is_empty() && value != "0") {
                return Err(format!("ShadowQUIC {option} is unsupported"));
            }
        }
        if text("dialer-proxy")?.is_some_and(|value| !value.is_empty()) {
            return Err("ShadowQUIC dialer-proxy is unsupported".into());
        }
        if flag("zero-rtt")? {
            return Err("ShadowQUIC zero-rtt is unsupported".into());
        }
        let mut versions = strings("quic-versions")?
            .unwrap_or_default()
            .iter()
            .map(|version| parse_version(version))
            .collect::<Result<Vec<_>, _>>()?;
        versions.dedup();
        let version = match versions.as_slice() {
            [] => 1,
            [version] => *version,
            _ => return Err("ShadowQUIC version negotiation is unsupported".into()),
        };
        let sni = text("sni")?
            .filter(|sni| !sni.is_empty())
            .unwrap_or_else(|| server.clone());
        let alpn = strings("alpn")?.unwrap_or_else(|| vec!["h3".to_owned()]);
        let mut transport = TransportConfig::default();
        let streams = size("max-open-streams", 1024)?;
        transport
            .max_concurrent_bidi_streams(streams)
            .max_concurrent_uni_streams(streams)
            .stream_receive_window(size("recv-window-conn", 15 * 1024 * 1024 / 10)?)
            .receive_window(size("recv-window", 64 * 1024 * 1024 / 10)?)
            .max_datagram_frame_size(size("max-datagram-frame-size", 1400)?);
        if let Some(interval) = integer("keep-alive-interval")?.filter(|interval| *interval > 0) {
            transport.keep_alive_interval(Some(Duration::from_millis(interval as u64)));
        }
        if flag("disable-mtu-discovery")? {
            transport.mtu_discovery_config(None);
        }
        match text("congestion-controller")?.as_deref() {
            None | Some("" | "cubic") => {
                transport.congestion_controller_factory(Arc::new(CubicConfig::default()));
            }
            Some("new_reno") => {
                transport.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
            }
            Some("bbr" | "bbr_meta_v1" | "bbr_meta_v2") => {
                return Err("ShadowQUIC BBR congestion control is unsupported".into());
            }
            _ => {} // The reference leaves its default controller in place for other names.
        }
        Ok(Self {
            name,
            server,
            port,
            sni,
            version,
            username: text("username")?.unwrap_or_default(),
            password: text("password")?.unwrap_or_default(),
            alpn: alpn.into_iter().map(String::into_bytes).collect(),
            udp_over_stream: flag("udp-over-stream")?,
            transport: Arc::new(transport),
            interface: text("interface-name")?.filter(|name| !name.is_empty()),
            mark: integer("routing-mark")?
                .map(|value| value as u32)
                .filter(|value| *value != 0),
            preference: DirectIpPreference::from_config(&text("ip-version")?.unwrap_or_default()),
            active: Mutex::default(),
            delays: DelayStore::new(),
        })
    }

    async fn client(&self, context: &DialContext) -> io::Result<Arc<Client>> {
        if context.has_upstream_proxy() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "ShadowQUIC dialer-proxy is unsupported",
            ));
        }
        let mut active = self.active.lock().await;
        if let Some((previous, client)) = active.as_ref()
            && previous.matches(context)
            && !client.is_closed()
        {
            return Ok(client.clone());
        }
        let peer = resolve_direct_udp_target(
            &context.resolver,
            &Metadata {
                host: self.server.clone(),
                dst_ip: self.server.parse().ok(),
                dst_port: self.port,
                ..Default::default()
            },
            self.preference,
        )
        .await?;
        let mut options = context.dialer.default_options().clone();
        if let Some(interface) = &self.interface {
            options.interface_name = Some(interface.clone());
        }
        if self.mark.is_some() {
            options.routing_mark = self.mark;
        }
        let bind = match peer {
            SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        };
        let socket = context.dialer.bind_udp(bind, Some(&options))?.into_std()?;
        let mut endpoint_config = EndpointConfig::default();
        endpoint_config.supported_versions(vec![self.version]);
        let endpoint = Endpoint::new(endpoint_config, None, socket, Arc::new(TokioRuntime))?;
        let config = self.client_config(context.custom_trust_certificates())?;
        let connecting = endpoint
            .connect_with(config, peer, &self.sni)
            .map_err(io::Error::other)?;
        let connection = tokio::time::timeout(options.connect_timeout, connecting)
            .await?
            .map_err(io::Error::other)?;
        if connection.is_jls() != Some(true) {
            connection.close(0u32.into(), b"JLS authentication failed");
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "shadowquic: JLS authentication failed",
            ));
        }
        let client = Arc::new(Client::new(endpoint, connection));
        *active = Some((PooledDialContext::new(context), client.clone()));
        Ok(client)
    }

    fn client_config(&self, custom_roots: &[String]) -> io::Result<ClientConfig> {
        let roots = rustls::RootCertStore {
            roots: client_trust_roots(custom_roots).roots,
        };
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_details(provider, Arc::new(NtpTime))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.resumption = rustls::client::Resumption::disabled();
        tls.alpn_protocols = self.alpn.clone();
        tls.jls_config = rustls::jls::JlsClientConfig::new(&self.password, &self.username);
        let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
        let mut config = ClientConfig::new(Arc::new(crypto));
        config
            .version(self.version)
            .transport_config(self.transport.clone());
        Ok(config)
    }
}

fn parse_version(value: &str) -> Result<u32, String> {
    match value.trim().to_ascii_lowercase().replace('_', "-").as_str() {
        "v1" | "1" | "rfc9000" | "rfc-9000" => Ok(1),
        "v2" | "2" | "rfc9369" | "rfc-9369" => Ok(QUIC_VERSION_2),
        _ => Err(format!(
            "unsupported QUIC version {value:?} (supported: v1, v2)"
        )),
    }
}

struct ShadowDatagram {
    association: Association,
    resolver: Arc<DnsResolver>,
}

impl DatagramSocket for ShadowDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(self.association.send_to(payload, target))
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let (packet, addr) = self.association.recv().await?;
            let source = match addr {
                SocksAddr::Domain(host, port) => {
                    resolve_udp_target(
                        &self.resolver,
                        &Metadata {
                            host,
                            dst_port: port,
                            ..Default::default()
                        },
                    )
                    .await?
                }
                SocksAddr::Ipv4(ip, port) => SocketAddr::from((ip, port)),
                SocksAddr::Ipv6(ip, port) => SocketAddr::from((ip, port)),
            };
            let len = buffer.len().min(packet.len());
            buffer[..len].copy_from_slice(&packet[..len]);
            Ok((len, source))
        })
    }
}

impl ProxyAdapter for ShadowQuic {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::ShadowQuic
    }
    fn support_udp(&self) -> bool {
        true
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
    fn record_delay(&self, delay: u16) {
        self.delays.push(delay);
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let client = self.client(context).await?;
            let stream = client.connect(&metadata_to_socks_addr(metadata)?).await?;
            Ok(with_remote_ip(Box::new(stream), Some(client.peer_ip())))
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let destination = resolve_udp_target(&context.resolver, metadata).await?;
            let client = self.client(context).await?;
            let association = client.associate(self.udp_over_stream).await?;
            Ok(TrackedDatagram {
                socket: Box::new(ShadowDatagram {
                    association,
                    resolver: context.resolver.clone(),
                }),
                destination,
                direct_ip_preference: None,
                chain: vec![self.name.clone()],
                provider_chain: vec![self.provider_name().to_owned()],
                remote_destination: client.peer_ip().to_string(),
            })
        })
    }
}
