//! TUIC outbound (`adapter/outbound/tuic.go`). A token selects v4, otherwise v5.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::StructureDecoder;
use mahoro_tls::client::{EchSource, TlsClientOptions};
use mahoro_transport::hysteria::PATH_MTU_DISCOVERY_AVAILABLE;
use mahoro_transport::shadowquic::{CongestionOptions, configure_receive_windows};
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::tuic::pool::Pool;
use mahoro_transport::tuic::types::Dialed;
use mahoro_transport::tuic::v5::{Address, MAX_FRAG_SIZE};
use mahoro_transport::tuic::{UdpRelayMode, v4, v5};
use mahoro_transport::uot::{UotClient, UotVersion};
use quinn_jls::congestion::ControllerSwitch;
use quinn_jls::crypto::rustls::{QuicClientConfig, mihomo_quic_provider};
use quinn_jls::rustls::client::Resumption;
use quinn_jls::{ClientConfig, TransportConfig, VarInt};
use tokio::sync::Mutex;
use tokio::time::timeout;

use super::{ClientKeyFiles, ech, quic_socket};
use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext,
    DirectIpPreference, PooledDialContext, ProxyAdapter, ProxyType, TrackedDatagram,
    resolve_direct_udp_target, resolve_udp_target, with_remote_ip,
};

pub(super) struct Tuic {
    name: String,
    config: Arc<DialConfig>,
    client: Version,
    udp_over_stream: Option<UotVersion>,
    active: Mutex<Option<Active>>,
    delays: DelayStore,
}

struct DialConfig {
    /// `ip` replaces the server for dialing; SNI still defaults to the server.
    host: String,
    port: u16,
    server_name: String,
    disable_sni: bool,
    tls: TlsClientOptions,
    client_files: Option<ClientKeyFiles>,
    transport: TransportConfig,
    congestion: Option<CongestionOptions>,
    interface: Option<String>,
    mark: Option<u32>,
    preference: DirectIpPreference,
}

/// The client options of the protocol version the configuration selects.
enum Version {
    V4(v4::client::ClientOptions),
    V5(v5::client::ClientOptions),
}

#[derive(Clone)]
enum Pools {
    V4(Arc<Pool<v4::client::Client>>),
    V5(Arc<Pool<v5::client::Client>>),
}

enum Association {
    V4(v4::client::Association),
    V5(v5::client::Association),
}

struct Active {
    context: PooledDialContext,
    roots: Vec<String>,
    pool: Pools,
}

impl Tuic {
    pub(super) fn from_config(
        name: String,
        server: String,
        port: u16,
        fields: &StructureDecoder<'_>,
        home: &Path,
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
        let integer = |key| {
            fields
                .get_i64_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let nonempty = |key| text(key).map(|value| value.filter(|value| !value.is_empty()));

        let token = nonempty("token")?;
        let request_timeout = match integer("request-timeout")? {
            0 => 8000,
            timeout => timeout,
        };
        flag("reduce-rtt")?;
        let host = nonempty("ip")?.unwrap_or_else(|| server.clone());
        let address = match host.parse::<IpAddr>() {
            Ok(IpAddr::V6(ip)) => format!("[{ip}]:{port}"),
            _ => format!("{host}:{port}"),
        };
        let server_name = nonempty("sni")?.unwrap_or_else(|| server.clone());

        let mut tls = TlsClientOptions {
            certificate_name: nonempty("name-cert-verify")?,
            alpn: fields
                .get_string_slice_opt("alpn")
                .map_err(|error| error.to_string())?
                .unwrap_or_else(|| vec!["h3".to_owned()]),
            skip_cert_verify: flag("skip-cert-verify")?,
            fingerprint: nonempty("fingerprint")?,
            ech: ech::parse(fields.get("ech-opts"))?,
            ..Default::default()
        };
        let client_files = ClientKeyFiles::configure(
            &mut tls,
            home,
            text("certificate")?,
            text("private-key")?,
            "TUIC",
        )?;
        if let Some(fingerprint) = &tls.fingerprint {
            mahoro_tls::ca::parse_fingerprint(fingerprint).map_err(|error| error.to_string())?;
        }
        if matches!(tls.ech, Some(EchSource::Config(_))) || tls.client_cert_pem.is_some() {
            let mut static_tls = tls.clone();
            if matches!(static_tls.ech, Some(EchSource::Dns(_))) {
                static_tls.ech = None;
            }
            mahoro_tls::quic::client_config(&static_tls, mihomo_quic_provider())
                .map_err(|error| error.to_string())?;
        }
        let disable_sni = flag("disable-sni")?;
        if disable_sni {
            // Go needs InsecureSkipVerify without a server name; pins and name checks still apply.
            tls.skip_cert_verify = true;
        }

        let heartbeat = Some(integer("heartbeat-interval")?)
            .filter(|interval| *interval > 0)
            .unwrap_or(10_000);
        let max_udp_relay_packet_size = Some(integer("max-udp-relay-packet-size")?)
            .filter(|size| *size != 0)
            .unwrap_or(1252);
        let max_open_streams = Some(integer("max-open-streams")?)
            .filter(|streams| *streams != 0)
            .unwrap_or(100);
        let cwnd = Some(integer("cwnd")?)
            .filter(|cwnd| *cwnd != 0)
            .unwrap_or(32);
        // Both versions' packet overhead is 27 bytes.
        let overhead = v4::PACKET_OVERHEAD as i64;
        let frame = Some(integer("max-datagram-frame-size")?)
            .filter(|size| *size != 0)
            .unwrap_or(max_udp_relay_packet_size + overhead)
            .min(1400);
        let max_udp_relay_packet_size = frame - overhead;

        let window = |key| {
            let value = integer(key)?;
            u64::try_from(value)
                .ok()
                .and_then(|value| VarInt::from_u64(value).ok())
                .ok_or_else(|| format!("invalid TUIC {key}: {value}"))
        };
        let mut transport = TransportConfig::default();
        configure_receive_windows(
            &mut transport,
            window("recv-window-conn")?,
            window("recv-window")?,
        );
        // The server may open 1.1 times the client's stream limit.
        let incoming = u64::try_from(max_open_streams + (max_open_streams + 9).div_euclid(10))
            .unwrap_or_default();
        let incoming = VarInt::from_u64(incoming).unwrap_or(VarInt::MAX);
        transport
            .max_concurrent_bidi_streams(incoming)
            .max_concurrent_uni_streams(incoming)
            .max_idle_timeout(Some(VarInt::from_u32(30_000).into()))
            .keep_alive_interval(Some(Duration::from_millis(heartbeat as u64)))
            .keep_alive_within_idle_timeout(true)
            .initial_mtu(1280)
            .max_datagram_frame_size(
                VarInt::from_u64(u64::try_from(frame).unwrap_or_default())
                    .map_err(|_| format!("invalid TUIC max-datagram-frame-size: {frame}"))?,
            );
        if flag("disable-mtu-discovery")? || !PATH_MTU_DISCOVERY_AVAILABLE {
            transport.mtu_discovery_config(None);
        }

        let udp_over_stream = match integer("udp-over-stream-version")? {
            0 | 1 => UotVersion::Legacy,
            2 => UotVersion::V2,
            version => {
                return Err(format!(
                    "tuic {address} unknown udp over stream protocol version: {version}"
                ));
            }
        };
        // Only 100 is lowered to 90, which keeps the reference's stream accounting.
        let client_max_open_streams = if max_open_streams == 100 {
            90
        } else {
            max_open_streams.max(1)
        };
        let uuid = text("uuid")?
            .and_then(|uuid| mahoro_transport::uuid::parse_uuid(uuid.as_bytes()))
            .unwrap_or_default();
        let password = text("password")?.unwrap_or_default();
        let udp_relay_mode = if text("udp-relay-mode")?.as_deref() == Some("quic") {
            UdpRelayMode::Quic
        } else {
            UdpRelayMode::Native
        };
        let client = match token {
            Some(token) => Version::V4(v4::client::ClientOptions {
                token: v4::token(&token),
                udp_relay_mode,
                request_timeout: u64::try_from(request_timeout)
                    .ok()
                    .filter(|timeout| *timeout > 0)
                    .map(Duration::from_millis),
                max_udp_relay_packet_size,
                fast_open: flag("fast-open")?,
                max_open_streams: client_max_open_streams,
            }),
            None => Version::V5(v5::client::ClientOptions {
                uuid: uuid.into_bytes(),
                password,
                udp_relay_mode,
                max_udp_relay_packet_size: usize::try_from(max_udp_relay_packet_size)
                    .unwrap_or_default()
                    .min(MAX_FRAG_SIZE),
                max_open_streams: client_max_open_streams,
            }),
        };
        Ok(Self {
            name,
            config: Arc::new(DialConfig {
                host,
                port,
                server_name,
                disable_sni,
                tls,
                client_files,
                transport,
                congestion: CongestionOptions::from_config(
                    &text("congestion-controller")?.unwrap_or_default(),
                    cwnd,
                    &text("bbr-profile")?.unwrap_or_default(),
                ),
                interface: nonempty("interface-name")?,
                mark: Some(integer("routing-mark")? as u32).filter(|mark| *mark != 0),
                preference: DirectIpPreference::from_config(
                    &text("ip-version")?.unwrap_or_default(),
                ),
            }),
            client,
            udp_over_stream: flag("udp-over-stream")?.then_some(udp_over_stream),
            active: Mutex::default(),
            delays: DelayStore::default(),
        })
    }

    async fn pool(&self, context: &DialContext) -> Pools {
        let mut active = self.active.lock().await;
        let roots = context.custom_trust_certificates();
        if let Some(active) = active.as_ref()
            && active.context.matches(context)
            && active.roots == roots
        {
            return active.pool.clone();
        }
        let pool = match &self.client {
            Version::V4(options) => Pools::V4(Arc::new(Pool::new(options.clone()))),
            Version::V5(options) => Pools::V5(Arc::new(Pool::new(options.clone()))),
        };
        *active = Some(Active {
            context: PooledDialContext::new(context),
            roots: roots.to_vec(),
            pool: pool.clone(),
        });
        pool
    }

    async fn open_tcp(
        &self,
        target: &Address,
        context: &DialContext,
    ) -> io::Result<(BoxedStream, IpAddr)> {
        let pool = self.pool(context).await;
        let roots = context.custom_trust_certificates();
        let dial = || self.config.dial(context, roots);
        Ok(match pool {
            Pools::V4(pool) => {
                let stream = pool.open_tcp(target, &dial).await?;
                let peer = stream.remote_address().ip();
                (Box::new(stream), peer)
            }
            Pools::V5(pool) => {
                let stream = pool.open_tcp(target, &dial).await?;
                let peer = stream.remote_address().ip();
                (Box::new(stream), peer)
            }
        })
    }

    async fn associate(&self, context: &DialContext) -> io::Result<(Association, IpAddr)> {
        let pool = self.pool(context).await;
        let roots = context.custom_trust_certificates();
        let dial = || self.config.dial(context, roots);
        Ok(match pool {
            Pools::V4(pool) => {
                let association = pool.associate(&dial).await?;
                let peer = association.remote_address().ip();
                (Association::V4(association), peer)
            }
            Pools::V5(pool) => {
                let association = pool.associate(&dial).await?;
                let peer = association.remote_address().ip();
                (Association::V5(association), peer)
            }
        })
    }
}

impl DialConfig {
    async fn dial(&self, context: &DialContext, roots: &[String]) -> io::Result<Dialed> {
        let mut options = context.dialer.default_options().clone();
        options.interface_name = self.interface.clone().or(options.interface_name);
        options.routing_mark = self.mark.or(options.routing_mark);
        let deadline = options.connect_timeout;
        timeout(deadline, async {
            let tls = ech::resolve(&self.tls, &self.server_name, context).await?;
            let mut tls = ClientKeyFiles::tls_options(&tls, self.client_files.as_ref())
                .await?
                .into_owned();
            tls.custom_ca_pems.extend_from_slice(roots);
            let mut tls = mahoro_tls::quic::client_config(&tls, mihomo_quic_provider())
                .map_err(io::Error::other)?;
            // The reference has no session cache, so every handshake is a full one.
            tls.resumption = Resumption::disabled();
            tls.enable_sni = !self.disable_sni;
            let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
            let mut transport = self.transport.clone();
            let switch = self.congestion.map(|congestion| {
                let switch = ControllerSwitch::default();
                transport.congestion_controller_switch(switch.clone());
                (congestion, switch)
            });
            let mut config = ClientConfig::new(Arc::new(crypto));
            config.transport_config(Arc::new(transport));
            let peer = resolve_direct_udp_target(
                context.resolver.proxy_server(),
                &Metadata {
                    host: self.host.clone(),
                    dst_ip: self.host.parse().ok(),
                    dst_port: self.port,
                    ..Default::default()
                },
                self.preference,
            )
            .await?;
            let endpoint = quic_socket::open_endpoint(context, peer, &options, None).await?;
            let connection = endpoint
                .connect_with(config, peer, &self.server_name)
                .map_err(io::Error::other)?
                .await
                .map_err(io::Error::other)?;
            if let Some((congestion, switch)) = switch {
                congestion.select(&switch);
            }
            Ok(Dialed {
                endpoint,
                connection,
            })
        })
        .await?
    }
}

/// The source address the reference tunnel sees. Go wraps the raw address bytes of any type in a
/// `net.UDPAddr`, so four or sixteen bytes become an IP and other lengths an invalid address.
fn source_address(address: &Address) -> SocketAddr {
    let ip = if let Ok(bytes) = <[u8; 4]>::try_from(&address.addr[..]) {
        IpAddr::V4(Ipv4Addr::from(bytes))
    } else if let Ok(bytes) = <[u8; 16]>::try_from(&address.addr[..]) {
        IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    SocketAddr::new(ip, address.port)
}

struct TuicDatagram {
    association: Association,
}

impl DatagramSocket for TuicDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            match &self.association {
                Association::V4(association) => association.send_to(payload, target).await,
                Association::V5(association) => association.send_to(payload, target).await,
            }
        })
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let (packet, address) = match &self.association {
                Association::V4(association) => association.recv_from().await?,
                Association::V5(association) => association.recv_from().await?,
            };
            let len = buffer.len().min(packet.len());
            buffer[..len].copy_from_slice(&packet[..len]);
            Ok((len, source_address(&address)))
        })
    }
}

impl ProxyAdapter for Tuic {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::Tuic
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
            let target = Address::from_target(&metadata.host, metadata.dst_ip, metadata.dst_port);
            let (stream, peer) = self.open_tcp(&target, context).await?;
            Ok(with_remote_ip(stream, Some(peer)))
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let destination = resolve_udp_target(&context.resolver, metadata).await?;
            let (socket, peer): (Box<dyn DatagramSocket>, IpAddr) =
                if let Some(version) = self.udp_over_stream {
                    // The UoT request keeps the resolved IP beside the special host name.
                    let SocksAddr::Domain(host, port) = version.destination() else {
                        unreachable!("UDP-over-TCP requests use a host name");
                    };
                    let target = Address::from_target(&host, Some(destination.ip()), port);
                    let (stream, peer) = self.open_tcp(&target, context).await?;
                    let client = UotClient::connect(stream, version, destination).await?;
                    (Box::new(client), peer)
                } else {
                    let (association, peer) = self.associate(context).await?;
                    (Box::new(TuicDatagram { association }), peer)
                };
            Ok(TrackedDatagram {
                socket,
                destination,
                direct_ip_preference: None,
                chain: vec![self.name.clone()],
                provider_chain: vec![self.provider_name().to_owned()],
                remote_destination: peer.to_string(),
            })
        })
    }
}
