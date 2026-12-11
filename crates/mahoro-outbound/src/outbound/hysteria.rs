use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use mahoro_common::bandwidth::parse_bandwidth;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::DnsResolver;
use mahoro_net::datagram_queue::{ConnectedDatagram, DatagramIo, wildcard_addr};
use mahoro_tls::client::{EchSource, TlsClientOptions};
use mahoro_transport::hysteria::hopping::{self, Ports};
use mahoro_transport::hysteria::udp::PacketCodec;
use mahoro_transport::hysteria::{Association, PATH_MTU_DISCOVERY_AVAILABLE, Session};
use mahoro_transport::shadowquic::configure_receive_windows;
use mahoro_transport::socks5::SocksAddr;
use quinn_jls::congestion::ControllerSwitch;
use quinn_jls::crypto::rustls::{QuicClientConfig, mihomo_quic_provider};
use quinn_jls::{
    ClientConfig, ConnectionError, Endpoint, EndpointConfig, TokioRuntime, TransportConfig, VarInt,
};
use tokio::sync::Mutex;
use tokio::time::timeout;

use super::quic_socket::{ConnectedProxy, RoutedSocket, open_endpoint};
use super::{ClientKeyFiles, ech};
use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext,
    DirectIpPreference, PooledDialContext, ProxyAdapter, ProxyType, TrackedDatagram,
    resolve_direct_udp_target, resolve_udp_target, with_pending_handshake, with_remote_ip,
};

#[derive(Clone, Copy)]
enum Protocol {
    Udp,
    WeChat,
    FakeTcp,
}

pub(super) struct Hysteria {
    name: String,
    server: String,
    port: u16,
    protocol: Protocol,
    hopping: Option<(Ports, Duration)>,
    tls: TlsClientOptions,
    client_files: Option<ClientKeyFiles>,
    transport: TransportConfig,
    auth: Vec<u8>,
    obfs_key: Option<Vec<u8>>,
    send_bps: u64,
    receive_bps: u64,
    interface: Option<String>,
    mark: Option<u32>,
    preference: DirectIpPreference,
    fast_open: bool,
    active: Mutex<Option<Active>>,
    delays: DelayStore,
}

struct Active {
    context: PooledDialContext,
    roots: Vec<String>,
    session: Arc<Session>,
}

impl Hysteria {
    pub(super) fn from_config(
        name: String,
        server: String,
        mut port: u16,
        fields: &StructureDecoder<'_>,
        home: &Path,
    ) -> Result<Self, String> {
        let text = |key| {
            fields
                .get_string_opt(key)
                .map_err(|error| error.to_string())
        };
        let bytes = |key| match fields.get(key) {
            Some(DynValue::ByteString(bytes)) => Ok(bytes.clone()),
            _ => text(key).map(|value| value.unwrap_or_default().into_bytes()),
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
        let window = |key| {
            let value = integer(key)?;
            u64::try_from(value)
                .ok()
                .and_then(|value| VarInt::from_u64(value).ok())
                .ok_or_else(|| format!("invalid Hysteria {key}: {value}"))
        };
        let protocol = text("obfs-protocol")?
            .filter(|value| !value.is_empty())
            .or(text("protocol")?)
            .unwrap_or_default();
        let protocol = match protocol.as_str() {
            "" | "udp" => Protocol::Udp,
            "wechat-video" => Protocol::WeChat,
            "faketcp" => Protocol::FakeTcp,
            other => return Err(format!("unsupported Hysteria transport protocol: {other}")),
        };
        let hopping = if matches!(protocol, Protocol::Udp)
            && let Some(list) = text("ports")?.filter(|ports| !ports.is_empty())
        {
            let ports: Ports = list.parse().map_err(|error: io::Error| error.to_string())?;
            port = ports.logical_port(port);
            let seconds = match integer("hop-interval")? {
                0 => 10,
                seconds if (1..=i64::MAX / 1_000_000_000).contains(&seconds) => seconds as u64,
                _ => return Err("invalid Hysteria hop interval".to_owned()),
            };
            Some((ports, Duration::from_secs(seconds)))
        } else {
            None
        };
        let mut tls = TlsClientOptions {
            server_name: text("sni")?.filter(|value| !value.is_empty()),
            certificate_name: text("name-cert-verify")?.filter(|value| !value.is_empty()),
            alpn: fields
                .get_string_slice_opt("alpn")
                .map_err(|error| error.to_string())?
                .unwrap_or_else(|| vec!["hysteria".to_owned()]),
            skip_cert_verify: flag("skip-cert-verify")?,
            fingerprint: text("fingerprint")?.filter(|value| !value.is_empty()),
            ech: ech::parse(fields.get("ech-opts"))?,
            ..Default::default()
        };
        let client_files = ClientKeyFiles::configure(
            &mut tls,
            home,
            text("certificate")?,
            text("private-key")?,
            "Hysteria",
        )?;
        if let Some(fingerprint) = &tls.fingerprint {
            mahoro_tls::ca::parse_fingerprint(fingerprint).map_err(|error| error.to_string())?;
        }
        if matches!(tls.ech, Some(EchSource::Config(_))) || tls.client_cert_pem.is_some() {
            // Validate static credentials and ECH lists during configuration testing.
            let mut static_tls = tls.clone();
            if matches!(static_tls.ech, Some(EchSource::Dns(_))) {
                static_tls.ech = None;
            }
            mahoro_tls::quic::client_config(&static_tls, mihomo_quic_provider())
                .map_err(|error| error.to_string())?;
        }
        let auth = match text("auth")?.filter(|value| !value.is_empty()) {
            Some(value) => STANDARD
                .decode(value.replace(['\r', '\n'], ""))
                .map_err(|error| error.to_string())?,
            None => bytes("auth-str")?,
        };
        let obfs = bytes("obfs")?;
        let rate = |key, override_key, direction| {
            let value = text(key)?.ok_or_else(|| format!("missing required key '{key}'"))?;
            let rate = parse_bandwidth(&value);
            if rate == 0 {
                return Err(format!("invaild {direction} speed: {value}"));
            }
            let override_rate = integer(override_key)?;
            Ok(if override_rate == 0 {
                rate
            } else {
                override_rate.wrapping_mul(125_000) as u64
            })
        };
        let send_bps = rate("up", "up-speed", "upload")?;
        let receive_bps = rate("down", "down-speed", "download")?;
        let mut transport = TransportConfig::default();
        let connection_window = window("recv-window")?;
        // Mihomo uses its default stream windows whenever recv-window is unset.
        let stream_window = if connection_window == 0u32.into() {
            0u32.into()
        } else {
            window("recv-window-conn")?
        };
        configure_receive_windows(&mut transport, stream_window, connection_window);
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        if flag("disable-mtu-discovery")? || !PATH_MTU_DISCOVERY_AVAILABLE {
            transport.mtu_discovery_config(None);
        }
        Ok(Self {
            name,
            server,
            port,
            protocol,
            hopping,
            tls,
            client_files,
            transport,
            auth,
            obfs_key: (!obfs.is_empty()).then_some(obfs),
            send_bps,
            receive_bps,
            interface: text("interface-name")?.filter(|value| !value.is_empty()),
            mark: Some(integer("routing-mark")? as u32).filter(|mark| *mark != 0),
            preference: DirectIpPreference::from_config(&text("ip-version")?.unwrap_or_default()),
            fast_open: flag("fast-open")?,
            active: Mutex::default(),
            delays: DelayStore::default(),
        })
    }

    fn codec(&self) -> Option<PacketCodec> {
        match self.protocol {
            Protocol::Udp | Protocol::FakeTcp => self.obfs_key.as_deref().map(PacketCodec::xplus),
            Protocol::WeChat => Some(PacketCodec::wechat(self.obfs_key.as_deref())),
        }
    }

    async fn session(&self, context: &DialContext) -> io::Result<Arc<Session>> {
        let mut active = self.active.lock().await;
        let roots = context.custom_trust_certificates();
        if let Some(carrier) = active.as_ref()
            && carrier.context.matches(context)
            && carrier.roots == roots
            && !carrier.session.is_closed()
        {
            return Ok(carrier.session.clone());
        }
        let session = self.open_session(context, roots).await?;
        *active = Some(Active {
            context: PooledDialContext::new(context),
            roots: roots.to_vec(),
            session: session.clone(),
        });
        Ok(session)
    }

    async fn open_session(
        &self,
        context: &DialContext,
        roots: &[String],
    ) -> io::Result<Arc<Session>> {
        let mut options = context.dialer.default_options().clone();
        options.interface_name = self.interface.clone().or(options.interface_name);
        options.routing_mark = self.mark.or(options.routing_mark);
        timeout(options.connect_timeout, async {
            let peer = resolve_direct_udp_target(
                context.resolver.proxy_server(),
                &Metadata {
                    host: self.server.clone(),
                    dst_ip: self.server.parse().ok(),
                    dst_port: self.port,
                    ..Default::default()
                },
                self.preference,
            )
            .await?;
            let tls = ech::resolve(&self.tls, &self.server, context).await?;
            let tls = ClientKeyFiles::tls_options(&tls, self.client_files.as_ref()).await?;
            let mut tls = tls.into_owned();
            tls.custom_ca_pems.extend_from_slice(roots);
            let sni = tls.server_name.as_deref().unwrap_or(&self.server);
            let tls_config = mahoro_tls::quic::client_config(&tls, mihomo_quic_provider())
                .map_err(io::Error::other)?;
            let crypto = QuicClientConfig::try_from(tls_config).map_err(io::Error::other)?;
            let controller = ControllerSwitch::default();
            let mut transport = self.transport.clone();
            transport.congestion_controller_switch(controller.clone());
            let mut config = ClientConfig::new(Arc::new(crypto));
            config.transport_config(Arc::new(transport));

            let codec = self.codec();
            let mut fake_tcp = None;
            let endpoint = if matches!(self.protocol, Protocol::FakeTcp) {
                // The reference dials FakeTCP directly, binding only the global interface.
                let interface = context.dialer.default_options().interface_name.as_deref();
                let (endpoint, closer) = fake_tcp::endpoint(peer, interface, codec).await?;
                fake_tcp = Some(closer);
                endpoint
            } else if let Some((ports, interval)) = &self.hopping {
                let route = PooledDialContext::new(context);
                let dial_options = options.clone();
                let queue = hopping::open(peer, ports.clone(), *interval, move |target| {
                    let ctx = route.context();
                    let opts = dial_options.clone();
                    async move {
                        timeout(opts.connect_timeout, async {
                            let path: Box<dyn ConnectedDatagram> =
                                if let Some(socket) = ctx.dial_datagram_via_proxy(target).await? {
                                    Box::new(ConnectedProxy::new(socket, target, false))
                                } else {
                                    let socket = ctx.dialer.bind_udp_for(
                                        wildcard_addr(target),
                                        target,
                                        Some(&opts),
                                    )?;
                                    Box::new(DirectPath { socket, target })
                                };
                            Ok(path)
                        })
                        .await?
                    }
                })
                .await?;
                Endpoint::new_with_abstract_socket(
                    EndpointConfig::default(),
                    None,
                    Box::new(RoutedSocket::from_queue(queue, codec)),
                    Arc::new(TokioRuntime),
                )?
            } else {
                open_endpoint(context, peer, &options, codec).await?
            };
            let connection = endpoint
                .connect_with(config, peer, sni)
                .map_err(io::Error::other)?
                .await
                .map_err(io::Error::other)?;
            if let Some(closer) = fake_tcp {
                fake_tcp::close_with(closer, connection.clone());
            }
            Session::authenticate(
                endpoint,
                connection,
                &controller,
                self.send_bps,
                self.receive_bps,
                &self.auth,
            )
            .await
        })
        .await?
    }

    async fn request<T, Fut>(
        &self,
        context: &DialContext,
        open: impl Fn(Arc<Session>) -> Fut,
    ) -> io::Result<(Arc<Session>, T)>
    where
        Fut: Future<Output = io::Result<T>>,
    {
        let session = self.session(context).await?;
        match open(session.clone()).await {
            Ok(stream) => Ok((session, stream)),
            Err(error)
                if session.is_closed()
                    && error
                        .get_ref()
                        .is_some_and(|cause| cause.is::<ConnectionError>()) =>
            {
                let session = self.session(context).await?;
                let stream = open(session.clone()).await?;
                Ok((session, stream))
            }
            Err(error) => Err(error),
        }
    }
}

/// FakeTCP needs raw sockets and is only built for Linux and Android.
#[cfg(all(
    feature = "proto-faketcp",
    any(target_os = "linux", target_os = "android")
))]
mod fake_tcp {
    use std::io;
    use std::net::SocketAddr;
    use std::sync::Arc;

    use mahoro_transport::hysteria::faketcp::{self, Closer, QuicSocket};
    use mahoro_transport::hysteria::udp::PacketCodec;
    use quinn_jls::{Connection, Endpoint, EndpointConfig, TokioRuntime};

    pub(super) async fn endpoint(
        peer: SocketAddr,
        interface: Option<&str>,
        codec: Option<PacketCodec>,
    ) -> io::Result<(Endpoint, Closer)> {
        let conn = faketcp::dial(peer, interface).await?;
        let closer = conn.closer();
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            Box::new(QuicSocket::new(conn, codec)),
            Arc::new(TokioRuntime),
        )?;
        Ok((endpoint, closer))
    }

    /// quic-go closes a single-use transport, and the FakeTCP flow with it, when the QUIC
    /// connection ends.
    pub(super) fn close_with(closer: Closer, connection: Connection) {
        tokio::spawn(async move {
            connection.closed().await;
            closer.close().await;
        });
    }
}

#[cfg(not(all(
    feature = "proto-faketcp",
    any(target_os = "linux", target_os = "android")
)))]
mod fake_tcp {
    use std::io;
    use std::net::SocketAddr;

    use mahoro_transport::hysteria::udp::PacketCodec;
    use quinn_jls::{Connection, Endpoint};

    /// Never constructed: `endpoint` always fails where FakeTCP is unavailable.
    pub(super) struct Closer;

    pub(super) async fn endpoint(
        _peer: SocketAddr,
        _interface: Option<&str>,
        _codec: Option<PacketCodec>,
    ) -> io::Result<(Endpoint, Closer)> {
        Err(io::Error::other(
            "faketcp is not supported on this platform",
        ))
    }

    pub(super) fn close_with(_closer: Closer, _connection: Connection) {}
}

struct DirectPath {
    socket: tokio::net::UdpSocket,
    target: SocketAddr,
}

impl ConnectedDatagram for DirectPath {
    fn peer(&self) -> SocketAddr {
        self.target
    }

    fn send<'a>(&'a self, packet: &'a [u8]) -> DatagramIo<'a, ()> {
        Box::pin(async move {
            if self.socket.send_to(packet, self.target).await? != packet.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
            Ok(())
        })
    }

    fn recv<'a>(&'a self, packet: &'a mut [u8]) -> DatagramIo<'a, usize> {
        Box::pin(async move { self.socket.recv_from(packet).await.map(|(size, _)| size) })
    }
}

impl ProxyAdapter for Hysteria {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::Hysteria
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
            let destination = super::metadata_to_socks_addr(metadata)?;
            let host = match &destination {
                SocksAddr::Domain(host, _) => host.clone(),
                SocksAddr::Ipv4(ip, _) => ip.to_string(),
                SocksAddr::Ipv6(ip, _) => ip.to_string(),
            };
            let host = host.as_str();
            let port = destination.port();
            let (session, stream) = self
                .request(context, |session| async move {
                    session.connect(host, port, self.fast_open).await
                })
                .await?;
            let peer = Some(session.remote_addr().ip());
            Ok(if self.fast_open {
                with_pending_handshake(Box::new(stream), peer)
            } else {
                with_remote_ip(Box::new(stream), peer)
            })
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let destination = resolve_udp_target(&context.resolver, metadata).await?;
            let (session, association) = self
                .request(context, |session| async move { session.associate().await })
                .await?;
            Ok(TrackedDatagram {
                socket: Box::new(HysteriaDatagram {
                    association,
                    resolver: context.resolver.clone(),
                }),
                destination,
                direct_ip_preference: None,
                chain: vec![self.name.clone()],
                provider_chain: vec![self.provider_name().to_owned()],
                remote_destination: session.remote_addr().ip().to_string(),
            })
        })
    }
}

struct HysteriaDatagram {
    association: Association,
    resolver: Arc<DnsResolver>,
}

impl DatagramSocket for HysteriaDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            self.association
                .send_to(payload, &wire_host(target), target.port())
                .await
        })
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let (packet, address) = self.association.recv_from().await?;
            let source = match address {
                SocksAddr::Domain(host, dst_port) => {
                    resolve_udp_target(
                        &self.resolver,
                        &Metadata {
                            host,
                            dst_port,
                            ..Default::default()
                        },
                    )
                    .await?
                }
                SocksAddr::Ipv4(ip, port) => (ip, port).into(),
                SocksAddr::Ipv6(ip, port) => (ip, port).into(),
            };
            let len = buffer.len().min(packet.len());
            buffer[..len].copy_from_slice(&packet[..len]);
            Ok((len, source))
        })
    }
}

/// The reference tunnel hands the outbound an unmapped address without its zone, and the client
/// writes its textual form after `utils.SplitHostPort`.
fn wire_host(target: SocketAddr) -> String {
    target.ip().to_canonical().to_string()
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv6Addr, SocketAddrV6};

    use super::*;

    const UDP_HOST_VECTORS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../rust/app-cases/fixtures/hysteria-udp-host-vectors.txt"
    ));

    #[test]
    fn udp_target_hosts_match_the_pinned_client() {
        let mut checked = 0;
        for line in UDP_HOST_VECTORS.lines() {
            let [address, port, host, wire_port] = line.split('|').collect::<Vec<_>>()[..] else {
                panic!("malformed vector {line:?}");
            };
            let port: u16 = port.parse().unwrap();
            let target = match address.split_once('%') {
                Some((ip, zone)) => {
                    let ip: Ipv6Addr = ip.parse().unwrap();
                    SocketAddrV6::new(ip, port, 0, zone.parse().unwrap()).into()
                }
                None => SocketAddr::new(address.parse().unwrap(), port),
            };
            assert_eq!(wire_host(target), host, "{address}");
            assert_eq!(target.port().to_string(), wire_port, "{address}");
            checked += 1;
        }
        assert_eq!(checked, 28);
    }
}
