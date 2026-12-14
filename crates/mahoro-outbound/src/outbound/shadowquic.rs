use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::StructureDecoder;
use mahoro_dns::resolver::{DnsResolver, IpFamily};
use mahoro_net::dialer::DialOptions;
use mahoro_net::interfaces::canonical_socket_address;
use mahoro_tls::jls::client_trust_roots;
use mahoro_tls::time::NtpTime;
use mahoro_transport::shadowquic::{
    Association, ClientBandwidth, CongestionOptions, Session, configure_datagram_limit,
    configure_receive_windows, parse_versions,
};
use mahoro_transport::socks5::SocksAddr;
use quinn_jls::congestion::ControllerSwitch;
use quinn_jls::crypto::rustls::{QuicClientConfig, mihomo_quic_provider};
use quinn_jls::rustls::client::{ClientSessionMemoryCache, Resumption};
use quinn_jls::{
    ClientConfig, Connection, ConnectionError, Endpoint, EndpointConfig, TransportConfig, VarInt,
    rustls,
};
use tokio::sync::Mutex;
use tokio::time::{Instant, timeout_at};

use super::{metadata_to_socks_addr, quic_socket};
use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext,
    DirectIpPreference, PooledDialContext, ProxyAdapter, ProxyType, TrackedDatagram,
    resolve_udp_target, with_remote_ip,
};

mod resumption;
use resumption::SessionTickets;

pub(super) struct ShadowQuic {
    name: String,
    server: String,
    port: u16,
    username: String,
    password: String,
    sni: String,
    alpn: Vec<Vec<u8>>,
    versions: Vec<u32>,
    zero_rtt: bool,
    udp_over_stream: bool,
    transport: Arc<TransportConfig>,
    congestion: Option<CongestionOptions>,
    bandwidth: ClientBandwidth,
    interface: Option<String>,
    mark: Option<u32>,
    preference: DirectIpPreference,
    active: Mutex<Option<Carrier>>,
    delays: DelayStore,
}

struct Carrier {
    context: PooledDialContext,
    custom_roots: Vec<String>,
    server_name: String,
    tls: rustls::ClientConfig,
    tickets: HashMap<u32, Arc<ClientSessionMemoryCache>>,
    session: Option<(u32, Arc<Session>)>,
}

#[derive(Clone)]
struct Handshake {
    endpoint: EndpointConfig,
    version: u32,
    sni: String,
    tls: rustls::ClientConfig,
    tickets: HashMap<u32, Arc<ClientSessionMemoryCache>>,
    transport: Arc<TransportConfig>,
    switch_congestion: bool,
}

struct Connected {
    endpoint: Endpoint,
    connection: Connection,
    version: u32,
    tickets: Option<Arc<SessionTickets>>,
    early_deadline: Option<Instant>,
    controller: Option<ControllerSwitch>,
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

        let cwnd = integer("cwnd")?.unwrap_or_default();
        let profile = text("bbr-profile")?.unwrap_or_default();
        let bandwidth = ClientBandwidth::from_config(
            &text("up")?.unwrap_or_default(),
            &text("down")?.unwrap_or_default(),
            cwnd,
            &profile,
        );
        let versions = parse_versions(&strings("quic-versions")?.unwrap_or_default())?;
        let sni = text("sni")?
            .filter(|sni| !sni.is_empty())
            .unwrap_or_else(|| server.clone());
        let alpn = strings("alpn")?.unwrap_or_else(|| vec!["h3".to_owned()]);
        let mut transport = TransportConfig::default();
        let streams = integer("max-open-streams")?
            .filter(|value| *value != 0)
            .unwrap_or(1024)
            .clamp(0, 1 << 60);
        let streams = VarInt::from_u64(streams as u64).expect("bounded QUIC stream limit");
        transport
            .jls_recovery()
            .max_concurrent_bidi_streams(streams)
            .max_concurrent_uni_streams(streams);
        configure_datagram_limit(
            &mut transport,
            integer("max-datagram-frame-size")?.unwrap_or_default(),
        )
        .map_err(|error| error.to_string())?;
        configure_receive_windows(
            &mut transport,
            size("recv-window-conn", 0)?,
            size("recv-window", 0)?,
        );
        if let Some(interval) = integer("keep-alive-interval")?.filter(|interval| *interval > 0) {
            transport
                .keep_alive_interval(Some(Duration::from_millis(interval as u64)))
                .keep_alive_within_idle_timeout(true);
        }
        if flag("disable-mtu-discovery")? {
            transport.mtu_discovery_config(None);
        }
        let congestion = CongestionOptions::from_config(
            &text("congestion-controller")?.unwrap_or_default(),
            cwnd,
            &profile,
        );
        Ok(Self {
            name,
            server,
            port,
            sni,
            versions,
            zero_rtt: flag("zero-rtt")?,
            username: text("username")?.unwrap_or_default(),
            password: text("password")?.unwrap_or_default(),
            alpn: alpn.into_iter().map(String::into_bytes).collect(),
            udp_over_stream: flag("udp-over-stream")?,
            transport: Arc::new(transport),
            congestion,
            bandwidth,
            interface: text("interface-name")?.filter(|name| !name.is_empty()),
            mark: integer("routing-mark")?
                .map(|value| value as u32)
                .filter(|value| *value != 0),
            preference: DirectIpPreference::from_config(&text("ip-version")?.unwrap_or_default()),
            active: Mutex::default(),
            delays: DelayStore::new(),
        })
    }

    async fn client(&self, context: &DialContext) -> io::Result<Arc<Session>> {
        let mut active = self.active.lock().await;
        let roots = context.custom_trust_certificates();
        if active.as_ref().is_none_or(|carrier| {
            !carrier.context.matches(context) || carrier.custom_roots != roots
        }) {
            let mut tls = self.tls_config(roots)?;
            let server_name = if self.sni.is_ascii() {
                self.sni.clone()
            } else {
                // Quinn needs a DNS identity. JLS authenticates the original UTF-8 SNI.
                let name = tls
                    .jls_config
                    .set_quic_unicode_sni(&self.sni)
                    .map_err(io::Error::other)?;
                name.as_ref().to_owned()
            };
            *active = Some(Carrier {
                context: PooledDialContext::new(context),
                custom_roots: roots.to_vec(),
                server_name,
                tls,
                tickets: HashMap::new(),
                session: None,
            });
        }
        let active = active.as_mut().expect("ShadowQUIC carrier initialized");
        if let Some((version, session)) = &active.session {
            match session.close_reason() {
                None if !session.early_data_rejected() => return Ok(session.clone()),
                None | Some(ConnectionError::VersionNegotiation(_)) => {
                    // The peer changed ticket keys or QUIC versions. Discard any
                    // sibling tickets from the old handshake before redialing.
                    active.tickets.remove(version);
                }
                Some(_) => {}
            }
            active.session = None;
        }
        let resolver = context.resolver.proxy_server();
        let resolved = match self.preference.only() {
            Some(family) => resolver.resolve_real_ip_family(&self.server, family).await,
            None => resolver.resolve_real_ip(&self.server).await,
        }
        .map_err(io::Error::other)?;
        let addresses: Vec<_> = resolved
            .socket_addrs(self.port)
            .map(canonical_socket_address)
            .collect();
        let prefer_v6 = self
            .preference
            .preferred()
            .map(|family| family == IpFamily::V6);
        let mut options = context.dialer.default_options().clone();
        if let Some(interface) = &self.interface {
            options.interface_name = Some(interface.clone());
        }
        if self.mark.is_some() {
            options.routing_mark = self.mark;
        }
        if self.zero_rtt {
            for &version in &self.versions {
                active
                    .tickets
                    .entry(version)
                    .or_insert_with(|| Arc::new(ClientSessionMemoryCache::new(8)));
            }
        }
        let mut endpoint = EndpointConfig::default();
        endpoint.supported_versions(self.versions.clone());
        let handshake = Handshake {
            endpoint,
            version: self.versions[0],
            sni: active.server_name.clone(),
            tls: active.tls.clone(),
            tickets: active.tickets.clone(),
            transport: self.transport.clone(),
            switch_congestion: self.congestion.is_some() || self.bandwidth.enabled(),
        };
        let Connected {
            endpoint,
            connection,
            version,
            tickets,
            early_deadline,
            controller,
        } = context
            .dialer
            .dial_tcp_with(&addresses, prefer_v6, |peer| {
                let handshake = handshake.clone();
                let context = context.clone();
                let options = options.clone();
                async move { handshake.connect(peer, &context, &options).await }
            })
            .await?;
        // Commit tickets and start application traffic only on the selected address.
        let verified = move || {
            if let Some(tickets) = tickets {
                tickets.verified();
            }
        };
        let client = match early_deadline {
            Some(deadline) => Session::early_client(endpoint, connection, deadline, verified),
            None => {
                verified();
                Session::client(endpoint, connection)
            }
        };
        if let Some(control) = controller {
            if let Some(congestion) = self.congestion {
                congestion.select(&control);
            }
            client.negotiate_bandwidth(self.bandwidth, control);
        }
        let client = Arc::new(client);
        active.session = Some((version, client.clone()));
        Ok(client)
    }

    fn tls_config(&self, custom_roots: &[String]) -> io::Result<rustls::ClientConfig> {
        let roots = rustls::RootCertStore {
            roots: client_trust_roots(custom_roots).roots,
        };
        let mut tls =
            rustls::ClientConfig::builder_with_details(mihomo_quic_provider(), Arc::new(NtpTime))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(io::Error::other)?
                .with_root_certificates(roots)
                .with_no_client_auth();
        tls.resumption = rustls::client::Resumption::disabled();
        tls.enable_early_data = self.zero_rtt;
        tls.alpn_protocols = self.alpn.clone();
        tls.jls_config = rustls::jls::JlsClientConfig::new(&self.password, &self.username);
        Ok(tls)
    }
}

impl Handshake {
    async fn connect(
        mut self,
        peer: SocketAddr,
        context: &DialContext,
        options: &DialOptions,
    ) -> io::Result<Connected> {
        let endpoint = quic_socket::open_endpoint_config(
            context,
            peer,
            options,
            None,
            self.endpoint.clone(),
            false,
        )
        .await?;
        let controller = self.switch_congestion.then(|| {
            let control = ControllerSwitch::default();
            Arc::make_mut(&mut self.transport).congestion_controller_switch(control.clone());
            control
        });
        let deadline = Instant::now() + options.connect_timeout;
        let mut version = self.version;
        timeout_at(deadline, async {
            loop {
                let (config, tickets) = self.client_config(version)?;
                let connecting = endpoint
                    .connect_with(config, peer, &self.sni)
                    .map_err(io::Error::other)?;
                let connecting = if tickets.is_some() {
                    match connecting.into_0rtt() {
                        Ok(connection) => {
                            return Ok(Connected {
                                endpoint,
                                connection,
                                version,
                                tickets,
                                early_deadline: Some(deadline),
                                controller,
                            });
                        }
                        Err(connecting) => connecting,
                    }
                } else {
                    connecting
                };
                match connecting.await {
                    Ok(connection) => {
                        Session::verify_peer(&connection)?;
                        return Ok(Connected {
                            endpoint,
                            connection,
                            version,
                            tickets,
                            early_deadline: None,
                            controller,
                        });
                    }
                    Err(ConnectionError::VersionNegotiation(negotiated))
                        if version == self.version =>
                    {
                        // Both attempts share one socket and deadline, including dialer-proxy.
                        version = negotiated;
                    }
                    Err(error) => return Err(io::Error::other(error)),
                }
            }
        })
        .await?
    }

    fn client_config(
        &self,
        version: u32,
    ) -> io::Result<(ClientConfig, Option<Arc<SessionTickets>>)> {
        let mut tls = self.tls.clone();
        let tickets = self.tickets.get(&version).map(|cache| {
            let tickets = Arc::new(SessionTickets::new(cache.clone()));
            tls.resumption = Resumption::store(tickets.clone());
            tickets
        });
        let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
        let mut config = ClientConfig::new(Arc::new(crypto));
        config.version(version);
        config.transport_config(self.transport.clone());
        if version != self.version {
            config.negotiated_from(self.version);
        }
        Ok((config, tickets))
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
