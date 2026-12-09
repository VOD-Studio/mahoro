use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::StructureDecoder;
use mahoro_dns::resolver::DnsResolver;
use mahoro_net::datagram_queue::wildcard_addr;
use mahoro_tls::jls::client_trust_roots;
use mahoro_tls::time::NtpTime;
use mahoro_transport::shadowquic::{
    Association, BbrOptions, ClientBandwidth, Session, configure_receive_windows, parse_versions,
};
use mahoro_transport::socks5::SocksAddr;
use quinn_jls::congestion::{ControllerSwitch, CubicConfig, NewRenoConfig};
use quinn_jls::crypto::rustls::{QuicClientConfig, mihomo_quic_provider};
use quinn_jls::rustls::client::{ClientSessionMemoryCache, Resumption};
use quinn_jls::{
    ClientConfig, ConnectionError, Endpoint, EndpointConfig, TokioRuntime, TransportConfig, VarInt,
    rustls,
};
use tokio::sync::Mutex;
use tokio::time::{Instant, timeout_at};

use super::metadata_to_socks_addr;
use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext,
    DirectIpPreference, PooledDialContext, ProxyAdapter, ProxyType, TrackedDatagram,
    resolve_direct_udp_target, resolve_udp_target, with_remote_ip,
};

mod resumption;
mod routed_socket;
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
    bbr: Option<BbrOptions>,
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
    tls: rustls::ClientConfig,
    tickets: HashMap<u32, Arc<ClientSessionMemoryCache>>,
    session: Option<(u32, Arc<Session>)>,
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
        let streams = size("max-open-streams", 1024)?;
        transport
            .max_concurrent_bidi_streams(streams)
            .max_concurrent_uni_streams(streams)
            .max_datagram_frame_size(size("max-datagram-frame-size", 1400)?);
        configure_receive_windows(
            &mut transport,
            size("recv-window-conn", 0)?,
            size("recv-window", 0)?,
        );
        if let Some(interval) = integer("keep-alive-interval")?.filter(|interval| *interval > 0) {
            transport.keep_alive_interval(Some(Duration::from_millis(interval as u64)));
        }
        if flag("disable-mtu-discovery")? {
            transport.mtu_discovery_config(None);
        }
        let controller = text("congestion-controller")?.unwrap_or_default();
        let bbr = BbrOptions::from_config(&controller, cwnd, &profile);
        match controller.as_str() {
            "" | "cubic" => {
                transport.congestion_controller_factory(Arc::new(CubicConfig::default()));
            }
            "new_reno" => {
                transport.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
            }
            _ => {} // The reference leaves its default controller in place for other names.
        }
        if bbr.is_some() || bandwidth.enabled() {
            transport.initial_mtu(1280);
        }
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
            bbr,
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
            *active = Some(Carrier {
                context: PooledDialContext::new(context),
                custom_roots: roots.to_vec(),
                tls: self.tls_config(roots)?,
                tickets: HashMap::new(),
                session: None,
            });
        }
        let active = active.as_mut().expect("ShadowQUIC carrier initialized");
        if let Some((version, session)) = &active.session {
            match session.close_reason() {
                None => return Ok(session.clone()),
                Some(ConnectionError::VersionNegotiation(_)) => {
                    // The peer changed versions while we still had a usable early ticket.
                    // Start the next dial without that version's tickets.
                    active.tickets.remove(version);
                }
                Some(_) => {}
            }
            active.session = None;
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
        let mut endpoint_config = EndpointConfig::default();
        endpoint_config.supported_versions(self.versions.clone());
        let runtime = Arc::new(TokioRuntime);
        let endpoint = if let Some(socket) = context.dial_datagram_via_proxy(peer).await? {
            Endpoint::new_with_abstract_socket(
                endpoint_config,
                None,
                Box::new(routed_socket::RoutedSocket::new(socket, peer)),
                runtime,
            )?
        } else {
            let socket = context
                .dialer
                .bind_udp(wildcard_addr(peer), Some(&options))?
                .into_std()?;
            Endpoint::new(endpoint_config, None, socket, runtime)?
        };
        let original = self.versions[0];
        let deadline = Instant::now() + options.connect_timeout;
        let mut transport = self.transport.clone();
        let controller = (self.bbr.is_some() || self.bandwidth.enabled()).then(|| {
            let control = ControllerSwitch::default();
            Arc::make_mut(&mut transport).congestion_controller_switch(control.clone());
            control
        });
        let (version, client) = timeout_at(deadline, async {
            let mut version = original;
            loop {
                let (mut config, tickets) = self.client_config(active, version)?;
                config.transport_config(transport.clone());
                if version != original {
                    config.negotiated_from(original);
                }
                let connecting = endpoint
                    .connect_with(config, peer, &self.sni)
                    .map_err(io::Error::other)?;
                let (connecting, tickets) = if let Some(tickets) = tickets {
                    match connecting.into_0rtt() {
                        Ok(connection) => {
                            let client =
                                Session::early_client(endpoint, connection, deadline, move || {
                                    tickets.verified()
                                });
                            return Ok((version, client));
                        }
                        Err(connecting) => (connecting, Some(tickets)),
                    }
                } else {
                    (connecting, None)
                };
                match connecting.await {
                    Ok(connection) => {
                        Session::verify_peer(&connection)?;
                        if let Some(tickets) = tickets {
                            tickets.verified();
                        }
                        return Ok((version, Session::client(endpoint, connection)));
                    }
                    Err(ConnectionError::VersionNegotiation(negotiated)) if version == original => {
                        // Both attempts share one socket and deadline, including dialer-proxy.
                        version = negotiated;
                    }
                    Err(error) => return Err(io::Error::other(error)),
                }
            }
        })
        .await??;
        if let Some(control) = controller {
            if let Some(bbr) = self.bbr {
                bbr.select(&control);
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

    fn client_config(
        &self,
        carrier: &mut Carrier,
        version: u32,
    ) -> io::Result<(ClientConfig, Option<Arc<SessionTickets>>)> {
        let mut tls = carrier.tls.clone();
        let tickets = self.zero_rtt.then(|| {
            let cache = carrier
                .tickets
                .entry(version)
                .or_insert_with(|| Arc::new(ClientSessionMemoryCache::new(8)));
            let tickets = Arc::new(SessionTickets::new(cache.clone()));
            tls.resumption = Resumption::store(tickets.clone());
            tickets
        });
        let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
        let mut config = ClientConfig::new(Arc::new(crypto));
        config.version(version);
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
