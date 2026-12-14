//! Named Mieru listeners over authenticated TCP carriers.

mod idle;

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use mahoro_common::buffer_pool::UDP_RECEIVE_BUFFER_SIZE;
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::config::{NamedListenerConfig, NamedMieru};
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::UDP_QUEUE_CAPACITY;
use mahoro_transport::socks5::SocksAddr;
use mieru_framing_rs::tcp_session::{
    ConnectTarget, SessionRequest, SessionStream, SingleSessionListener, udp,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

use self::idle::IdleCarriers;
use crate::socks::socks_addr_to_metadata;
use crate::udp::{FramedIngress, UdpSessions};
use crate::{ProxyConnection, canonical_socket_addr};

pub use mieru_framing_rs::tcp_session::ServerReplay;

pub struct MieruService {
    listener: SingleSessionListener,
    route: Arc<NamedListenerConfig>,
    sessions: UdpSessions,
    idle_carriers: Option<IdleCarriers>,
}

impl MieruService {
    pub fn new(
        config: &NamedMieru,
        route: &NamedListenerConfig,
        replay: ServerReplay,
        sessions: UdpSessions,
    ) -> io::Result<Self> {
        let listener = SingleSessionListener::with_replay(
            config
                .users
                .iter()
                .map(|(name, password)| (name.as_str(), password.as_bytes())),
            replay,
        )?
        .with_mandatory_hint(config.user_hint_is_mandatory)
        .with_traffic_pattern(config.traffic_pattern().map_err(io::Error::other)?);
        Ok(Self {
            listener,
            route: Arc::new(route.clone()),
            sessions,
            idle_carriers: config.tcp_idle_timeout().map(IdleCarriers::new),
        })
    }

    pub async fn serve(
        &self,
        carrier: impl AsyncRead + AsyncWrite + Unpin,
        connection: ProxyConnection,
        current_tunnel: impl Fn() -> Arc<Tunnel> + Send + Sync + 'static,
    ) -> io::Result<()> {
        let current_tunnel = Arc::new(current_tunnel);
        let route = self.route.clone();
        let sessions = self.sessions.clone();
        let handle = move |username: Arc<str>, request, stream| {
            let route = route.clone();
            let sessions = sessions.clone();
            let current_tunnel = current_tunnel.clone();
            let peer = connection.peer;
            let local = connection.local;
            async move {
                let mut metadata = socks_addr_to_metadata(
                    &SocksAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
                    InboundType::Mieru,
                    peer,
                    local,
                    &route.name,
                    username.to_string(),
                );
                metadata.special_rules.clone_from(&route.rule);
                metadata.special_proxy.clone_from(&route.proxy);
                match request {
                    SessionRequest::Connect(target) => {
                        match target {
                            ConnectTarget::Socket(address) => {
                                metadata.dst_ip = Some(address.ip().to_canonical());
                                metadata.dst_port = address.port();
                            }
                            ConnectTarget::Domain { name, port } => {
                                metadata.dst_ip =
                                    name.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
                                metadata.dst_port = port;
                                if metadata.dst_ip.is_none() {
                                    metadata.host = name;
                                }
                            }
                        }
                        current_tunnel().handle_tcp(stream, metadata).await
                    }
                    SessionRequest::AssociateUdp => {
                        metadata.network = Network::Udp;
                        relay_udp(stream, sessions, peer, metadata, &*current_tunnel).await
                    }
                }
            }
        };
        if let Some(idle_carriers) = &self.idle_carriers {
            let (carrier, expired) = idle_carriers.track(carrier);
            tokio::select! {
                biased;
                _ = expired => Err(io::Error::new(io::ErrorKind::TimedOut, "Mieru TCP idle timeout")),
                result = self.listener.serve_multiplexed_sessions(carrier, handle) => result,
            }
        } else {
            self.listener
                .serve_multiplexed_sessions(carrier, handle)
                .await
        }
    }
}

async fn relay_udp(
    stream: SessionStream,
    sessions: UdpSessions,
    peer: SocketAddr,
    metadata: Metadata,
    current_tunnel: &(impl Fn() -> Arc<Tunnel> + Send + Sync),
) -> io::Result<()> {
    let (reader, mut writer) = udp::split(stream);
    let mut reader = reader.with_max_packet_len(UDP_RECEIVE_BUFFER_SIZE);
    let (replies, mut received) = mpsc::channel(UDP_QUEUE_CAPACITY);
    let ingress =
        FramedIngress::with_source(sessions, canonical_socket_addr(peer), metadata, replies);
    let upload = async {
        while let Some((address, payload)) = reader.receive().await? {
            let target = match address {
                ConnectTarget::Socket(address) => SocksAddr::from_socket_addr(address),
                ConnectTarget::Domain { name, port } => {
                    SocksAddr::parse_host_port(name.trim_end_matches('.'), port)
                }
            };
            ingress.forward(&current_tunnel(), target, payload);
        }
        Ok(())
    };
    let download = async {
        while let Some((source, payload)) = received.recv().await {
            writer
                .send(&ConnectTarget::Socket(source), &payload)
                .await?;
        }
        Ok(())
    };
    tokio::select! {
        result = upload => result,
        result = download => result,
    }
}
