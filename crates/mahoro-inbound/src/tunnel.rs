//! Fixed-target TCP and UDP forwarding (`listener/tunnel`).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_core::tunnel::Tunnel;
use mahoro_transport::socks5::SocksAddr;
use tokio::net::{TcpListener, UdpSocket};

use crate::socks::socks_addr_to_metadata;
use crate::udp::{UdpIngress, UdpReplyFormat, UdpSessions};

#[derive(Debug)]
pub struct ForwardTarget {
    address: SocksAddr,
    route: TunnelRoute,
}

/// Optional routing and metadata supplied by a fixed-target listener.
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
pub struct TunnelRoute {
    pub name: Option<String>,
    pub proxy: String,
    pub rule: String,
}

impl ForwardTarget {
    pub fn new(host: &str, port: u16, route: TunnelRoute) -> Option<Self> {
        if host.len() > u8::MAX as usize {
            return None;
        }
        let mut address = SocksAddr::parse_host_port(host, port);
        if let SocksAddr::Domain(host, _) = &mut address {
            host.truncate(host.trim_end_matches('.').len());
        }
        Some(Self { address, route })
    }

    fn metadata(&self, peer: SocketAddr, local: SocketAddr) -> Metadata {
        let mut metadata = socks_addr_to_metadata(
            &self.address,
            InboundType::Tunnel,
            peer,
            local,
            self.route.name.as_deref().unwrap_or_default(),
            String::new(),
        );
        metadata.special_proxy.clone_from(&self.route.proxy);
        metadata.special_rules.clone_from(&self.route.rule);
        metadata
    }
}

pub async fn serve_tcp(
    listener: TcpListener,
    target: ForwardTarget,
    current_tunnel: impl Fn() -> Arc<Tunnel>,
) -> io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let Ok(local) = stream.local_addr() else {
            continue;
        };
        let metadata = target.metadata(peer, local);
        let tunnel = current_tunnel();
        tokio::spawn(async move {
            let _ = tunnel.handle_tcp(stream, metadata).await;
        });
    }
}

pub async fn serve_udp(
    socket: UdpSocket,
    target: ForwardTarget,
    current_tunnel: impl Fn() -> Arc<Tunnel>,
    sessions: UdpSessions,
) -> io::Result<()> {
    sessions
        .serve_datagrams(socket, |_, payload| {
            Some(UdpIngress {
                target: target.address.clone(),
                payload,
                inbound_type: InboundType::Tunnel,
                name: target.route.name.clone().unwrap_or_default(),
                proxy: target.route.proxy.clone(),
                rule: target.route.rule.clone(),
                tunnel: current_tunnel(),
                reply_format: UdpReplyFormat::Raw,
            })
        })
        .await
}
