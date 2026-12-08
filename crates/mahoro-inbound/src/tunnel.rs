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
    proxy: String,
}

impl ForwardTarget {
    pub fn new(host: &str, port: u16, proxy: String) -> Option<Self> {
        if host.len() > u8::MAX as usize {
            return None;
        }
        let mut address = SocksAddr::parse_host_port(host, port);
        if let SocksAddr::Domain(host, _) = &mut address {
            host.truncate(host.trim_end_matches('.').len());
        }
        Some(Self { address, proxy })
    }

    fn metadata(&self, peer: SocketAddr, local: SocketAddr) -> Metadata {
        let mut metadata = socks_addr_to_metadata(
            &self.address,
            InboundType::Tunnel,
            peer,
            local,
            "",
            String::new(),
        );
        metadata.special_proxy.clone_from(&self.proxy);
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
                name: String::new(),
                proxy: target.proxy.clone(),
                tunnel: current_tunnel(),
                reply_format: UdpReplyFormat::Raw,
            })
        })
        .await
}
