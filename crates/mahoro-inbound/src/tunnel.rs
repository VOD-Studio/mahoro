//! Fixed-target TCP and UDP forwarding (`listener/tunnel`).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_core::config::RawConfig;
use mahoro_core::tunnel::Tunnel;
use mahoro_net::listener::{configure_redirected_tcp, original_tcp_destination};
use mahoro_transport::socks5::SocksAddr;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::socks::socks_addr_to_metadata;
use crate::udp::{UdpIngress, UdpReplyFormat, UdpSessions};

#[derive(Debug)]
pub struct ForwardTarget {
    // A redirected TCP stream supplies its target through netfilter.
    address: Option<SocksAddr>,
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
        Some(Self {
            address: Some(address),
            route,
        })
    }

    pub fn redirected(route: TunnelRoute) -> Self {
        Self {
            address: None,
            route,
        }
    }

    fn metadata(
        &self,
        stream: &TcpStream,
        peer: SocketAddr,
        local: SocketAddr,
    ) -> io::Result<Metadata> {
        let redirected;
        let (address, inbound_type) = if let Some(address) = &self.address {
            (address, InboundType::Tunnel)
        } else {
            redirected = SocksAddr::from_socket_addr(original_tcp_destination(stream, local)?);
            (&redirected, InboundType::Redir)
        };
        let mut metadata = socks_addr_to_metadata(
            address,
            inbound_type,
            peer,
            local,
            self.route.name.as_deref().unwrap_or_default(),
            String::new(),
        );
        metadata.special_proxy.clone_from(&self.route.proxy);
        metadata.special_rules.clone_from(&self.route.rule);
        Ok(metadata)
    }
}

pub async fn serve_tcp(
    listener: TcpListener,
    target: ForwardTarget,
    current: impl Fn() -> (Arc<Tunnel>, Arc<RawConfig>),
) -> io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let Ok(local) = stream.local_addr() else {
            continue;
        };
        let Ok(metadata) = target.metadata(&stream, peer, local) else {
            continue;
        };
        let (tunnel, raw) = current();
        if target.address.is_none() {
            configure_redirected_tcp(
                &stream,
                raw.disable_keep_alive,
                raw.keep_alive_idle,
                raw.keep_alive_interval,
            );
        }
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
    let address = target.address.ok_or(io::ErrorKind::InvalidInput)?;
    sessions
        .serve_datagrams(socket, |_, payload| {
            Some(UdpIngress {
                target: address.clone(),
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
