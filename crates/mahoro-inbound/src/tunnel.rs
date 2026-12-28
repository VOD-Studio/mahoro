//! Fixed-target, REDIR and TPROXY forwarding.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_core::config::RawConfig;
use mahoro_core::tunnel::Tunnel;
use mahoro_net::listener::{TcpAcceptor, configure_accepted_tcp, original_tcp_destination};
use mahoro_transport::socks5::SocksAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{Instant, sleep_until};

use crate::socks::socks_addr_to_metadata;
use crate::udp::{UdpIngress, UdpReplyFormat, UdpSessions};

pub(crate) async fn relay_fallback(
    mut inbound: impl AsyncRead + AsyncWrite + Unpin,
    mut upstream: impl AsyncRead + AsyncWrite + Unpin,
    rate_limit: u64,
) -> io::Result<()> {
    if rate_limit == 0 {
        tokio::io::copy_bidirectional(&mut inbound, &mut upstream).await?;
    } else {
        let (client_rx, client_tx) = tokio::io::split(inbound);
        let (upstream_rx, upstream_tx) = tokio::io::split(upstream);
        tokio::try_join!(
            copy_limited(client_rx, upstream_tx, rate_limit),
            copy_limited(upstream_rx, client_tx, rate_limit),
        )?;
    }
    Ok(())
}

async fn copy_limited(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    bits_per_second: u64,
) -> io::Result<()> {
    let burst = (bits_per_second / 800).clamp(1, 64 * 1024) as usize;
    let mut buffer = vec![0; burst];
    let mut next = Instant::now();
    loop {
        let amount = reader.read(&mut buffer).await?;
        if amount == 0 {
            return writer.shutdown().await;
        }
        let now = Instant::now();
        let ready = next.max(now);
        next = ready + Duration::from_nanos(amount as u64 * 8_000_000_000 / bits_per_second);
        if ready > now {
            sleep_until(ready).await;
        }
        writer.write_all(&buffer[..amount]).await?;
    }
}

#[derive(Debug)]
pub struct ForwardTarget {
    destination: Destination,
    route: TunnelRoute,
}

#[derive(Debug)]
enum Destination {
    Fixed(SocksAddr),
    Redir,
    TProxy,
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
            destination: Destination::Fixed(address),
            route,
        })
    }

    pub fn redirected(route: TunnelRoute) -> Self {
        Self {
            destination: Destination::Redir,
            route,
        }
    }

    pub fn transparent(route: TunnelRoute) -> Self {
        Self {
            destination: Destination::TProxy,
            route,
        }
    }

    fn metadata(
        &self,
        stream: &TcpStream,
        peer: SocketAddr,
        local: SocketAddr,
        listen_address: SocketAddr,
    ) -> io::Result<Metadata> {
        let redirected;
        let (address, inbound_type, inbound_address) = match &self.destination {
            Destination::Fixed(address) => (address, InboundType::Tunnel, local),
            Destination::Redir => {
                redirected = SocksAddr::from_socket_addr(original_tcp_destination(stream, local)?);
                (&redirected, InboundType::Redir, local)
            }
            Destination::TProxy => {
                redirected = SocksAddr::from_socket_addr(local);
                (&redirected, InboundType::TProxy, listen_address)
            }
        };
        let mut metadata = socks_addr_to_metadata(
            address,
            inbound_type,
            peer,
            inbound_address,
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
    serve_tcp_with(listener, target, |stream, transparent| {
        let (tunnel, raw) = current();
        if transparent {
            configure_accepted_tcp(
                stream,
                raw.disable_keep_alive,
                raw.keep_alive_idle,
                raw.keep_alive_interval,
            );
        }
        tunnel
    })
    .await
}

pub(crate) async fn serve_tcp_with(
    listener: TcpListener,
    target: ForwardTarget,
    current: impl Fn(&TcpStream, bool) -> Arc<Tunnel>,
) -> io::Result<()> {
    let listen_address = listener.local_addr()?;
    let mut listener = TcpAcceptor::new(listener);
    crate::listener::serve(async {
        loop {
            let (stream, peer) = listener.accept().await?;
            let Ok(local) = stream.local_addr() else {
                continue;
            };
            let Ok(metadata) = target.metadata(&stream, peer, local, listen_address) else {
                continue;
            };
            let tunnel = current(
                &stream,
                !matches!(target.destination, Destination::Fixed(_)),
            );
            if let Some(permit) = tunnel.admit_forwarding(metadata.inbound_type) {
                crate::listener::spawn(permit, async move {
                    let _ = tunnel.handle_tcp(stream, metadata).await;
                });
            }
        }
    })
    .await
}

pub async fn serve_udp(
    socket: UdpSocket,
    target: ForwardTarget,
    current_tunnel: impl Fn() -> Arc<Tunnel>,
    sessions: UdpSessions,
) -> io::Result<()> {
    let address = match target.destination {
        Destination::Fixed(address) => address,
        Destination::TProxy => {
            return sessions
                .serve_transparent(socket, target.route, current_tunnel)
                .await;
        }
        Destination::Redir => return Err(io::ErrorKind::InvalidInput.into()),
    };
    sessions
        .serve_datagrams(socket, UdpReplyFormat::Raw, |_, payload| {
            Some(UdpIngress {
                target: address.clone(),
                payload: payload.into(),
                inbound_type: InboundType::Tunnel,
                name: target.route.name.clone().unwrap_or_default(),
                user: String::new(),
                proxy: target.route.proxy.clone(),
                rule: target.route.rule.clone(),
                tunnel: current_tunnel(),
            })
        })
        .await
}
