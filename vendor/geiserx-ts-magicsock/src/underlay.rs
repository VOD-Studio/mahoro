//! Pluggable UDP socket binder and direct peer key types for [`MagicSock`](crate::MagicSock).

use core::{
    fmt::{self, Display, Formatter},
    future::Future,
    net::SocketAddr,
    pin::Pin,
};
use std::{io, sync::Arc};

use tokio::net::UdpSocket;
use ts_keys::{DiscoPublicKey, NodePublicKey};

/// Object-safe async UDP packet socket used when an embedder supplies a custom underlay socket
/// (for example, UDP-over-SOCKS5 or a custom-configured socket wrapper).
pub trait PacketSocket: Send + Sync {
    /// Local address of the bound datagram socket.
    ///
    /// Proxy-backed sockets without a meaningful host endpoint may return an unspecified address
    /// of the matching address family (e.g. `0.0.0.0:0` or `[::]:0`).
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// Send a single datagram to `target`.
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>>;

    /// Receive a single datagram into `buf`, returning `(len, source_addr)`.
    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a>>;
}

/// An underlay UDP socket bound either directly via the OS or through a custom [`PacketSocket`].
pub enum BoundUdpSocket {
    /// Standard Tokio OS UDP socket (supports buffer tuning and kernel batch receive).
    Os(UdpSocket),
    /// Embedder-supplied datagram socket (e.g. proxy-chained UDP).
    Packet(Arc<dyn PacketSocket>),
}

impl BoundUdpSocket {
    /// Return the underlying OS [`UdpSocket`] if this socket is OS-backed.
    pub fn as_os(&self) -> Option<&UdpSocket> {
        match self {
            Self::Os(sock) => Some(sock),
            Self::Packet(_) => None,
        }
    }

    /// Return the local socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Os(sock) => sock.local_addr(),
            Self::Packet(sock) => sock.local_addr(),
        }
    }

    /// Send a datagram to `target`.
    pub async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Os(sock) => {
                // On dual-stack IPv6 OS sockets (`[::]`), Linux requires IPv4 destinations to be
                // passed as IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`).
                let target = match (sock.local_addr(), target) {
                    (Ok(SocketAddr::V6(_)), SocketAddr::V4(v4)) => {
                        SocketAddr::from((v4.ip().to_ipv6_mapped(), v4.port()))
                    }
                    _ => target,
                };
                sock.send_to(buf, target).await
            }
            Self::Packet(sock) => sock.send_to(buf, target).await,
        }
    }

    /// Receive a datagram into `buf`.
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            let result = match self {
                Self::Os(sock) => sock.recv_from(buf).await,
                Self::Packet(sock) => sock.recv_from(buf).await,
            };
            match result {
                // Windows reports ICMP port-unreachable on unconnected UDP sockets as WSAECONNRESET.
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                other => return other,
            }
        }
    }
}

/// Pluggable binder for [`MagicSock`](crate::MagicSock)'s underlay UDP socket.
pub trait UdpSocketBinder: Send + Sync {
    /// Bind an underlay UDP socket for `addr` (optionally with `SO_REUSEPORT` when `reuse_port` is
    /// `true`).
    fn bind_udp(
        &self,
        addr: SocketAddr,
        reuse_port: bool,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoundUdpSocket>> + Send + '_>>;
}

/// Peer identifier used by [`DirectTransport`](crate::DirectTransport) on the direct UDP underlay.
///
/// Standard Tailscale peers negotiate paths with DISCO and are keyed by their [`DiscoPublicKey`].
/// WireGuard-only peers (`IsWireGuardOnly`, e.g. Mullvad / pure-WireGuard exit peers) speak neither
/// DISCO nor DERP and send/receive directly by their [`NodePublicKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirectPeerKey {
    /// DISCO-capable Tailscale peer.
    Disco(DiscoPublicKey),
    /// WireGuard-only peer (no DISCO, no DERP).
    WireGuardOnly(NodePublicKey),
}

impl Display for DirectPeerKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disco(key) => Display::fmt(key, f),
            Self::WireGuardOnly(key) => Display::fmt(key, f),
        }
    }
}
