//! Hysteria 2 Realm UDP address discovery and peer connectivity checks.

use std::future::Future;
use std::io;
use std::net::SocketAddr;

use tokio::net::UdpSocket;

mod control;
mod punch;
mod socket;
mod stun;

pub use control::{ControlClient, PeerOffer, StatusError, enable_http_alpn};
pub use punch::{PunchMetadata, PunchResult, PunchType, punch};
pub(crate) use socket::RealmPackets;
pub use socket::RealmSocket;
pub use stun::{discover, resolve_stun_servers};

/// A UDP association that can reach the STUN server and then the discovered peer.
pub trait Datagram: Sync {
    fn send_to<'a>(
        &'a self,
        packet: &'a [u8],
        target: SocketAddr,
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;

    fn recv_from<'a>(
        &'a self,
        packet: &'a mut [u8],
    ) -> impl Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a;
}

impl Datagram for UdpSocket {
    fn send_to<'a>(
        &'a self,
        packet: &'a [u8],
        target: SocketAddr,
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        UdpSocket::send_to(self, packet, target)
    }

    fn recv_from<'a>(
        &'a self,
        packet: &'a mut [u8],
    ) -> impl Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a {
        UdpSocket::recv_from(self, packet)
    }
}

#[cfg(test)]
pub(super) mod tests;
