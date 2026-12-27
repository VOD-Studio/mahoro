//! Common addressing and full-duplex UDP associations for QUIC listeners.

use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use mahoro_common::metadata::{Metadata, Network};
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::UDP_QUEUE_CAPACITY;
use mahoro_transport::socks5::SocksAddr;
use tokio::sync::mpsc;

use crate::udp::FramedIngress;

pub(super) fn local_addr(bound: SocketAddr, ip: Option<IpAddr>) -> SocketAddr {
    SocketAddr::new(ip.unwrap_or(bound.ip()), bound.port())
}

pub(super) async fn relay_udp<'a, P, Recv, SendTo>(
    mut metadata: Metadata,
    current_tunnel: impl Fn() -> Cow<'a, Arc<Tunnel>>,
    receive: impl Fn() -> Recv,
    send_to: impl Fn(Vec<u8>, SocketAddr) -> SendTo,
) -> io::Result<()>
where
    P: Into<Vec<u8>>,
    Recv: Future<Output = io::Result<(P, SocksAddr)>>,
    SendTo: Future<Output = io::Result<usize>>,
{
    metadata.network = Network::Udp;
    // The association's local endpoint is not the destination of each datagram.
    metadata.raw_dst_addr = None;
    let (replies, mut outgoing) = mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_QUEUE_CAPACITY);
    let send = async {
        while let Some((source, payload)) = outgoing.recv().await {
            send_to(payload, source).await?;
        }
        Ok(())
    };
    let route = async {
        let ingress = FramedIngress::new(metadata, replies, true);
        loop {
            let (payload, target) = receive().await?;
            ingress.forward(&current_tunnel(), target, payload.into());
        }
    };
    tokio::select! {
        result = send => result,
        result = route => result,
    }
}
