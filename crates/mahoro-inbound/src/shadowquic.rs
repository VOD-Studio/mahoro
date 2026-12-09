use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::{UDP_QUEUE_CAPACITY, UdpPacket, UdpSessionLifetime};
use mahoro_transport::shadowquic::{
    Association, FALLBACK_IDLE_TIMEOUT, FallbackFlow, FallbackReply, Request,
};
use mahoro_transport::sing_mux::MuxOptions;
use mahoro_transport::socks5::SocksAddr;
use tokio::sync::mpsc;

use crate::socks::socks_addr_to_metadata;
use crate::trojan::{DatagramInput, relay_sing_tcp, route_datagrams};
use crate::{ProxyConnection, ProxyRoute};

pub async fn handle_request(
    request: Request,
    connection: ProxyConnection,
    user: String,
    route: ProxyRoute<'_>,
    mux: MuxOptions,
    tunnel: Arc<Tunnel>,
) -> io::Result<()> {
    let metadata = |target| {
        let mut metadata = socks_addr_to_metadata(
            target,
            InboundType::ShadowQuic,
            connection.peer,
            connection.local,
            route.name,
            user,
        );
        metadata.special_proxy = route.proxy.to_owned();
        metadata.special_rules = route.rule.to_owned();
        metadata.raw_src_addr = Some(crate::canonical_socket_addr(connection.peer));
        metadata
    };
    match request {
        Request::Connect(target, mut stream) => {
            relay_sing_tcp(&mut stream, metadata(&target), mux, connection, tunnel).await
        }
        Request::Associate(datagrams) => {
            let mut metadata = metadata(&SocksAddr::from_socket_addr(connection.local));
            metadata.network = Network::Udp;
            let (replies, mut outgoing) =
                mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_QUEUE_CAPACITY);
            let write_back = async {
                while let Some((source, payload)) = outgoing.recv().await {
                    datagrams.send_to(&payload, source).await?;
                }
                Ok(())
            };
            tokio::select! {
                result = write_back => result,
                result = route_datagrams(ShadowQuicInput(&datagrams), metadata, tunnel, replies) => result,
            }
        }
    }
}

struct ShadowQuicInput<'a>(&'a Association);

impl DatagramInput for ShadowQuicInput<'_> {
    fn can_reply(&self) -> bool {
        true
    }

    async fn receive(&mut self) -> io::Result<(SocksAddr, Vec<u8>)> {
        let (payload, target) = self.0.recv().await?;
        Ok((target, payload.into()))
    }
}

/// Treat the upstream as an internal UDP session, with normal routing and DNS.
pub async fn forward_fallback(
    mut flow: FallbackFlow,
    target: SocksAddr,
    proxy: &str,
    tunnel: Arc<Tunnel>,
) -> io::Result<()> {
    let mut metadata = Metadata {
        inbound_type: InboundType::Inner,
        network: Network::Udp,
        dst_port: target.port(),
        special_proxy: proxy.to_owned(),
        process: "mihomo".to_owned(),
        ..Default::default()
    };
    if let Some(address) = target.to_socket_addr() {
        metadata.dst_ip = Some(address.ip().to_canonical());
    } else if let SocksAddr::Domain(host, _) = &target {
        metadata.host.clone_from(host);
    }
    let packet = |(payload, reply)| UdpPacket {
        target: target.clone(),
        payload,
        reply,
        resolver: tunnel.resolver().clone(),
    };
    let Some(first) = flow.recv().await else {
        return Ok(());
    };
    let expected_upstream = target.to_socket_addr().map(crate::canonical_socket_addr);
    let (send, packets) = mpsc::channel(UDP_QUEUE_CAPACITY);
    let upload = async {
        while let Some(payload) = flow.recv().await {
            send.send(packet(payload)).await.map_err(io::Error::other)?;
        }
        Ok(())
    };
    tokio::select! {
        result = upload => result,
        result = tunnel.handle_udp(
            metadata, packet(first), packets, UdpSessionLifetime::IngressWithIdleTimeout(FALLBACK_IDLE_TIMEOUT),
            FallbackReply::uploaded,
            move |reply, from, payload| async move {
                if expected_upstream.is_none_or(|address| address == crate::canonical_socket_addr(from)) {
                    reply.send(payload).await?;
                }
                Ok(())
            },
        ) => result,
    }
}
