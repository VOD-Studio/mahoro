use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mahoro_common::metadata::{InboundType, Network};
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::UDP_QUEUE_CAPACITY;
use mahoro_transport::sing_mux::MuxOptions;
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::tuic::server::{Request, ServerAssociation};
use tokio::sync::mpsc;

use crate::socks::socks_addr_to_metadata;
use crate::trojan::{DatagramInput, relay_sing_tcp_with_routes, route_datagrams};
use crate::{CurrentTunnel, ProxyConnection, ProxyRoute};

pub async fn handle_request(
    request: Request,
    local: SocketAddr,
    route: ProxyRoute<'_>,
    mux: MuxOptions,
    tunnel: Arc<Tunnel>,
    current_tunnel: CurrentTunnel,
) -> io::Result<()> {
    let metadata = |target, peer, local, user: &str| {
        let mut metadata = socks_addr_to_metadata(
            target,
            InboundType::Tuic,
            peer,
            local,
            route.name,
            user.to_owned(),
        );
        metadata.special_proxy = route.proxy.to_owned();
        metadata.special_rules = route.rule.to_owned();
        metadata
    };
    match request {
        Request::Tcp(request) => {
            let local = SocketAddr::new(request.local_ip.unwrap_or(local.ip()), local.port());
            let metadata = metadata(&request.target, request.peer, local, &request.user);
            let connection = ProxyConnection::new(request.peer, local, None);
            let mut stream = request.accept().await?;
            relay_sing_tcp_with_routes(
                &mut stream,
                metadata,
                mux,
                connection,
                tunnel,
                Some(current_tunnel),
            )
            .await
        }
        Request::Udp(request) => {
            let local = SocketAddr::new(request.local_ip.unwrap_or(local.ip()), local.port());
            let mut metadata = metadata(
                &SocksAddr::from_socket_addr(local),
                request.peer,
                local,
                &request.user,
            );
            metadata.network = Network::Udp;
            metadata.raw_dst_addr = None;
            let association = &request.association;
            let (replies, mut outgoing) =
                mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_QUEUE_CAPACITY);
            let send = async {
                while let Some((source, payload)) = outgoing.recv().await {
                    association
                        .send_to(&payload, &SocksAddr::from_socket_addr(source))
                        .await?;
                }
                Ok(())
            };
            tokio::select! {
                result = send => result,
                result = route_datagrams(Input(association), metadata, tunnel, replies) => result,
            }
        }
    }
}

struct Input<'a>(&'a ServerAssociation);

impl DatagramInput for Input<'_> {
    fn can_reply(&self) -> bool {
        true
    }

    async fn receive(&mut self) -> io::Result<(SocksAddr, Vec<u8>)> {
        let (payload, target) = self.0.recv_from().await?;
        Ok((target, payload))
    }
}
