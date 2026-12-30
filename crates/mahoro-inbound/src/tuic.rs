use std::borrow::Cow;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mahoro_common::metadata::InboundType;
use mahoro_core::tunnel::Tunnel;
use mahoro_transport::sing_mux::MuxOptions;
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::tuic::server::Request;

use crate::quic::{local_addr, relay_udp};
use crate::trojan::relay_sing_tcp_with_routes;
use crate::{CurrentTunnel, ProxyConnection, ProxyRoute};

#[cfg(test)]
mod tests;

pub async fn handle_request(
    request: Request,
    local: SocketAddr,
    route: ProxyRoute<'_>,
    mux: MuxOptions,
    tunnel: Arc<Tunnel>,
    current_tunnel: CurrentTunnel,
) -> io::Result<()> {
    match request {
        Request::Tcp(request) => {
            let local = local_addr(local, request.local_ip);
            let metadata = route.metadata(
                &request.target,
                InboundType::Tuic,
                request.peer,
                local,
                request.user.to_string(),
            );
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
            let local = local_addr(local, request.local_ip);
            let metadata = route.metadata(
                &SocksAddr::from_socket_addr(local),
                InboundType::Tuic,
                request.peer,
                local,
                request.user.to_string(),
            );
            let association = &request.association;
            relay_udp(
                metadata,
                || Cow::Borrowed(&tunnel),
                || association.recv_from(),
                |payload, source| async move {
                    association
                        .send_to(&payload, &SocksAddr::from_socket_addr(source))
                        .await
                },
            )
            .await
        }
    }
}
