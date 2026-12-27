use std::borrow::Cow;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mahoro_common::metadata::InboundType;
use mahoro_core::tunnel::Tunnel;
use mahoro_transport::hysteria2::Request;
use mahoro_transport::sing_mux::MuxOptions;
use mahoro_transport::socks5::SocksAddr;

use crate::quic::{local_addr, relay_udp};
use crate::trojan::relay_sing_tcp_with_routes;
use crate::{CurrentTunnel, ProxyConnection, ProxyRoute};

mod files;
mod reverse;

pub use files::file_masquerade;
pub use reverse::reverse_masquerade;

pub async fn handle_request(
    request: Request,
    local: SocketAddr,
    route: ProxyRoute<'_>,
    mux: MuxOptions,
    tunnel: Arc<Tunnel>,
    current_tunnel: CurrentTunnel,
) -> io::Result<()> {
    match request {
        Request::Tcp(mut request) => {
            let local = local_addr(local, request.local_ip);
            let mut metadata = route.metadata(
                &request.target,
                InboundType::Hysteria2,
                request.peer,
                local,
                request.user.to_string(),
            );
            // The Go TCP wrapper exposes an empty local address.
            metadata.in_ip = None;
            metadata.in_port = 0;
            let connection = ProxyConnection::new(request.peer, local, None);
            relay_sing_tcp_with_routes(
                &mut request.stream,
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
                InboundType::Hysteria2,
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
