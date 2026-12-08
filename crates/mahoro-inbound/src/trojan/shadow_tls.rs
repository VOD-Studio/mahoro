use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use mahoro_common::constant::MAHORO_NAME;
use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_core::config::{ShadowTlsHandshake, split_tunnel_address};
use mahoro_core::tunnel::Tunnel;
use mahoro_transport::shadow_tls;
use tokio::io::{AsyncRead, AsyncWrite};

pub async fn relay_shadow_tls_v1(
    client: &mut (impl AsyncRead + AsyncWrite + Unpin),
    handshake: &ShadowTlsHandshake,
    tunnel: Arc<Tunnel>,
) -> io::Result<()> {
    let (host, port) = split_tunnel_address(&handshake.destination).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid ShadowTLS destination")
    })?;
    let dst_ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    let metadata = Metadata {
        inbound_type: InboundType::Inner,
        dst_ip,
        host: if dst_ip.is_none() {
            host.to_owned()
        } else {
            String::new()
        },
        dst_port: port.parse().unwrap_or_default(),
        process: MAHORO_NAME.to_owned(),
        special_proxy: handshake.proxy.clone(),
        ..Default::default()
    };
    let (mut upstream, server) = tokio::io::duplex(32 * 1024);
    tokio::spawn(async move {
        let _ = tunnel.handle_tcp(server, metadata).await;
    });
    shadow_tls::relay_v1(client, &mut upstream).await
}
