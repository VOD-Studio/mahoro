//! ShadowTLS handshakes routed through the inbound tunnel.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use mahoro_common::constant::MAHORO_NAME;
use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_core::config::{
    ShadowTlsHandshake, ShadowTlsV2, ShadowTlsV3, ShadowTlsWildcard, split_tunnel_address,
};
use mahoro_core::tunnel::Tunnel;
use mahoro_transport::shadow_tls;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};

pub async fn relay_shadow_tls_v1(
    client: &mut (impl AsyncRead + AsyncWrite + Unpin),
    handshake: &ShadowTlsHandshake,
    tunnel: Arc<Tunnel>,
) -> io::Result<()> {
    let mut upstream = dial_handshake(handshake, tunnel)?;
    shadow_tls::relay_v1(client, &mut upstream).await
}

pub async fn relay_shadow_tls_v2<IO: AsyncRead + AsyncWrite + Unpin>(
    mut client: IO,
    options: &ShadowTlsV2,
    tunnel: Arc<Tunnel>,
) -> io::Result<Option<shadow_tls::V2Stream<IO>>> {
    let mut hello = Vec::new();
    let name = shadow_tls::read_client_hello(&mut client, &mut hello).await?;
    let handshake = name
        .and_then(|name| options.by_server_name.get(name))
        .unwrap_or(&options.handshake);
    let upstream = dial_handshake(handshake, tunnel)?;
    let initial =
        shadow_tls::relay_v2(&mut client, upstream, hello, options.password.as_bytes()).await?;
    Ok(initial.map(|request| shadow_tls::V2Stream::new(client, request)))
}

pub async fn relay_shadow_tls_v3<IO: AsyncRead + AsyncWrite + Unpin>(
    mut client: IO,
    options: &ShadowTlsV3,
    tunnel: Arc<Tunnel>,
) -> io::Result<Option<(shadow_tls::V3Stream<IO>, &str)>> {
    let mut hello = Vec::new();
    let name = shadow_tls::read_client_hello(&mut client, &mut hello)
        .await?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ShadowTLS v3 requires SNI"))?
        .to_owned();
    let user = shadow_tls::authenticate_client_hello(
        &hello,
        options
            .users
            .iter()
            .map(|user| (user, user.password.as_str())),
    );
    let wildcard = options.wildcard == ShadowTlsWildcard::All
        || (options.wildcard == ShadowTlsWildcard::Authed && user.is_some());
    let upstream = if let Some(handshake) = options.by_server_name.get(&name) {
        dial_handshake(handshake, tunnel)?
    } else if wildcard {
        let destination = if name.contains(':') {
            format!("[{name}]:443")
        } else {
            format!("{name}:443")
        };
        let handshake = ShadowTlsHandshake {
            destination,
            proxy: options.handshake.proxy.clone(),
        };
        dial_handshake(&handshake, tunnel)?
    } else {
        dial_handshake(&options.handshake, tunnel)?
    };
    let password = user.map(|user| user.password.as_str());
    let stream = shadow_tls::relay_v3(client, upstream, hello, password, options.strict).await?;
    Ok(stream.map(|stream| (stream, user.map_or("", |user| user.name.as_str()))))
}

fn dial_handshake(handshake: &ShadowTlsHandshake, tunnel: Arc<Tunnel>) -> io::Result<DuplexStream> {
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
    let (upstream, server) = tokio::io::duplex(32 * 1024);
    tokio::spawn(async move {
        let _ = tunnel.handle_tcp(server, metadata).await;
    });
    Ok(upstream)
}
