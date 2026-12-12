//! ShadowTLS handshakes routed through the inbound tunnel.

use std::borrow::Cow;
use std::io;
use std::sync::Arc;

use mahoro_core::config::{ShadowTlsHandshake, ShadowTlsV2, ShadowTlsV3, ShadowTlsWildcard};
use mahoro_core::inner::{connect_tcp_address, connect_tcp_address_scoped};
use mahoro_core::tunnel::Tunnel;
use mahoro_transport::shadow_tls;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};
use tokio::sync::watch;
use tokio::task::JoinSet;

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
    listener_shutdown: Option<watch::Receiver<()>>,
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
    let handshake = if let Some(handshake) = options.by_server_name.get(&name) {
        Cow::Borrowed(handshake)
    } else if wildcard {
        let destination = if name.contains(':') {
            format!("[{name}]:443")
        } else {
            format!("{name}:443")
        };
        Cow::Owned(ShadowTlsHandshake {
            destination,
            proxy: options.handshake.proxy.clone(),
        })
    } else {
        Cow::Borrowed(&options.handshake)
    };
    let mut tasks = JoinSet::new();
    let upstream = connect_tcp_address_scoped(
        &tunnel,
        &handshake.destination,
        &handshake.proxy,
        &mut tasks,
    )
    .map_err(|error| io::Error::new(error.kind(), "invalid ShadowTLS destination"))?;
    let password = user.map(|user| user.password.as_str());
    let stream = shadow_tls::relay_v3(
        client,
        upstream,
        hello,
        password,
        options.strict,
        listener_shutdown,
    )
    .await?;
    if stream.is_some() {
        // Let the routed socket finish forwarding buffered TLS bytes at handoff.
        tasks.detach_all();
    }
    Ok(stream.map(|stream| (stream, user.map_or("", |user| user.name.as_str()))))
}

fn dial_handshake(handshake: &ShadowTlsHandshake, tunnel: Arc<Tunnel>) -> io::Result<DuplexStream> {
    connect_tcp_address(&tunnel, &handshake.destination, &handshake.proxy)
        .map_err(|error| io::Error::new(error.kind(), "invalid ShadowTLS destination"))
}
