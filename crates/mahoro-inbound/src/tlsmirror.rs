//! Routed upstream for the TLSMirror listener.

use std::io;
use std::sync::Arc;

use mahoro_core::config::TlsMirrorListener;
use mahoro_core::tunnel::Tunnel;
use mahoro_transport::tlsmirror::{MirrorStream, accept};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::tunnel::dial_internal_tcp;

pub async fn accept_routed(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    options: &TlsMirrorListener,
    tunnel: Arc<Tunnel>,
) -> io::Result<MirrorStream> {
    let upstream = dial_internal_tcp(&options.destination, &options.proxy, tunnel)?;
    let config = options.carrier.connection_config()?;
    accept(stream, upstream, config).await
}
