//! Routed upstream for the TLSMirror listener.

use std::io;
use std::sync::Arc;

use mahoro_core::config::TlsMirrorListener;
use mahoro_core::inner::connect_tcp_address;
use mahoro_core::tunnel::Tunnel;
use mahoro_transport::tlsmirror::enrollment::Registry;
use mahoro_transport::tlsmirror::{MirrorStream, accept, accept_with_enrollment};
use tokio::io::{AsyncRead, AsyncWrite};

pub async fn accept_routed(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    options: &TlsMirrorListener,
    tunnel: Arc<Tunnel>,
) -> io::Result<MirrorStream> {
    let upstream = connect_tcp_address(&tunnel, &options.destination, &options.proxy)?;
    let config = options.carrier.connection_config()?;
    if options.connection_enrolment.is_some() {
        accept_with_enrollment(stream, upstream, config, Registry::shared()).await
    } else {
        accept(stream, upstream, config).await
    }
}
