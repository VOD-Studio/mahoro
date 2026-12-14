//! Pluggable TCP dialer and TLS trust-root configuration for Tailscale underlay connections.

use core::{
    fmt::{self, Debug, Formatter},
    future::Future,
    net::SocketAddr,
    pin::Pin,
};
use std::{io, sync::Arc};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::rustls::RootCertStore;

/// Object-safe async byte stream returned by an [`UnderlayTcpDialer`].
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> AsyncStream for T {}

/// Boxed async byte stream used for pluggable underlay TCP connections.
pub type BoxAsyncStream = Box<dyn AsyncStream>;

/// Pluggable TCP dialer for Tailscale control, DERP, and netcheck connections.
pub trait UnderlayTcpDialer: Send + Sync {
    /// Dial a TCP connection to `(host, port)`, returning the stream and peer socket address.
    ///
    /// When dialing through an upstream proxy that resolves `host` remotely, implementations may
    /// return an unspecified address such as `0.0.0.0:0`.
    fn dial_tcp(
        &self,
        host: String,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<(BoxAsyncStream, SocketAddr)>> + Send + '_>>;
}

/// Optional underlay overrides shared across Tailscale control, DERP, and netcheck dials.
#[derive(Clone, Default)]
pub struct NetUnderlay {
    /// Custom TCP dialer used instead of direct `TcpStream::connect`.
    pub tcp_dialer: Option<Arc<dyn UnderlayTcpDialer>>,
    /// Custom TLS trust root store used instead of the process-global default root store.
    pub root_cert_store: Option<Arc<RootCertStore>>,
}

impl Debug for NetUnderlay {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetUnderlay")
            .field("has_tcp_dialer", &self.tcp_dialer.is_some())
            .field("has_root_cert_store", &self.root_cert_store.is_some())
            .finish()
    }
}

/// Strip surrounding `[...]` brackets from an IPv6 literal host string if present.
pub fn unbracket_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host)
}
