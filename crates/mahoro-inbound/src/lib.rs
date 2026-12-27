//! Inbound listeners (HTTP, SOCKS4/5, Mixed, and protocol servers).
//!
//! Ported from `reference/mihomo/listener/{http,socks,mixed}/`.

pub mod anytls;
mod brutal;
mod connect;
pub mod http;
pub mod hysteria2;
pub mod jls;
mod listener;
#[cfg(feature = "embed")]
pub use listener::{ListenerHandle, spawn_connection};
pub mod mieru;
pub mod mixed;
pub mod naive;
mod quic;
pub mod reality;
pub mod realm;
pub mod restls;
pub mod runtime;
#[cfg(feature = "embed")]
pub use runtime::embed;
pub mod shadow_tls;
pub mod shadowquic;
pub mod shadowsocks;
pub mod snell;
pub mod socks;
pub mod sudoku;
pub mod tls_ech;
pub mod tls_files;
pub mod tlsmirror;
pub mod trojan;
pub mod trusttunnel;
pub mod tuic;
pub mod tun;
pub mod tunnel;
pub mod udp;
pub mod vless;
pub mod vmess;
mod web_upgrade;
pub use web_upgrade::ProxyHttpOptions;

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use mahoro_core::tunnel::Tunnel;
use mahoro_net::tcp_brutal::BrutalSocket;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

fn canonical_socket_addr(address: SocketAddr) -> SocketAddr {
    let ip = address.ip().to_canonical();
    if ip == address.ip() {
        address
    } else {
        SocketAddr::new(ip, address.port())
    }
}

#[derive(Clone)]
pub struct ProxyConnection {
    pub peer: SocketAddr,
    pub local: SocketAddr,
    brutal: brutal::Carrier,
    http2_alpn: bool,
}

impl ProxyConnection {
    pub fn new(
        peer: SocketAddr,
        local: SocketAddr,
        socket: Option<&io::Result<Arc<BrutalSocket>>>,
    ) -> Self {
        Self {
            peer,
            local,
            brutal: brutal::Carrier::from_capture(socket),
            http2_alpn: false,
        }
    }

    /// Whether the outer TLS handshake selected HTTP/2.
    pub fn http2_alpn(&self) -> bool {
        self.http2_alpn
    }

    /// Records whether TLS selected HTTP/2 before application bytes arrive.
    pub fn with_alpn(mut self, alpn: Option<&[u8]>) -> Self {
        self.http2_alpn = alpn == Some(b"h2");
        self
    }
}

/// Resolves the active tunnel when a logical stream starts.
pub type CurrentTunnel = Arc<dyn Fn() -> Arc<Tunnel> + Send + Sync>;

/// Inbound name and optional routing overrides for a proxy listener.
#[derive(Clone, Copy, Default)]
pub struct ProxyRoute<'a> {
    pub name: &'a str,
    pub rule: &'a str,
    pub proxy: &'a str,
}

impl<'a> From<&'a str> for ProxyRoute<'a> {
    fn from(name: &'a str) -> Self {
        Self {
            name,
            ..Self::default()
        }
    }
}

/// Prefixed async stream that replays already-peeked header bytes before reading from `inner`.
pub struct PrefixedStream<IO> {
    prefix: bytes::Bytes,
    pos: usize,
    inner: IO,
}

impl<IO> PrefixedStream<IO> {
    /// Creates a [`PrefixedStream`] replaying `prefix` ahead of `inner`.
    pub fn new(prefix: impl Into<bytes::Bytes>, inner: IO) -> Self {
        Self {
            prefix: prefix.into(),
            pos: 0,
            inner,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for PrefixedStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let rem = &this.prefix[this.pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
