//! SOCKS4 / SOCKS4a and SOCKS5 inbound listener.
//!
//! Ported from `reference/mihomo/listener/socks/`.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::tunnel::Tunnel;
use mahoro_net::auth::AuthStore;
use mahoro_transport::socks4;
use mahoro_transport::socks5::{self, SocksAddr};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;

/// Handles a single accepted SOCKS5 connection.
pub async fn handle_socks5_conn<IO>(
    mut stream: IO,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    inbound_name: &str,
    auth: Option<&AuthStore>,
    tunnel: Arc<Tunnel>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (target, cmd, user) = socks5::server_handshake(&mut stream, local_addr, auth).await?;
    if cmd != socks5::CMD_CONNECT {
        return Ok(());
    }
    let meta = socks_addr_to_metadata(
        target,
        InboundType::Socks5,
        peer_addr,
        local_addr,
        inbound_name,
        user.unwrap_or_default(),
    );
    tunnel.handle_tcp(stream, meta).await
}

/// Handles a single accepted SOCKS4 / SOCKS4a connection.
pub async fn handle_socks4_conn<IO>(
    mut stream: IO,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    inbound_name: &str,
    auth: Option<&AuthStore>,
    tunnel: Arc<Tunnel>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (target, user) = socks4::server_handshake(&mut stream, auth).await?;
    let meta = socks_addr_to_metadata(
        target,
        InboundType::Socks4,
        peer_addr,
        local_addr,
        inbound_name,
        user,
    );
    tunnel.handle_tcp(stream, meta).await
}

fn socks_addr_to_metadata(
    target: SocksAddr,
    inbound_type: InboundType,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    inbound_name: &str,
    user: String,
) -> Metadata {
    let (dst_ip, host, dst_port) = match target {
        SocksAddr::Ipv4(ip, port) => (Some(ip.into()), String::new(), port),
        SocksAddr::Ipv6(ip, port) => (Some(ip.into()), String::new(), port),
        SocksAddr::Domain(host, port) => (None, host, port),
    };
    Metadata {
        network: Network::Tcp,
        inbound_type,
        src_ip: Some(peer_addr.ip()),
        src_port: peer_addr.port(),
        dst_ip,
        dst_port,
        host,
        in_name: inbound_name.to_string(),
        in_ip: Some(local_addr.ip()),
        in_port: local_addr.port(),
        in_user: user,
        ..Default::default()
    }
}

/// Standalone SOCKS4/5 proxy listener (`socks-port:`).
pub struct SocksListener {
    listener: TcpListener,
    local_addr: SocketAddr,
    name: String,
    auth: Option<Arc<AuthStore>>,
    tunnel: Arc<Tunnel>,
}

impl SocksListener {
    pub async fn bind(
        bind_addr: SocketAddr,
        name: String,
        auth: Option<Arc<AuthStore>>,
        tunnel: Arc<Tunnel>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            name,
            auth,
            tunnel,
        })
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Runs the accept loop, auto-detecting SOCKS4 (`0x04`) vs SOCKS5 (`0x05`) on the first byte.
    pub async fn serve(self) -> io::Result<()> {
        loop {
            let (stream, peer) = self.listener.accept().await?;
            let tunnel = Arc::clone(&self.tunnel);
            let auth = self.auth.clone();
            let local_addr = self.local_addr;
            let name = self.name.clone();
            tokio::spawn(async move {
                let mut first = [0u8; 1];
                if stream.peek(&mut first).await.is_ok() {
                    match first[0] {
                        socks4::VERSION => {
                            let _ = handle_socks4_conn(
                                stream,
                                peer,
                                local_addr,
                                &name,
                                auth.as_deref(),
                                tunnel,
                            )
                            .await;
                        }
                        socks5::VERSION => {
                            let _ = handle_socks5_conn(
                                stream,
                                peer,
                                local_addr,
                                &name,
                                auth.as_deref(),
                                tunnel,
                            )
                            .await;
                        }
                        _ => {}
                    }
                }
            });
        }
    }
}
