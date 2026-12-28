//! Mixed inbound listener (`mixed-port:`) auto-dispatching HTTP, SOCKS4, and SOCKS5
//! on the same TCP port by peeking the first byte.
//!
//! Ported from `reference/mihomo/listener/mixed/mixed.go`.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mahoro_common::metadata::InboundType;
use mahoro_core::tunnel::Tunnel;
use mahoro_net::auth::AuthStore;
use mahoro_transport::{socks4, socks5};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::ProxyRoute;
use crate::http::handle_http_route;
use crate::socks::{handle_socks4_conn, handle_socks5_conn, serve_socks_udp};

/// Mixed HTTP + SOCKS4 + SOCKS5 listener (`mixed-port`).
pub struct MixedListener {
    listener: TcpListener,
    udp: UdpSocket,
    local_addr: SocketAddr,
    name: String,
    auth: Option<Arc<AuthStore>>,
    tunnel: Arc<Tunnel>,
}

impl MixedListener {
    /// Binds a new [`MixedListener`] on `bind_addr`.
    pub async fn bind(
        bind_addr: SocketAddr,
        name: String,
        auth: Option<Arc<AuthStore>>,
        tunnel: Arc<Tunnel>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let udp = UdpSocket::bind(local_addr).await?;
        Ok(Self {
            listener,
            udp,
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

    /// 同时接管已经绑定到同一端口的 TCP 和 UDP。
    #[cfg(feature = "embed")]
    pub fn start(self) -> crate::ListenerHandle {
        crate::ListenerHandle::start(self.serve())
    }

    /// Runs the accept loop, peeking byte 0 to route `0x04` -> SOCKS4, `0x05` -> SOCKS5, else HTTP.
    pub async fn serve(self) -> io::Result<()> {
        let tcp = async {
            let mut listener = mahoro_net::listener::TcpAcceptor::new(self.listener);
            loop {
                let (stream, peer) = match listener.accept().await {
                    Ok(connection) => connection,
                    Err(error) => return Err::<(), _>(error),
                };
                let tunnel = Arc::clone(&self.tunnel);
                let auth = self.auth.clone();
                let local_addr = self.local_addr;
                let name = self.name.clone();
                crate::listener::spawn_connection(&self.tunnel, InboundType::Http, async move {
                    let _ =
                        handle_mixed_conn(stream, peer, local_addr, &name, auth.as_deref(), tunnel)
                            .await;
                });
            }
        };
        let udp = serve_socks_udp(self.udp, |_| Some((self.name.clone(), self.tunnel.clone())));
        crate::listener::serve(async { tokio::try_join!(tcp, udp).map(|_| ()) }).await
    }
}

/// Handles a single mixed-port connection from an already bound listener.
pub async fn handle_mixed_conn(
    stream: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    name: &str,
    auth: Option<&AuthStore>,
    tunnel: Arc<Tunnel>,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    handle_mixed_tcp_route(stream, peer, local, ProxyRoute::from(name), auth, tunnel).await
}

/// Detects the protocol on a plain TCP stream and applies the named listener's routing overrides.
pub async fn handle_mixed_tcp_route(
    stream: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    route: ProxyRoute<'_>,
    auth: Option<&AuthStore>,
    tunnel: Arc<Tunnel>,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    if stream.peek(&mut first).await? == 0 {
        return Ok(());
    }
    match first[0] {
        socks4::VERSION => handle_socks4_conn(stream, peer, local, route, auth, tunnel).await,
        socks5::VERSION => handle_socks5_conn(stream, peer, local, route, auth, tunnel).await,
        _ => handle_http_route(stream, peer, local, route, auth, tunnel).await,
    }
}

/// Detects the protocol on a plain or TLS stream and applies the named listener's routing overrides.
pub async fn handle_mixed_route<IO>(
    stream: IO,
    peer: SocketAddr,
    local: SocketAddr,
    route: ProxyRoute<'_>,
    auth: Option<&AuthStore>,
    tunnel: Arc<Tunnel>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut stream = BufReader::with_capacity(1, stream);
    match stream.fill_buf().await?.first().copied() {
        Some(socks4::VERSION) => {
            let stream: Box<dyn mahoro_transport::sing_mux::MuxStream> = Box::new(stream);
            handle_socks4_conn(stream, peer, local, route, auth, tunnel).await
        }
        Some(socks5::VERSION) => {
            let stream: Box<dyn mahoro_transport::sing_mux::MuxStream> = Box::new(stream);
            handle_socks5_conn(stream, peer, local, route, auth, tunnel).await
        }
        Some(_) => {
            let stream: Box<dyn mahoro_transport::sing_mux::MuxStream> = Box::new(stream);
            handle_http_route(stream, peer, local, route, auth, tunnel).await
        }
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use mahoro_common::constant::TunnelMode;
    use mahoro_core::stats::ConnectionManager;
    use mahoro_core::tunnel::Tunnel;
    use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
    use mahoro_net::dialer::{DialOptions, Dialer};
    use mahoro_rules::rule::RuleWrapper;
    use mahoro_rules::rule::parser::parse_rule_line;
    use mahoro_transport::socks4;
    use mahoro_transport::socks5::{CMD_CONNECT, SocksAddr, client_handshake};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use crate::mixed::MixedListener;

    #[tokio::test]
    async fn mixed_listener_relays_http_connect_plain_http_socks4_and_socks5() {
        // Loopback target server that answers both HTTP GET and raw echo
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = backend.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        if buf[..n].starts_with(b"GET /hello ") {
                            let _ = s
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                                .await;
                        } else {
                            let _ = s.write_all(&buf[..n]).await;
                        }
                        let _ = s.shutdown().await;
                    }
                });
            }
        });

        let stats = ConnectionManager::new();
        let tunnel = Arc::new(Tunnel::new(
            TunnelMode::Rule,
            Arc::new(DnsResolver::new(ResolverConfig::default())),
            Arc::new(Dialer::new(DialOptions::default())),
            Arc::clone(&stats),
            None,
        ));
        tunnel.update_rules(vec![Arc::new(RuleWrapper::new(
            parse_rule_line("MATCH,DIRECT", None).unwrap(),
        ))]);

        let mixed = MixedListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            "mixed-in".to_string(),
            None,
            Arc::clone(&tunnel),
        )
        .await
        .unwrap();
        let proxy_addr = mixed.local_addr();
        tokio::spawn(async move {
            let _ = mixed.serve().await;
        });

        // 1. HTTP CONNECT through MixedListener
        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            backend_addr.port(),
            backend_addr.port()
        );
        c1.write_all(connect_req.as_bytes()).await.unwrap();
        let mut hdr = [0u8; 39];
        c1.read_exact(&mut hdr).await.unwrap();
        assert!(std::str::from_utf8(&hdr).unwrap().contains("200"));
        c1.write_all(b"http-connect").await.unwrap();
        c1.shutdown().await.unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        assert_eq!(&r1, b"http-connect");

        // 2. Plain HTTP proxy GET through MixedListener
        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        let get_req = format!(
            "GET http://127.0.0.1:{}/hello HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            backend_addr.port(),
            backend_addr.port()
        );
        c2.write_all(get_req.as_bytes()).await.unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        assert!(String::from_utf8_lossy(&r2).ends_with("OK"));

        // 3. SOCKS5 through MixedListener
        let mut c3 = TcpStream::connect(proxy_addr).await.unwrap();
        let dst = SocksAddr::from_socket_addr(backend_addr);
        client_handshake(&mut c3, &dst, CMD_CONNECT, None)
            .await
            .unwrap();
        c3.write_all(b"socks5-ok").await.unwrap();
        c3.shutdown().await.unwrap();
        let mut r3 = Vec::new();
        c3.read_to_end(&mut r3).await.unwrap();
        assert_eq!(&r3, b"socks5-ok");

        // 4. SOCKS4 through MixedListener
        let mut c4 = TcpStream::connect(proxy_addr).await.unwrap();
        socks4::client_handshake(&mut c4, &dst, "tester")
            .await
            .unwrap();
        c4.write_all(b"socks4-ok").await.unwrap();
        c4.shutdown().await.unwrap();
        let mut r4 = Vec::new();
        c4.read_to_end(&mut r4).await.unwrap();
        assert_eq!(&r4, b"socks4-ok");

        // All 4 connections accounted for in Tunnel stats
        let (up, down) = stats.total();
        assert!(up > 0 && down > 0);
    }
}
