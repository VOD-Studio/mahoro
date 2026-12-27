//! SOCKS4 / SOCKS4a and SOCKS5 inbound listener.
//!
//! Ported from `reference/mihomo/listener/socks/`.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::tunnel::Tunnel;
use mahoro_net::auth::AuthStore;
use mahoro_net::listener::configure_udp_listener_reuse;
use mahoro_transport::socks4;
use mahoro_transport::socks5::{self, SocksAddr};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::ProxyRoute;
pub use crate::udp::UdpSessions as SocksUdpSessions;
use crate::udp::{UdpIngress, UdpReplyFormat};

/// Handles a single accepted SOCKS5 connection.
pub async fn handle_socks5_conn<'a, IO>(
    mut stream: IO,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    route: impl Into<ProxyRoute<'a>>,
    auth: Option<&AuthStore>,
    tunnel: Arc<Tunnel>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (target, cmd, user) = socks5::server_handshake(&mut stream, local_addr, auth).await?;
    if cmd == socks5::CMD_UDP_ASSOCIATE {
        tokio::io::copy(&mut stream, &mut tokio::io::sink()).await?;
        return Ok(());
    }
    let route = route.into();
    let mut meta = socks_addr_to_metadata(
        &target,
        InboundType::Socks5,
        peer_addr,
        local_addr,
        route.name,
        user.unwrap_or_default(),
    );
    meta.special_proxy = route.proxy.to_owned();
    meta.special_rules = route.rule.to_owned();
    let mut slot = Some(stream);
    if let Some(tcp) = (&mut slot as &mut dyn std::any::Any)
        .downcast_mut::<Option<TcpStream>>()
        .and_then(Option::take)
    {
        tunnel.handle_tcp_stream(tcp, meta).await
    } else {
        tunnel
            .handle_tcp(slot.expect("stream still present"), meta)
            .await
    }
}

/// Handles a single accepted SOCKS4 / SOCKS4a connection.
pub async fn handle_socks4_conn<'a, IO>(
    mut stream: IO,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    route: impl Into<ProxyRoute<'a>>,
    auth: Option<&AuthStore>,
    tunnel: Arc<Tunnel>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (target, user) = socks4::server_handshake(&mut stream, auth).await?;
    let route = route.into();
    let mut meta = socks_addr_to_metadata(
        &target,
        InboundType::Socks4,
        peer_addr,
        local_addr,
        route.name,
        user,
    );
    meta.special_proxy = route.proxy.to_owned();
    meta.special_rules = route.rule.to_owned();
    let mut slot = Some(stream);
    if let Some(tcp) = (&mut slot as &mut dyn std::any::Any)
        .downcast_mut::<Option<TcpStream>>()
        .and_then(Option::take)
    {
        tunnel.handle_tcp_stream(tcp, meta).await
    } else {
        tunnel
            .handle_tcp(slot.expect("stream still present"), meta)
            .await
    }
}

pub(crate) fn socks_addr_to_metadata(
    target: &SocksAddr,
    inbound_type: InboundType,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    inbound_name: &str,
    user: String,
) -> Metadata {
    let dst_ip = target.routing_address().map(|addr| addr.ip());
    let dst_port = target.port();
    let host = match target {
        SocksAddr::Domain(host, _) if dst_ip.is_none() => host.trim_end_matches('.').to_owned(),
        _ => String::new(),
    };
    let sing_inbound = matches!(
        inbound_type,
        InboundType::Vmess
            | InboundType::Vless
            | InboundType::AnyTls
            | InboundType::Hysteria2
            | InboundType::TrustTunnel
            | InboundType::Naive
    );
    Metadata {
        network: Network::Tcp,
        inbound_type,
        src_ip: Some(peer_addr.ip().to_canonical()),
        src_port: peer_addr.port(),
        dst_ip,
        dst_port,
        host,
        in_name: inbound_name.to_string(),
        in_ip: Some(local_addr.ip().to_canonical()),
        in_port: local_addr.port(),
        in_user: user,
        raw_src_addr: sing_inbound.then(|| crate::canonical_socket_addr(peer_addr)),
        raw_dst_addr: dst_ip
            .filter(|_| sing_inbound)
            .map(|ip| SocketAddr::new(ip, dst_port)),
        ..Default::default()
    }
}

impl ProxyRoute<'_> {
    pub(crate) fn metadata(
        self,
        target: &SocksAddr,
        inbound: InboundType,
        peer: SocketAddr,
        local: SocketAddr,
        user: String,
    ) -> Metadata {
        let mut metadata = socks_addr_to_metadata(target, inbound, peer, local, self.name, user);
        metadata.special_proxy = self.proxy.to_owned();
        metadata.special_rules = self.rule.to_owned();
        metadata
    }
}

impl SocksUdpSessions {
    pub async fn serve(
        self,
        socket: UdpSocket,
        inbound: impl Fn(SocketAddr) -> Option<(String, Arc<Tunnel>)>,
    ) -> io::Result<()> {
        self.serve_routed(socket, inbound, "", "").await
    }

    pub async fn serve_named(
        self,
        socket: UdpSocket,
        route: ProxyRoute<'_>,
        tunnel: impl Fn() -> Arc<Tunnel>,
    ) -> io::Result<()> {
        self.serve_routed(
            socket,
            |_| Some((route.name.to_owned(), tunnel())),
            route.rule,
            route.proxy,
        )
        .await
    }

    pub(crate) async fn serve_routed(
        self,
        socket: UdpSocket,
        inbound: impl Fn(SocketAddr) -> Option<(String, Arc<Tunnel>)>,
        rule: &str,
        proxy: &str,
    ) -> io::Result<()> {
        if let Err(error) = configure_udp_listener_reuse(&socket) {
            eprintln!("Failed to Reuse UDP Address: {error}");
        }
        self.serve_datagrams(socket, UdpReplyFormat::Socks5, |peer, data| {
            let (name, tunnel) = inbound(peer)?;
            let (target, payload) = socks5::decode_udp_packet(data).ok()?;
            Some(UdpIngress {
                target,
                payload: payload.into(),
                inbound_type: InboundType::Socks5,
                name,
                user: String::new(),
                proxy: proxy.to_owned(),
                rule: rule.to_owned(),
                tunnel,
            })
        })
        .await
    }
}

/// Serves a standalone SOCKS5 UDP listener.
pub async fn serve_socks_udp(
    socket: UdpSocket,
    inbound: impl Fn(SocketAddr) -> Option<(String, Arc<Tunnel>)>,
) -> io::Result<()> {
    SocksUdpSessions::default().serve(socket, inbound).await
}

/// Standalone SOCKS4/5 proxy listener (`socks-port:`).
pub struct SocksListener {
    listener: TcpListener,
    udp: UdpSocket,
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

    /// 启动监听，返回可等待关闭的句柄。
    #[cfg(feature = "embed")]
    pub fn start(self) -> crate::ListenerHandle {
        crate::ListenerHandle::start(self.serve())
    }

    /// Runs the accept loop, auto-detecting SOCKS4 (`0x04`) vs SOCKS5 (`0x05`) on the first byte.
    pub async fn serve(self) -> io::Result<()> {
        let tcp = async {
            loop {
                let (stream, peer) = match self.listener.accept().await {
                    Ok(connection) => connection,
                    Err(error) => return Err::<(), _>(error),
                };
                let tunnel = Arc::clone(&self.tunnel);
                let auth = self.auth.clone();
                let local_addr = self.local_addr;
                let name = self.name.clone();
                crate::listener::spawn_connection(&self.tunnel, InboundType::Socks5, async move {
                    let _ =
                        handle_socks_conn(stream, peer, local_addr, &name, auth.as_deref(), tunnel)
                            .await;
                });
            }
        };
        let udp = serve_socks_udp(self.udp, |_| Some((self.name.clone(), self.tunnel.clone())));
        crate::listener::serve(async { tokio::try_join!(tcp, udp).map(|_| ()) }).await
    }
}

/// Handles a single SOCKS-port connection from an already bound listener.
pub async fn handle_socks_conn(
    stream: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    name: &str,
    auth: Option<&AuthStore>,
    tunnel: Arc<Tunnel>,
) -> io::Result<()> {
    handle_socks_tcp_route(stream, peer, local, name.into(), auth, tunnel).await
}

/// Handles SOCKS on a plain TCP stream with the named listener's routing overrides.
pub async fn handle_socks_tcp_route(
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
        _ => Ok(()),
    }
}

/// Handles SOCKS on a stream with the named listener's routing overrides.
pub async fn handle_socks_route<IO>(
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
    let mut stream = BufReader::new(stream);
    match stream.fill_buf().await?.first().copied() {
        Some(socks4::VERSION) => {
            let stream: Box<dyn mahoro_transport::sing_mux::MuxStream> = Box::new(stream);
            handle_socks4_conn(stream, peer, local, route, auth, tunnel).await
        }
        Some(socks5::VERSION) => {
            let stream: Box<dyn mahoro_transport::sing_mux::MuxStream> = Box::new(stream);
            handle_socks5_conn(stream, peer, local, route, auth, tunnel).await
        }
        _ => Ok(()),
    }
}
