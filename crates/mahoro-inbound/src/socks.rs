//! SOCKS4 / SOCKS4a and SOCKS5 inbound listener.
//!
//! Ported from `reference/mihomo/listener/socks/`.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::UdpPacket;
use mahoro_net::auth::AuthStore;
use mahoro_transport::socks4;
use mahoro_transport::socks5::{self, SocksAddr};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};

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
    if cmd == socks5::CMD_UDP_ASSOCIATE {
        tokio::io::copy(&mut stream, &mut tokio::io::sink()).await?;
        return Ok(());
    }
    let meta = socks_addr_to_metadata(
        &target,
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
        &target,
        InboundType::Socks4,
        peer_addr,
        local_addr,
        inbound_name,
        user,
    );
    tunnel.handle_tcp(stream, meta).await
}

fn socks_addr_to_metadata(
    target: &SocksAddr,
    inbound_type: InboundType,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    inbound_name: &str,
    user: String,
) -> Metadata {
    let (dst_ip, host, dst_port) = match target {
        SocksAddr::Ipv4(ip, port) => (Some((*ip).into()), String::new(), *port),
        SocksAddr::Ipv6(ip, port) => (
            Some(std::net::IpAddr::V6(*ip).to_canonical()),
            String::new(),
            *port,
        ),
        SocksAddr::Domain(host, port) => (None, host.clone(), *port),
    };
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
        ..Default::default()
    }
}

type UdpResponse = (SocketAddr, Vec<u8>, oneshot::Sender<io::Result<()>>);

#[derive(Clone)]
struct SocksUdpReply {
    peer: SocketAddr,
    listener: mpsc::Sender<UdpResponse>,
}

/// The source NAT table shared by a daemon's SOCKS5 UDP listeners.
#[derive(Clone, Default)]
pub struct SocksUdpSessions {
    senders: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<UdpPacket<SocksUdpReply>>>>>,
}

impl SocksUdpSessions {
    pub async fn serve(
        self,
        socket: UdpSocket,
        inbound: impl Fn(SocketAddr) -> Option<(String, Arc<Tunnel>)>,
    ) -> io::Result<()> {
        let local = socket.local_addr()?;
        let mut buffer = vec![0; u16::MAX as usize];
        let (replies, mut outgoing) = mpsc::channel::<UdpResponse>(128);

        loop {
            let (size, peer) = tokio::select! {
                packet = socket.recv_from(&mut buffer) => packet?,
                Some((peer, payload, result)) = outgoing.recv() => {
                    let _ = result.send(socket.send_to(&payload, peer).await.map(|_| ()));
                    continue;
                }
            };
            let Some((name, tunnel)) = inbound(peer) else {
                continue;
            };
            let Ok((target, data)) = socks5::decode_udp_packet(&buffer[..size]) else {
                continue;
            };
            if !tunnel.accepts_udp_target(&target) {
                continue;
            }
            let source = match peer.ip().to_canonical() {
                IpAddr::V4(ip) => SocketAddr::new(ip.into(), peer.port()),
                IpAddr::V6(_) => peer,
            };
            let packet = UdpPacket {
                target,
                payload: data.to_vec(),
                resolver: tunnel.resolver().clone(),
                reply: SocksUdpReply {
                    peer,
                    listener: replies.clone(),
                },
            };
            let mut senders = self.senders.lock().expect("SOCKS UDP sessions");
            let packet = if let Some(sender) = senders.get(&source) {
                match sender.try_send(packet) {
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                    Err(mpsc::error::TrySendError::Closed(packet)) => packet,
                }
            } else {
                packet
            };
            let mut metadata = socks_addr_to_metadata(
                &packet.target,
                InboundType::Socks5,
                source,
                local,
                &name,
                String::new(),
            );
            metadata.network = Network::Udp;
            let (sender, packets) = mpsc::channel(128);
            senders.insert(source, sender);
            drop(senders);

            let sessions = Arc::downgrade(&self.senders);
            tokio::spawn(async move {
                let _ = tunnel
                    .handle_udp(
                        metadata,
                        packet,
                        packets,
                        |reply_to, origin, payload| async move {
                            let reply = socks5::encode_udp_packet(
                                &SocksAddr::from_socket_addr(origin),
                                &payload,
                            )?;
                            let (result, sent) = oneshot::channel();
                            reply_to
                                .listener
                                .send((reply_to.peer, reply, result))
                                .await
                                .map_err(io::Error::other)?;
                            sent.await.map_err(io::Error::other)?
                        },
                    )
                    .await;
                if let Some(sessions) = sessions.upgrade() {
                    let mut senders = sessions.lock().expect("SOCKS UDP sessions");
                    if senders.get(&source).is_some_and(mpsc::Sender::is_closed) {
                        senders.remove(&source);
                    }
                }
            });
        }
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
                tokio::spawn(async move {
                    let _ =
                        handle_socks_conn(stream, peer, local_addr, &name, auth.as_deref(), tunnel)
                            .await;
                });
            }
        };
        let udp = serve_socks_udp(self.udp, |_| Some((self.name.clone(), self.tunnel.clone())));
        tokio::try_join!(tcp, udp).map(|_| ())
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
    let mut first = [0];
    if stream.peek(&mut first).await? == 0 {
        return Ok(());
    }
    match first[0] {
        socks4::VERSION => handle_socks4_conn(stream, peer, local, name, auth, tunnel).await,
        socks5::VERSION => handle_socks5_conn(stream, peer, local, name, auth, tunnel).await,
        _ => Ok(()),
    }
}
