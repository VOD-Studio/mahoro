//! UDP source NAT shared by the daemon's ingress listeners.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use mahoro_common::metadata::{InboundType, Network};
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::{UDP_QUEUE_CAPACITY, UdpPacket, UdpSessionLifetime};
use mahoro_net::transparent;
use mahoro_transport::shadowsocks::{SsCipherKind, encrypt_udp_packet};
use mahoro_transport::socks5::{self, SocksAddr};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use crate::socks::socks_addr_to_metadata;
use crate::tunnel::TunnelRoute;

#[derive(Clone)]
pub(crate) enum UdpReplyFormat {
    Raw,
    Socks5,
    Shadowsocks(Option<(SsCipherKind, Arc<[u8]>)>),
}

pub(crate) struct UdpIngress<'a> {
    pub target: SocksAddr,
    pub payload: Cow<'a, [u8]>,
    pub inbound_type: InboundType,
    pub name: String,
    pub user: String,
    pub proxy: String,
    pub rule: String,
    pub tunnel: Arc<Tunnel>,
}

type UdpResponse = (SocketAddr, Vec<u8>, oneshot::Sender<io::Result<()>>);
type PacketSender = mpsc::Sender<UdpPacket<Reply>>;

#[derive(Clone)]
enum Reply {
    Listener {
        peer: SocketAddr,
        sender: mpsc::Sender<UdpResponse>,
        format: UdpReplyFormat,
    },
    Transparent,
}

/// Reuses the chosen outbound by client source address, even across UDP listeners.
#[derive(Clone, Default)]
pub struct UdpSessions {
    senders: Arc<Mutex<HashMap<SocketAddr, PacketSender>>>,
}

impl UdpSessions {
    pub(crate) async fn serve_datagrams(
        self,
        socket: UdpSocket,
        format: UdpReplyFormat,
        inbound: impl for<'a> Fn(SocketAddr, &'a [u8]) -> Option<UdpIngress<'a>>,
    ) -> io::Result<()> {
        self.serve_decoded_datagrams(socket, |peer, data| {
            Some((inbound(peer, data)?, format.clone()))
        })
        .await
    }

    pub(crate) async fn serve_decoded_datagrams(
        self,
        socket: UdpSocket,
        inbound: impl for<'a> Fn(SocketAddr, &'a [u8]) -> Option<(UdpIngress<'a>, UdpReplyFormat)>,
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
            if let Some((ingress, format)) = inbound(peer, &buffer[..size]) {
                self.forward(
                    peer,
                    local,
                    ingress,
                    Reply::Listener {
                        peer,
                        sender: replies.clone(),
                        format,
                    },
                    0,
                );
            }
        }
    }

    pub(crate) async fn serve_transparent(
        self,
        socket: UdpSocket,
        route: TunnelRoute,
        current_tunnel: impl Fn() -> Arc<Tunnel>,
    ) -> io::Result<()> {
        let local = socket.local_addr()?;
        let mut buffer = vec![0; u16::MAX as usize];
        let mut control = vec![0; 1024];
        loop {
            if let Some(packet) = transparent::recv_udp(&socket, &mut buffer, &mut control).await? {
                self.forward(
                    packet.peer,
                    local,
                    UdpIngress {
                        target: SocksAddr::from_socket_addr(packet.target),
                        payload: Cow::Borrowed(&buffer[..packet.size]),
                        inbound_type: InboundType::TProxy,
                        name: route.name.clone().unwrap_or_default(),
                        user: String::new(),
                        proxy: route.proxy.clone(),
                        rule: route.rule.clone(),
                        tunnel: current_tunnel(),
                    },
                    Reply::Transparent,
                    packet.dscp,
                );
            }
        }
    }

    fn forward(
        &self,
        peer: SocketAddr,
        local: SocketAddr,
        ingress: UdpIngress<'_>,
        reply: Reply,
        dscp: u8,
    ) {
        if !ingress.tunnel.accepts_udp_target(&ingress.target) {
            return;
        }
        let source = match peer.ip().to_canonical() {
            IpAddr::V4(ip) => SocketAddr::new(ip.into(), peer.port()),
            IpAddr::V6(_) => peer,
        };
        let packet = UdpPacket {
            target: ingress.target,
            payload: ingress.payload.into_owned(),
            resolver: ingress.tunnel.resolver().clone(),
            reply,
        };
        let mut senders = self.senders.lock().expect("UDP sessions");
        let packet = if let Some(sender) = senders.get(&source) {
            match sender.try_send(packet) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => return,
                Err(mpsc::error::TrySendError::Closed(packet)) => packet,
            }
        } else {
            packet
        };
        let mut metadata = socks_addr_to_metadata(
            &packet.target,
            ingress.inbound_type,
            source,
            local,
            &ingress.name,
            ingress.user,
        );
        metadata.network = Network::Udp;
        metadata.dscp = dscp;
        metadata.special_proxy = ingress.proxy;
        metadata.special_rules = ingress.rule;
        let (sender, packets) = mpsc::channel(UDP_QUEUE_CAPACITY);
        let write_back = WriteBack {
            peer: source,
            packets: sender.downgrade(),
            tunnel: ingress.tunnel.clone(),
            sockets: Mutex::new(TransparentSockets::default()),
        };
        senders.insert(source, sender);
        drop(senders);

        let sessions = Arc::downgrade(&self.senders);
        tokio::spawn(async move {
            // The Shadowsocks NAT session replies through the key and socket
            // selected by its first authenticated packet.
            let pinned_reply = matches!(
                &packet.reply,
                Reply::Listener {
                    format: UdpReplyFormat::Shadowsocks(_),
                    ..
                }
            )
            .then(|| packet.reply.clone());
            let _ = ingress
                .tunnel
                .handle_udp(
                    metadata,
                    packet,
                    packets,
                    UdpSessionLifetime::Ingress,
                    |reply, origin, payload| {
                        write_back.send(pinned_reply.clone().unwrap_or(reply), origin, payload)
                    },
                )
                .await;
            if let Some(sessions) = sessions.upgrade() {
                let mut senders = sessions.lock().expect("UDP sessions");
                if senders.get(&source).is_some_and(mpsc::Sender::is_closed) {
                    senders.remove(&source);
                }
            }
        });
    }
}

struct WriteBack {
    peer: SocketAddr,
    packets: mpsc::WeakSender<UdpPacket<Reply>>,
    tunnel: Arc<Tunnel>,
    sockets: Mutex<TransparentSockets>,
}

#[derive(Default)]
struct TransparentSockets {
    sockets: HashMap<SocketAddr, Arc<UdpSocket>>,
    readers: JoinSet<()>,
}

impl WriteBack {
    async fn send(&self, reply: Reply, origin: SocketAddr, payload: Vec<u8>) -> io::Result<()> {
        match reply {
            Reply::Listener {
                peer,
                sender,
                format,
            } => {
                let payload = match format {
                    UdpReplyFormat::Raw => payload,
                    UdpReplyFormat::Socks5 => {
                        socks5::encode_udp_packet(&SocksAddr::from_socket_addr(origin), &payload)?
                    }
                    UdpReplyFormat::Shadowsocks(Some((cipher, key))) => encrypt_udp_packet(
                        cipher,
                        &key,
                        &SocksAddr::from_socket_addr(origin),
                        &payload,
                    )?,
                    UdpReplyFormat::Shadowsocks(None) => {
                        let mut packet = SocksAddr::from_socket_addr(origin).to_bytes()?;
                        packet.extend_from_slice(&payload);
                        packet
                    }
                };
                let (result, sent) = oneshot::channel();
                sender
                    .send((peer, payload, result))
                    .await
                    .map_err(io::Error::other)?;
                sent.await.map_err(io::Error::other)?
            }
            Reply::Transparent => self.reply_socket(origin)?.send(&payload).await.map(|_| ()),
        }
    }

    fn reply_socket(&self, origin: SocketAddr) -> io::Result<Arc<UdpSocket>> {
        let mut state = self.sockets.lock().expect("transparent UDP sockets");
        if let Some(socket) = state.sockets.get(&origin) {
            return Ok(socket.clone());
        }
        let socket = Arc::new(transparent::connect_reply(origin, self.peer)?);
        let reader = socket.clone();
        let packets = self.packets.clone();
        let tunnel = self.tunnel.clone();
        let target = SocksAddr::from_socket_addr(origin);
        // This connected socket can receive subsequent datagrams for the same endpoints.
        // Its reader stays with the NAT session, including after the listener is replaced.
        state.readers.spawn(async move {
            let mut buf = vec![0; u16::MAX as usize];
            loop {
                let size = match reader.recv(&mut buf).await {
                    Ok(size) => size,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionRefused | io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };
                let Some(sender) = packets.upgrade() else {
                    break;
                };
                let packet = UdpPacket {
                    target: target.clone(),
                    payload: buf[..size].to_vec(),
                    resolver: tunnel.resolver().clone(),
                    reply: Reply::Transparent,
                };
                if matches!(
                    sender.try_send(packet),
                    Err(mpsc::error::TrySendError::Closed(_))
                ) {
                    break;
                }
            }
        });
        state.sockets.insert(origin, socket.clone());
        Ok(socket)
    }
}
