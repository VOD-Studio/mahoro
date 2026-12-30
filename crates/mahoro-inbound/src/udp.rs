//! UDP source NAT shared by the daemon's ingress listeners.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use dashmap::{DashMap, mapref::entry::Entry, try_result::TryResult};
use mahoro_common::buffer_pool::{PooledBuffer, UDP_RECEIVE_BUFFER_SIZE};
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_common::notes::UdpDrop;
use mahoro_core::tunnel::{ForwardingGeneration, Tunnel};
use mahoro_core::udp::{UdpPacket, UdpSessionLifetime, UdpWriteBack};
use mahoro_core::udp_dispatch::{SessionInbox, SessionSender, UdpAssociationId, UdpDispatchKey};
use mahoro_net::transparent;
use mahoro_transport::shadowsocks::shadowstream::LegacyCipher;
use mahoro_transport::shadowsocks::{
    Ss2022UdpReply, Ss2022UdpServer, SsCipherKind, encrypt_udp_packet,
};
use mahoro_transport::socks5::{self, SocksAddr};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::socks::socks_addr_to_metadata;
use crate::trojan::set_target;
use crate::tunnel::TunnelRoute;

#[derive(Clone)]
pub(crate) enum UdpReplyFormat {
    Raw,
    Socks5,
    ShadowsocksAead {
        cipher: SsCipherKind,
        key: Arc<[u8]>,
        pin_reply: bool,
    },
    ShadowsocksPlain {
        pin_reply: bool,
    },
    ShadowsocksStream(Arc<LegacyCipher>),
    Shadowsocks2022(Arc<Ss2022UdpReply>),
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
type FramedResponse = (SocketAddr, Vec<u8>);

// The route only waits for space in the reply queue. Bound the actual carrier
// write too: it can stall even if a single reply never fills the queue. Never
// resume a partially written frame or time out a carrier waiting for input.
macro_rules! framed_replies {
    (|$source:pat_param, $payload:pat_param| $write:expr) => {{
        use mahoro_core::udp::{UDP_QUEUE_CAPACITY, write_reply};
        let (replies, mut received) =
            tokio::sync::mpsc::channel::<(std::net::SocketAddr, Vec<u8>)>(UDP_QUEUE_CAPACITY);
        let writer = async move {
            let timer = tokio::time::sleep(std::time::Duration::ZERO);
            tokio::pin!(timer);
            while let Some(($source, $payload)) = received.recv().await {
                write_reply(std::pin::pin!(async { $write }), timer.as_mut()).await?;
            }
            Ok::<_, std::io::Error>(())
        };
        (replies, writer)
    }};
}

pub(crate) use framed_replies;

struct ReplySender {
    socket: RwLock<Option<Arc<UdpSocket>>>,
    blocked: mpsc::Sender<UdpResponse>,
}

struct BoundSocket {
    socket: Arc<UdpSocket>,
    replies: Arc<ReplySender>,
}

impl BoundSocket {
    fn new(socket: UdpSocket) -> (Self, mpsc::Receiver<UdpResponse>) {
        let (blocked, outgoing) = mpsc::channel(128);
        let socket = Arc::new(socket);
        let replies = Arc::new(ReplySender {
            socket: RwLock::new(Some(socket.clone())),
            blocked,
        });
        (Self { socket, replies }, outgoing)
    }
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        // A session can outlive its listener. Revoke the socket and finish any
        // synchronous sends before a replacement listener rebinds this port.
        self.replies.socket.write().expect("UDP listener").take();
    }
}

impl ReplySender {
    async fn send(&self, peer: SocketAddr, payload: Vec<u8>) -> io::Result<()> {
        {
            let socket = self.socket.read().expect("UDP listener");
            let socket = socket.as_ref().ok_or(io::ErrorKind::NotConnected)?;
            match socket.try_send_to(&payload, peer) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result.map(|_| ()),
            }
        }

        // Only the listener waits for writable readiness. A blocked session
        // must neither keep the port bound nor send after cancellation.
        let (result, sent) = oneshot::channel();
        self.blocked
            .send((peer, payload, result))
            .await
            .map_err(io::Error::other)?;
        sent.await.map_err(io::Error::other)?
    }
}

async fn recv_datagram(
    socket: &UdpSocket,
    buffer: &mut [u8],
    outgoing: &mut mpsc::Receiver<UdpResponse>,
) -> io::Result<(usize, SocketAddr)> {
    loop {
        // Drain a readable socket without polling the reply channel for every packet.
        // Yield before reading so a packet cannot straddle a forwarding pause.
        if outgoing.is_empty() {
            tokio::task::coop::consume_budget().await;
            match socket.try_recv_from(buffer) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                packet => return packet,
            }
        }
        tokio::select! {
            packet = socket.recv_from(buffer) => return packet,
            Some((peer, payload, mut result)) = outgoing.recv() => {
                tokio::select! {
                    biased;
                    _ = result.closed() => {}
                    sent = socket.send_to(&payload, peer) => {
                        let _ = result.send(sent.map(|_| ()));
                    }
                }
            }
        }
    }
}

struct PacketSender {
    sender: Arc<SessionSender<UdpPacket<Reply>>>,
    generation: ForwardingGeneration,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct SessionKey {
    #[cfg(feature = "embed")]
    owner: Option<UdpAssociationId>,
    dispatch: UdpDispatchKey,
}

// 转发任务可能在首次轮询前就被取消，队列的释放不能依赖正常返回。
struct SessionQueue {
    key: SessionKey,
    sessions: std::sync::Weak<DashMap<SessionKey, PacketSender>>,
    packets: SessionInbox<UdpPacket<Reply>>,
}

impl Drop for SessionQueue {
    fn drop(&mut self) {
        self.packets.close();
        if let Some(sessions) = self.sessions.upgrade() {
            sessions.remove_if(&self.key, |_, entry| entry.sender.is_closed());
        }
    }
}

struct Incoming<'a> {
    inbound_type: InboundType,
    target: SocksAddr,
    payload: Cow<'a, [u8]>,
    reply: Reply,
}

#[derive(Clone)]
enum Reply {
    Listener {
        peer: SocketAddr,
        sender: Arc<ReplySender>,
        format: UdpReplyFormat,
    },
    Roaming(Arc<RoamingReply>),
    Framed {
        sender: mpsc::Sender<FramedResponse>,
        can_reply: bool,
    },
    Transparent,
    /// Answers go back into a TUN interface from the address they came from.
    Tun(TunSocket),
}

struct RoamingReply {
    route_id: UdpAssociationId,
    source: SocketAddr,
    local: SocketAddr,
    peer: Mutex<SocketAddr>,
    sender: Arc<ReplySender>,
    codec: Arc<Ss2022UdpReply>,
}

#[derive(Default)]
struct RoamingReplies {
    entries: HashMap<u64, (Instant, Arc<RoamingReply>)>,
}

impl RoamingReplies {
    fn expire_idle(&mut self) {
        let now = Instant::now();
        self.entries
            .retain(|_, (seen, _)| now.duration_since(*seen) < Ss2022UdpServer::IDLE_TIMEOUT);
        if self.entries.is_empty() {
            self.entries.shrink_to_fit();
        }
    }

    /// Keep reply affinity independently from the outbound tunnel's idle timer.
    fn update(
        &mut self,
        codec: Arc<Ss2022UdpReply>,
        peer: SocketAddr,
        local: SocketAddr,
        sender: &Arc<ReplySender>,
    ) -> Arc<RoamingReply> {
        let now = Instant::now();
        let id = codec.client_session_id();
        if let Some((seen, reply)) = self.entries.get_mut(&id)
            && now.duration_since(*seen) < Ss2022UdpServer::IDLE_TIMEOUT
            && Arc::ptr_eq(&reply.codec, &codec)
        {
            *seen = now;
            *reply.peer.lock().expect("Shadowsocks 2022 reply peer") = peer;
            return reply.clone();
        }
        let reply = Arc::new(RoamingReply {
            route_id: UdpAssociationId::new(),
            source: peer,
            local,
            peer: Mutex::new(peer),
            sender: sender.clone(),
            codec,
        });
        self.entries.insert(id, (now, reply.clone()));
        reply
    }
}

/// Reuses the chosen outbound across UDP listeners receiving the same ingress session.
#[derive(Clone, Default)]
pub struct UdpSessions {
    senders: Arc<DashMap<SessionKey, PacketSender>>,
    #[cfg(not(feature = "embed"))]
    roaming: Arc<Mutex<RoamingReplies>>,
}

impl UdpSessions {
    pub(crate) async fn serve_datagrams(
        self,
        socket: UdpSocket,
        format: UdpReplyFormat,
        inbound: impl for<'a> Fn(SocketAddr, &'a [u8]) -> Option<UdpIngress<'a>>,
    ) -> io::Result<()> {
        self.serve_decoded_datagrams(socket, None, |peer, data| {
            Some((inbound(peer, data)?, format.clone()))
        })
        .await
    }

    pub(crate) async fn serve_decoded_datagrams(
        &self,
        socket: UdpSocket,
        ss2022: Option<&Ss2022UdpServer>,
        inbound: impl for<'a> Fn(SocketAddr, &'a mut [u8]) -> Option<(UdpIngress<'a>, UdpReplyFormat)>,
    ) -> io::Result<()> {
        let local = socket.local_addr()?;
        // Winsock reports an error for truncation, which the reference packet loop drops.
        let socket_capacity = if cfg!(windows) {
            u16::MAX as usize
        } else {
            UDP_RECEIVE_BUFFER_SIZE
        };
        let mut buffer = PooledBuffer::new(socket_capacity);
        let (bound, mut outgoing) = BoundSocket::new(socket);
        #[cfg(feature = "embed")]
        let roaming = &Mutex::new(RoamingReplies::default());
        #[cfg(not(feature = "embed"))]
        let roaming = self.roaming.as_ref();

        let receive = async move {
            loop {
                let (size, peer) =
                    match recv_datagram(&bound.socket, &mut buffer, &mut outgoing).await {
                        Ok(received) => received,
                        // Windows reports ICMP port-unreachable on a previous send_to as WSAECONNRESET.
                        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
                        Err(error) => return Err(error),
                    };
                if size > UDP_RECEIVE_BUFFER_SIZE {
                    continue;
                }
                if let Some((ingress, format)) = inbound(peer, &mut buffer[..size]) {
                    if !ingress.tunnel.allows_inbound(ingress.inbound_type) {
                        UdpDrop::AdmissionRejected.record(ingress.tunnel.notes());
                        continue;
                    }
                    let reply = match format {
                        UdpReplyFormat::Shadowsocks2022(codec) => {
                            let mut routes = roaming.lock().expect("Shadowsocks 2022 reply routes");
                            Reply::Roaming(routes.update(codec, peer, local, &bound.replies))
                        }
                        format => Reply::Listener {
                            peer,
                            sender: bound.replies.clone(),
                            format,
                        },
                    };
                    self.forward(peer, Some(local), ingress, reply, 0);
                }
            }
        };
        crate::listener::serve(async move {
            let Some(server) = ss2022 else {
                return receive.await;
            };
            // Never cancel a pending reply write for maintenance. The timer
            // belongs to the listener and cannot outlive its socket.
            tokio::pin!(receive);
            loop {
                tokio::select! {
                    result = &mut receive => return result,
                    () = tokio::time::sleep(Duration::from_secs(60)) => {
                        server.expire_idle_sessions();
                        roaming
                            .lock()
                            .expect("Shadowsocks 2022 reply routes")
                            .expire_idle();
                    }
                }
            }
        })
        .await
    }

    pub(crate) async fn serve_transparent(
        self,
        socket: UdpSocket,
        route: TunnelRoute,
        current_tunnel: impl Fn() -> Arc<Tunnel>,
    ) -> io::Result<()> {
        let local = socket.local_addr()?;
        let mut buffer = PooledBuffer::new(UDP_RECEIVE_BUFFER_SIZE);
        let mut control = PooledBuffer::new(1024);
        crate::listener::serve(async move {
            loop {
                if let Some(packet) =
                    transparent::recv_udp(&socket, &mut buffer, &mut control).await?
                {
                    self.forward(
                        packet.peer,
                        Some(local),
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
        })
        .await
    }

    /// Routes a datagram the host sent through a TUN interface. Answers go back into the
    /// interface from where they came.
    pub(crate) fn forward_tun(
        &self,
        peer: SocketAddr,
        ingress: UdpIngress<'_>,
        socket: mahoro_tun::device::UdpSocket,
    ) {
        self.forward(peer, None, ingress, Reply::Tun(TunSocket(socket)), 0);
    }

    fn forward(
        &self,
        peer: SocketAddr,
        local: Option<SocketAddr>,
        ingress: UdpIngress<'_>,
        reply: Reply,
        dscp: u8,
    ) {
        let (peer, local) = match &reply {
            Reply::Roaming(route) => (route.source, Some(route.local)),
            _ => (peer, local),
        };
        let source = match peer.ip().to_canonical() {
            IpAddr::V4(ip) => SocketAddr::new(ip.into(), peer.port()),
            IpAddr::V6(_) => peer,
        };
        let key = match &reply {
            Reply::Roaming(route) => UdpDispatchKey::Association(route.route_id),
            _ => UdpDispatchKey::Source(source),
        };
        self.enqueue(
            key,
            &ingress.tunnel,
            Incoming {
                inbound_type: ingress.inbound_type,
                target: ingress.target,
                payload: ingress.payload,
                reply,
            },
            UdpSessionLifetime::Ingress,
            move |target| {
                let mut metadata = socks_addr_to_metadata(
                    target,
                    ingress.inbound_type,
                    source,
                    local.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0))),
                    &ingress.name,
                    ingress.user,
                );
                if local.is_none() {
                    // A TUN datagram has no listener address.
                    metadata.in_ip = None;
                    metadata.in_port = 0;
                }
                metadata.network = Network::Udp;
                metadata.raw_src_addr = Some(source);
                metadata.raw_dst_addr = target.to_socket_addr().map(crate::canonical_socket_addr);
                metadata.dscp = dscp;
                metadata.special_proxy = ingress.proxy;
                metadata.special_rules = ingress.rule;
                metadata
            },
        );
    }

    fn enqueue(
        &self,
        key: UdpDispatchKey,
        tunnel: &Arc<Tunnel>,
        incoming: Incoming<'_>,
        lifetime: UdpSessionLifetime,
        metadata: impl FnOnce(&SocksAddr) -> Metadata + Send + 'static,
    ) {
        let Some(permit) = tunnel.admit_forwarding(incoming.inbound_type) else {
            UdpDrop::AdmissionRejected.record(tunnel.notes());
            return;
        };
        let admitted = tunnel.udp_dispatcher().dispatch_with_handoff(key, |offer| {
            let target = incoming
                .target
                .routing_address()
                .map(SocksAddr::from_socket_addr)
                .unwrap_or(incoming.target);
            // Embedded owners acquire a queue ticket and restore their task
            // scope on the worker. Never bypass those cancellation boundaries.
            if !cfg!(feature = "embed")
                && let Some(offer) = offer
                && let TryResult::Present(existing) = self.senders.try_get(&SessionKey {
                    #[cfg(feature = "embed")]
                    owner: None,
                    dispatch: key,
                })
                && !permit.is_cancelled()
                && !existing.generation.is_cancelled()
                && tunnel.accepts_udp_target(&target)
                && let Some(deliver) = offer.reserve_inbox(&existing.sender)
            {
                deliver(UdpPacket {
                    target,
                    payload: incoming.payload.into_owned(),
                    resolver: tunnel.resolver().clone(),
                    reply: incoming.reply,
                });
                return None;
            }
            let senders = self.senders.clone();
            let tunnel = tunnel.clone();
            let payload = incoming.payload.into_owned();
            Some(crate::listener::queued(move || {
                if permit.is_cancelled() {
                    UdpDrop::AdmissionRejected.record(tunnel.notes());
                    return;
                }
                let packet = UdpPacket {
                    target,
                    payload,
                    resolver: tunnel.resolver().clone(),
                    reply: incoming.reply,
                };
                Self::admit(&senders, key, tunnel, permit, packet, lifetime, metadata);
            }))
        });
        if !admitted {
            UdpDrop::DispatchRejected.record(tunnel.notes());
        }
    }

    fn admit(
        senders: &Arc<DashMap<SessionKey, PacketSender>>,
        key: UdpDispatchKey,
        tunnel: Arc<Tunnel>,
        permit: ForwardingGeneration,
        packet: UdpPacket<Reply>,
        lifetime: UdpSessionLifetime,
        metadata: impl FnOnce(&SocksAddr) -> Metadata,
    ) {
        if !tunnel.accepts_udp_target(&packet.target) {
            UdpDrop::InvalidTarget.record(tunnel.notes());
            return;
        }
        let session_key = SessionKey {
            #[cfg(feature = "embed")]
            owner: crate::listener::owner_id(),
            dispatch: key,
        };
        let entry = senders.entry(session_key);
        // 暂停后立即恢复时，旧队列可能尚未被调度退出。
        let packet = if let Entry::Occupied(existing) = &entry
            && !existing.get().generation.is_cancelled()
        {
            match existing.get().sender.try_send(packet) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    UdpDrop::SessionFull.record(tunnel.notes());
                    return;
                }
                Err(mpsc::error::TrySendError::Closed(packet)) => packet,
            }
        } else {
            packet
        };
        let metadata = metadata(&packet.target);
        let (sender, packets) = SessionInbox::channel();
        let write_back = WriteBack {
            packets: Arc::downgrade(&sender),
            tunnel,
            sockets: Mutex::new(None),
        };
        drop(entry.insert(PacketSender {
            sender,
            generation: permit.clone(),
        }));

        let queue = SessionQueue {
            sessions: Arc::downgrade(senders),
            key: session_key,
            packets,
        };
        queue.spawn(permit, metadata, packet, lifetime, write_back);
    }
}

impl SessionQueue {
    // All ingress formats share one relay task regardless of the metadata builder.
    fn spawn(
        mut self,
        permit: ForwardingGeneration,
        metadata: Metadata,
        packet: UdpPacket<Reply>,
        lifetime: UdpSessionLifetime,
        write_back: WriteBack,
    ) {
        let key = self.key.dispatch;
        crate::listener::spawn(permit, async move {
            // The Shadowsocks NAT session replies through the key and socket
            // selected by its first authenticated packet.
            let pinned_reply = matches!(
                &packet.reply,
                Reply::Listener {
                    format: UdpReplyFormat::ShadowsocksAead {
                        pin_reply: true,
                        ..
                    } | UdpReplyFormat::ShadowsocksPlain { pin_reply: true },
                    ..
                }
            )
            .then(|| packet.reply.clone());
            let _ = write_back
                .tunnel
                .handle_udp_borrowed(
                    metadata,
                    packet,
                    &mut self.packets,
                    lifetime,
                    |_| {},
                    |reply, origin, payload| {
                        write_back.send(pinned_reply.clone().unwrap_or(reply), key, origin, payload)
                    },
                )
                .await;
        });
    }
}

pub(crate) struct FramedIngress {
    sessions: UdpSessions,
    key: UdpDispatchKey,
    metadata: Arc<Metadata>,
    reply: Reply,
}

impl FramedIngress {
    pub(crate) fn new(
        metadata: Metadata,
        sender: mpsc::Sender<FramedResponse>,
        can_reply: bool,
    ) -> Self {
        let sessions = UdpSessions {
            senders: Arc::new(DashMap::with_shard_amount(2)),
            #[cfg(not(feature = "embed"))]
            roaming: Arc::default(),
        };
        Self::with_key(
            sessions,
            UdpDispatchKey::Association(UdpAssociationId::new()),
            metadata,
            sender,
            can_reply,
        )
    }

    pub(crate) fn with_source(
        sessions: UdpSessions,
        source: SocketAddr,
        metadata: Metadata,
        sender: mpsc::Sender<FramedResponse>,
    ) -> Self {
        Self::with_key(
            sessions,
            UdpDispatchKey::Source(source),
            metadata,
            sender,
            true,
        )
    }

    fn with_key(
        sessions: UdpSessions,
        key: UdpDispatchKey,
        mut metadata: Metadata,
        sender: mpsc::Sender<FramedResponse>,
        can_reply: bool,
    ) -> Self {
        if metadata.inbound_type != InboundType::Snell {
            metadata.raw_src_addr = metadata.raw_src_addr.or_else(|| {
                metadata
                    .src_ip
                    .map(|ip| SocketAddr::new(ip, metadata.src_port))
            });
        }
        Self {
            sessions,
            key,
            metadata: Arc::new(metadata),
            reply: Reply::Framed { sender, can_reply },
        }
    }

    pub(crate) fn forward(&self, tunnel: &Arc<Tunnel>, target: SocksAddr, payload: Vec<u8>) {
        let base = self.metadata.clone();
        self.sessions.enqueue(
            self.key,
            tunnel,
            Incoming {
                inbound_type: base.inbound_type,
                target,
                payload: Cow::Owned(payload),
                reply: self.reply.clone(),
            },
            UdpSessionLifetime::IdleTimeout,
            move |target| {
                let mut metadata = (*base).clone();
                set_target(&mut metadata, target.clone());
                metadata
            },
        );
    }
}

struct WriteBack {
    packets: std::sync::Weak<SessionSender<UdpPacket<Reply>>>,
    tunnel: Arc<Tunnel>,
    sockets: Mutex<Option<TransparentSockets>>,
}

#[derive(Default)]
struct TransparentSockets {
    sockets: HashMap<SocketAddr, Arc<UdpSocket>>,
    stop: CancellationToken,
}

impl Drop for TransparentSockets {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl WriteBack {
    fn frame(reply: &Reply, origin: SocketAddr, payload: Cow<'_, [u8]>) -> io::Result<Vec<u8>> {
        let source = SocksAddr::from_socket_addr(origin);
        match reply {
            Reply::Listener { format, .. } => match format {
                UdpReplyFormat::Raw => Ok(payload.into_owned()),
                UdpReplyFormat::Socks5 => socks5::encode_udp_packet(&source, &payload),
                UdpReplyFormat::ShadowsocksAead { cipher, key, .. } => {
                    encrypt_udp_packet(*cipher, key, &source, &payload)
                }
                UdpReplyFormat::ShadowsocksPlain { .. } => {
                    let mut packet = Vec::with_capacity(19 + payload.len());
                    source.encode(&mut packet)?;
                    packet.extend_from_slice(&payload);
                    Ok(packet)
                }
                UdpReplyFormat::ShadowsocksStream(cipher) => cipher.encrypt_udp(&source, &payload),
                UdpReplyFormat::Shadowsocks2022(_) => unreachable!("roaming UDP reply"),
            },
            Reply::Roaming(route) => route.codec.encrypt(&source, &payload),
            _ => Ok(payload.into_owned()),
        }
    }

    fn send<'a>(
        &'a self,
        reply: Reply,
        key: UdpDispatchKey,
        origin: SocketAddr,
        payload: Cow<'_, [u8]>,
    ) -> impl Future<Output = io::Result<UdpWriteBack>> + use<'a> {
        // Framing must finish before the receive window is reused. A blocked
        // reply keeps only the final wire packet, never a second payload copy.
        let packet = Self::frame(&reply, origin, payload);
        async move {
            let payload = packet?;
            match reply {
                Reply::Listener { peer, sender, .. } => sender.send(peer, payload).await,
                Reply::Roaming(route) => {
                    let peer = *route.peer.lock().expect("Shadowsocks 2022 reply peer");
                    route.sender.send(peer, payload).await
                }
                Reply::Framed { sender, can_reply } => {
                    if !can_reply {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "packetaddr has no outer reply address",
                        ));
                    }
                    sender
                        .send((origin, payload))
                        .await
                        .map_err(io::Error::other)
                }
                Reply::Transparent => {
                    let UdpDispatchKey::Source(peer) = key else {
                        unreachable!("transparent UDP source")
                    };
                    self.reply_socket(peer, origin)?
                        .send(&payload)
                        .await
                        .map(|_| ())
                }
                Reply::Tun(socket) => {
                    let UdpDispatchKey::Source(peer) = key else {
                        unreachable!("TUN UDP source")
                    };
                    return socket.send(origin, peer, payload).await;
                }
            }?;
            Ok(UdpWriteBack::Accepted)
        }
    }

    fn reply_socket(&self, peer: SocketAddr, origin: SocketAddr) -> io::Result<Arc<UdpSocket>> {
        let mut sockets = self.sockets.lock().expect("transparent UDP sockets");
        let state = sockets.get_or_insert_with(TransparentSockets::default);
        if let Some(socket) = state.sockets.get(&origin) {
            return Ok(socket.clone());
        }
        // Grow the route table before opening an FD or spawning its reader.
        state
            .sockets
            .try_reserve(1)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        let socket = Arc::new(transparent::connect_reply(origin, peer)?);
        let reader = socket.clone();
        let packets = self.packets.clone();
        let tunnel = self.tunnel.clone();
        let target = SocksAddr::from_socket_addr(origin);
        // This connected socket can receive subsequent datagrams for the same endpoints.
        // Its reader stays with the NAT session, including after the listener is replaced.
        let stop = state.stop.clone();
        let permit = tunnel
            .admit_forwarding(InboundType::TProxy)
            .ok_or(io::ErrorKind::Interrupted)?;
        crate::listener::spawn(permit, async move {
            loop {
                // Every distinct origin needs a live socket across reloads,
                // but a parked reader must not pin a full datagram window.
                let receive = async {
                    reader.readable().await?;
                    let mut buf = PooledBuffer::new_unzeroed(UDP_RECEIVE_BUFFER_SIZE);
                    let size = reader.try_recv(&mut buf)?;
                    Ok::<_, io::Error>((buf, size))
                };
                let received = tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    received = receive => received,
                };
                let (buf, size) = match received {
                    Ok(packet) => packet,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::ConnectionRefused
                                | io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };
                let Some(sender) = packets.upgrade() else {
                    break;
                };
                if sender.is_closed() {
                    UdpDrop::SessionClosed.record(tunnel.notes());
                    break;
                }
                let Some(permit) = tunnel.admit_forwarding(InboundType::TProxy) else {
                    UdpDrop::AdmissionRejected.record(tunnel.notes());
                    break;
                };
                let admitted =
                    tunnel
                        .udp_dispatcher()
                        .dispatch(UdpDispatchKey::Source(peer), || {
                            let notes = tunnel.notes().cloned();
                            let packet = UdpPacket {
                                target: target.clone(),
                                payload: buf[..size].to_vec(),
                                resolver: tunnel.resolver().clone(),
                                reply: Reply::Transparent,
                            };
                            crate::listener::queued(move || {
                                if permit.is_cancelled() {
                                    UdpDrop::AdmissionRejected.record(notes.as_ref());
                                } else if let Err(error) = sender.try_send(packet) {
                                    match error {
                                        mpsc::error::TrySendError::Full(_) => UdpDrop::SessionFull,
                                        mpsc::error::TrySendError::Closed(_) => {
                                            UdpDrop::SessionClosed
                                        }
                                    }
                                    .record(notes.as_ref());
                                }
                            })
                        });
                if !admitted {
                    UdpDrop::DispatchRejected.record(tunnel.notes());
                }
            }
        });
        state.sockets.insert(origin, socket.clone());
        Ok(socket)
    }
}

/// The socket of a TUN interface's stack that takes every datagram.
#[derive(Clone)]
pub(crate) struct TunSocket(mahoro_tun::device::UdpSocket);

impl TunSocket {
    /// Writes an answer from `origin` to the host's `peer`. An answer from an address of the
    /// other family than the peer's, which no IP packet can carry, is dropped.
    async fn send(
        &self,
        origin: SocketAddr,
        peer: SocketAddr,
        payload: Vec<u8>,
    ) -> io::Result<UdpWriteBack> {
        let origin = match (origin.ip().to_canonical(), peer) {
            (IpAddr::V4(ip), SocketAddr::V6(_)) => {
                SocketAddr::new(ip.to_ipv6_mapped().into(), origin.port())
            }
            (IpAddr::V6(_), SocketAddr::V4(_)) => return Ok(UdpWriteBack::IncompatibleFamily),
            (ip, _) => SocketAddr::new(ip, origin.port()),
        };
        let datagram = mahoro_tun::device::Datagram::new(origin, peer, payload.into());
        self.0.send(&[datagram]).await.map_err(io::Error::from)?;
        Ok(UdpWriteBack::Accepted)
    }
}

#[cfg(test)]
mod notes_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_stalled_frame_releases_the_queue_but_each_write_gets_a_fresh_deadline() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
        use tokio::time::{advance, timeout};

        let (mut writer, mut reader) = duplex(1);
        let (replies, send) = framed_replies!(|_, payload| writer.write_all(&payload).await);
        let address = SocketAddr::from(([127, 0, 0, 1], 1234));
        let mut send = std::pin::pin!(send);
        assert!(timeout(Duration::from_secs(90), &mut send).await.is_err());
        replies.send((address, vec![1, 2])).await.unwrap();
        replies.send((address, vec![3, 4])).await.unwrap();
        assert!(timeout(Duration::from_secs(59), &mut send).await.is_err());
        assert_eq!(reader.read_u8().await.unwrap(), 1);
        assert!(timeout(Duration::from_secs(2), &mut send).await.is_err());
        assert_eq!(reader.read_u8().await.unwrap(), 2);
        advance(Duration::from_secs(59)).await;
        let error = timeout(Duration::from_secs(1), send)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(replies.is_closed());
    }

    #[cfg(feature = "embed")]
    #[tokio::test]
    async fn new_uploads_cannot_pin_a_blocked_udp_reply() {
        use tokio::time::{advance, pause, resume, timeout};

        let tunnel = notes_tests::direct();
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = backend.local_addr().unwrap();
        let packet = |byte| UdpPacket {
            target: SocksAddr::from_socket_addr(remote),
            payload: vec![byte],
            resolver: tunnel.resolver().clone(),
            reply: (),
        };
        let (tx, mut queue) = mpsc::channel(1);
        let blocked = tokio::sync::Notify::new();
        let route = tunnel.handle_udp(
            Metadata {
                network: Network::Udp,
                inbound_type: InboundType::Socks5,
                dst_ip: Some(remote.ip()),
                dst_port: remote.port(),
                ..Metadata::default()
            },
            packet(1),
            &mut queue,
            UdpSessionLifetime::IdleTimeout,
            |_| {},
            |_, _, payload| {
                assert_eq!(payload, [2]);
                blocked.notify_one();
                std::future::pending()
            },
        );
        tokio::pin!(route);
        let peer = async {
            let mut bytes = [0; 1];
            let (_, source) = backend.recv_from(&mut bytes).await.unwrap();
            assert_eq!(bytes, [1]);
            backend.send_to(&[2], source).await.unwrap();
            blocked.notified().await;
            pause();
            advance(Duration::from_secs(55)).await;
            resume();
            tx.send(packet(3)).await.unwrap();
            assert_eq!(backend.recv_from(&mut bytes).await.unwrap().1, source);
            assert_eq!(bytes, [3]);
        };
        tokio::select! {
            result = &mut route => panic!("premature UDP close: {result:?}"),
            result = timeout(Duration::from_secs(65), peer) => result.unwrap(),
        }
        assert!(!tunnel.stats().is_empty());
        pause();
        let error = timeout(Duration::from_secs(6), route)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(tunnel.stats().is_empty());
        let record = notes_tests::details(&tunnel);
        assert_eq!(record["outcome"], "reply-timeout");
        assert_eq!(record["udp"]["writeback_timeouts"], 1);
        assert_eq!(record["udp"]["writeback_errors"], 0);
        assert_eq!(record["udp"]["send_accepted"], 2);
    }

    #[tokio::test]
    async fn idle_cleanup_drops_stale_routes_but_keeps_the_roaming_peer_and_socket() {
        use mahoro_transport::shadowsocks::{Ss2022TcpServer, Ss2022Udp};

        let kind = SsCipherKind::Blake3Aes128Gcm;
        let server = Ss2022TcpServer::new(kind, b"AAAAAAAAAAAAAAAAAAAAAA==", std::iter::empty())
            .unwrap()
            .udp_server();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = socket.local_addr().unwrap();
        let (bound, _outgoing) = BoundSocket::new(socket);
        let peer = SocketAddr::from(([127, 0, 0, 1], 1234));
        let moved = SocketAddr::from(([127, 0, 0, 1], 4321));
        let codec = || {
            let client = Ss2022Udp::new(kind, &[0; 16], &[]).unwrap();
            let target = SocksAddr::from_socket_addr(local);
            let packet = client.encrypt(&target, b"hello").unwrap();
            server.decode(&packet).unwrap().reply
        };

        let mut routes = RoamingReplies::default();
        let idle = codec();
        let id = idle.client_session_id();
        let stale = Arc::downgrade(&routes.update(idle, peer, local, &bound.replies));
        let active = codec();
        let live = routes.update(active.clone(), peer, local, &bound.replies);
        routes.entries.get_mut(&id).unwrap().0 -= Ss2022UdpServer::IDLE_TIMEOUT;
        routes.expire_idle();
        assert!(stale.upgrade().is_none());
        let continued = routes.update(active, moved, local, &bound.replies);
        assert!(Arc::ptr_eq(&live, &continued));
        assert_eq!(*live.peer.lock().unwrap(), moved);
        assert!(Arc::ptr_eq(&live.sender, &bound.replies));
    }

    #[tokio::test]
    async fn old_session_cannot_hold_or_send_from_a_rebound_listener() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = socket.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = client.local_addr().unwrap();
        let (bound, _outgoing) = BoundSocket::new(socket);
        let reply = bound.replies.clone();
        tokio::time::timeout(Duration::from_secs(3), async {
            bound.socket.writable().await.unwrap();
            reply.send(peer, vec![1]).await.unwrap();
            let mut buffer = [0; 1];
            assert_eq!(client.recv_from(&mut buffer).await.unwrap(), (1, local));
            assert_eq!(buffer, [1]);

            drop(bound);
            let replacement = UdpSocket::bind(local).await.unwrap();
            assert_eq!(
                reply.send(peer, vec![2]).await.unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
            replacement.send_to(&[3], peer).await.unwrap();
            assert_eq!(client.recv_from(&mut buffer).await.unwrap(), (1, local));
            assert_eq!(buffer, [3]);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn burst_keeps_empty_datagrams_and_services_replies_without_another_read() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = socket.local_addr().unwrap();
        let peer = client.local_addr().unwrap();
        let (replies, mut outgoing) = mpsc::channel(2);
        let burst: [&[u8]; 3] = [b"first", b"", b"last"];
        for packet in burst {
            client.send_to(packet, local).await.unwrap();
        }
        let listen = async {
            let mut buffer = [0; 16];
            for packet in burst {
                let (size, from) = recv_datagram(&socket, &mut buffer, &mut outgoing)
                    .await
                    .unwrap();
                assert_eq!(from, peer);
                assert_eq!(&buffer[..size], packet);
            }

            let (cancelled, receiver) = oneshot::channel();
            drop(receiver);
            replies.try_send((peer, vec![1], cancelled)).unwrap();
            let (result, sent) = oneshot::channel();
            replies.try_send((peer, vec![2], result)).unwrap();
            let (size, _) = recv_datagram(&socket, &mut buffer, &mut outgoing)
                .await
                .unwrap();
            sent.await.unwrap().unwrap();
            assert_eq!(&buffer[..size], b"ack");
        };
        let acknowledge = async {
            let mut buffer = [0; 16];
            let (size, from) = client.recv_from(&mut buffer).await.unwrap();
            assert_eq!(from, local);
            assert_eq!(&buffer[..size], &[2]);
            client.send_to(b"ack", local).await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(listen, acknowledge);
        })
        .await
        .unwrap();
    }

    #[cfg(feature = "embed")]
    #[tokio::test]
    async fn queued_packet_cannot_restart_a_retired_route() {
        let tunnel = notes_tests::direct();
        let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = SocksAddr::from_socket_addr(backend.local_addr().unwrap());
        let (tx, _rx) = mpsc::channel(1);
        let ingress = FramedIngress::new(
            Metadata {
                network: Network::Udp,
                inbound_type: InboundType::Socks5,
                ..Metadata::default()
            },
            tx,
            true,
        );

        // 单线程运行时尚未轮询分派任务。立即恢复，首包也不能借新代次放行。
        ingress.forward(&tunnel, target.clone(), vec![1]);
        drop(tunnel.suspend_forwarding());
        ingress.forward(&tunnel, target, vec![2]);
        let mut bytes = [0; 1];
        tokio::time::timeout(Duration::from_secs(3), backend.recv(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bytes, [2]);
        let index = serde_json::to_value(tunnel.notes().unwrap().index()).unwrap();
        assert_eq!(index["udp_drops"]["admission_rejected"], 1);

        let pause = tunnel.suspend_forwarding();
        tokio::time::timeout(Duration::from_secs(3), pause.wait())
            .await
            .unwrap();
        assert!(ingress.sessions.senders.is_empty());
        assert!(tunnel.stats().is_empty());
    }
}
