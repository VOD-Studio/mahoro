//! Native UDP (obfuscated QUIC) transport for Sudoku v2 (`tsudoku`).

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::Bytes;
use mahoro_net::datagram_queue::{DatagramQueue, wildcard_addr};
use mahoro_tls::quic::{tsudoku_client_config, tsudoku_server_config};
use quinn_jls::congestion::ControllerSwitch;
use quinn_jls::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_jls::udp::{RecvMeta, Transmit};
use quinn_jls::{
    AsyncUdpSocket, ClientConfig, Connection, Endpoint, EndpointConfig, RecvStream, SendStream,
    ServerConfig, TokioRuntime, TransportConfig, UdpSender, VarInt,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio_util::sync::PollSender;

use crate::shadowquic::CongestionOptions;
use crate::socks5::SocksAddr;

use super::mux::{KIND_DATAGRAM, KIND_STREAM, MAX_DATAGRAM};
use super::session::{self, PacketHelloFinish, Packets, Uid};

const QUIC_IDLE: Duration = Duration::from_secs(30);
const QUIC_PACKET: u16 = 1452;
const PEER_IDLE: Duration = Duration::from_secs(60);
const DGRAM_QUEUE: usize = 64 << 10;
const KEEP_MIN: Duration = Duration::from_secs(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const ALPN: &str = "tsudoku";
const UDP_RECV_BUF: usize = 65_536;

fn normalize_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

fn base_transport_config() -> (TransportConfig, ControllerSwitch) {
    let mut transport = TransportConfig::default();
    let switch = ControllerSwitch::default();
    transport
        .max_idle_timeout(Some(VarInt::from_u32(QUIC_IDLE.as_millis() as u32).into()))
        .initial_mtu(QUIC_PACKET)
        .mtu_discovery_config(None)
        .max_concurrent_bidi_streams(1024u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(Some(64 * 1024))
        .congestion_controller_switch(switch.clone());
    if let Some(bbr) = CongestionOptions::from_config("bbr", 0, "standard") {
        bbr.select(&switch);
    }
    (transport, switch)
}

fn build_server_config(secret: &[u8; 32]) -> io::Result<ServerConfig> {
    let tls = tsudoku_server_config(secret, ALPN).map_err(io::Error::other)?;
    let crypto = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
    let mut config = ServerConfig::with_crypto(Arc::new(crypto));
    let (transport, _) = base_transport_config();
    config.transport_config(Arc::new(transport));
    Ok(config)
}

fn build_client_config(packets: Arc<Packets>) -> io::Result<ClientConfig> {
    let provider: Arc<dyn Fn() -> Option<[u8; 32]> + Send + Sync> =
        Arc::new(move || packets.secret());
    let tls = tsudoku_client_config(provider, ALPN).map_err(io::Error::other)?;
    let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
    let mut config = ClientConfig::new(Arc::new(crypto));
    let (transport, _) = base_transport_config();
    config.transport_config(Arc::new(transport));
    Ok(config)
}

struct UdpPeer {
    addr: SocketAddr,
    raw_from: SocketAddr,
    packets: Arc<Packets>,
    user: String,
    hello: Vec<u8>,
    reply: Vec<u8>,
    last_seen: Mutex<Instant>,
}

struct UdpServerState {
    udp: UdpSocket,
    hs: Arc<session::Server>,
    users: Arc<HashMap<Uid, String>>,
    peers: RwLock<HashMap<SocketAddr, Arc<UdpPeer>>>,
    swept: Mutex<Instant>,
}

impl UdpServerState {
    fn peer(&self, addr: SocketAddr) -> Option<Arc<UdpPeer>> {
        self.peers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&normalize_addr(addr))
            .cloned()
    }

    fn accept(&self, hello: &[u8], raw_from: SocketAddr, norm: SocketAddr) {
        let Ok((reply, packets, uid)) = self.hs.accept_packet(hello) else {
            return;
        };
        let now = Instant::now();
        let user = self.users.get(&uid).cloned().unwrap_or_default();
        let peer = Arc::new(UdpPeer {
            addr: norm,
            raw_from,
            packets,
            user,
            hello: hello.to_vec(),
            reply: reply.clone(),
            last_seen: Mutex::new(now),
        });
        {
            let mut peers = self
                .peers
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut swept = self
                .swept
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if now.duration_since(*swept) > PEER_IDLE {
                peers.retain(|_, v| {
                    let seen = *v
                        .last_seen
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    now.duration_since(seen) <= PEER_IDLE
                });
                *swept = now;
            }
            peers.insert(norm, peer);
        }
        let _ = self.udp.try_send_to(&reply, raw_from);
    }
}

struct UdpServerSocket {
    state: Arc<UdpServerState>,
    recv_buf: Vec<u8>,
}

impl fmt::Debug for UdpServerSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TsudokuUdpServerSocket")
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for UdpServerSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(UdpServerSender {
            state: self.state.clone(),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(output), Some(slot)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        for _ in 0..32 {
            let mut rb = ReadBuf::new(&mut self.recv_buf);
            let raw_from = ready!(self.state.udp.poll_recv_from(cx, &mut rb))?;
            let n = rb.filled().len();
            let norm = normalize_addr(raw_from);
            let peer = self.state.peer(norm);
            match peer {
                None => {
                    self.state.accept(&self.recv_buf[..n], raw_from, norm);
                }
                Some(peer) if self.recv_buf[..n] == peer.hello[..] => {
                    let _ = self.state.udp.try_send_to(&peer.reply, raw_from);
                }
                Some(peer) => {
                    if let Some(msg) = peer.packets.decode(&mut self.recv_buf[..n])
                        && !msg.is_empty()
                        && msg.len() <= output.len()
                    {
                        *peer
                            .last_seen
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
                        output[..msg.len()].copy_from_slice(&msg);
                        slot.addr = peer.addr;
                        slot.len = msg.len();
                        slot.stride = msg.len();
                        slot.ecn = None;
                        slot.dst_ip = None;
                        return Poll::Ready(Ok(1));
                    }
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.state.udp.local_addr()
    }
}

struct UdpServerSender {
    state: Arc<UdpServerState>,
}

impl fmt::Debug for UdpServerSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TsudokuUdpServerSender")
            .finish_non_exhaustive()
    }
}

impl UdpSender for UdpServerSender {
    fn poll_send(
        self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(peer) = self.state.peer(transmit.destination) {
            let _ = peer.packets.encode(transmit.contents, |pkt| {
                let _ = self.state.udp.try_send_to(pkt, peer.raw_from);
                Ok(())
            });
        }
        Poll::Ready(Ok(()))
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }
}

/// Event yielded by [`serve_udp`] for an accepted native-UDP stream.
pub enum QuicAccepted {
    Tcp {
        stream: QuicStreamConn,
        target: SocksAddr,
        user: String,
    },
    Udp {
        datagrams: QuicDatagrams,
        user: String,
    },
}

/// Runs the native-UDP (obfuscated QUIC) server on `udp`, invoking `on_stream` for
/// every accepted TCP stream or UDP datagram association until `udp` or the endpoint closes.
pub async fn serve_udp<F, Fut>(
    udp: UdpSocket,
    hs: Arc<session::Server>,
    users: Arc<HashMap<Uid, String>>,
    on_stream: F,
) -> io::Result<()>
where
    F: Fn(QuicAccepted) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let state = Arc::new(UdpServerState {
        udp,
        hs,
        users,
        peers: RwLock::new(HashMap::new()),
        swept: Mutex::new(Instant::now()),
    });
    let socket = UdpServerSocket {
        state: state.clone(),
        recv_buf: vec![0u8; UDP_RECV_BUF],
    };
    let dummy_cfg = build_server_config(&[0u8; 32])?;
    let endpoint = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        Some(dummy_cfg),
        Box::new(socket),
        Arc::new(TokioRuntime),
    )?;
    let on_stream = Arc::new(on_stream);

    while let Some(incoming) = endpoint.accept().await {
        let remote = incoming.remote_address();
        let Some(peer) = state.peer(remote) else {
            incoming.refuse();
            continue;
        };
        let Some(secret) = peer.packets.secret() else {
            incoming.refuse();
            continue;
        };
        let Ok(cfg) = build_server_config(&secret) else {
            incoming.refuse();
            continue;
        };
        let Ok(connecting) = incoming.accept_with(Arc::new(cfg)) else {
            continue;
        };
        let user = peer.user.clone();
        let on_stream = on_stream.clone();
        tokio::spawn(async move {
            let Ok(conn) = connecting.await else {
                return;
            };
            while let Ok((send, recv)) = conn.accept_bi().await {
                let user = user.clone();
                let on_stream = on_stream.clone();
                let remote_addr = conn.remote_address();
                tokio::spawn(async move {
                    serve_quic_stream(send, recv, remote_addr, user, on_stream).await;
                });
            }
        });
    }
    Ok(())
}

async fn serve_quic_stream<F, Fut>(
    mut send: SendStream,
    mut recv: RecvStream,
    remote_addr: SocketAddr,
    user: String,
    on_stream: Arc<F>,
) where
    F: Fn(QuicAccepted) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut kind = [0u8; 1];
    if recv.read_exact(&mut kind).await.is_err() {
        let _ = recv.stop(0u32.into());
        let _ = send.reset(0u32.into());
        return;
    }
    match kind[0] {
        KIND_STREAM => match SocksAddr::read_async(&mut recv).await {
            Ok(target) => {
                let stream = QuicStreamConn::new(send, recv, remote_addr, None);
                on_stream(QuicAccepted::Tcp {
                    stream,
                    target,
                    user,
                })
                .await;
            }
            Err(_) => {
                let _ = recv.stop(0u32.into());
                let _ = send.reset(0u32.into());
            }
        },
        KIND_DATAGRAM => {
            let datagrams = QuicDatagrams::new(send, recv, remote_addr, None);
            on_stream(QuicAccepted::Udp { datagrams, user }).await;
        }
        _ => {
            let _ = recv.stop(0u32.into());
            let _ = send.reset(0u32.into());
        }
    }
}

/// A native UDP carrier is bound to a single Sudoku server for its lifetime.
pub enum UdpCarrier {
    Direct(UdpSocket, SocketAddr),
    Routed(DatagramQueue),
}

struct UdpClientState {
    udp: UdpCarrier,
    server: SocketAddr,
    hello: Vec<u8>,
    packets: Arc<Packets>,
    finish: PacketHelloFinish,
    ready: AtomicBool,
}

struct UdpClientSocket {
    state: Arc<UdpClientState>,
    recv_buf: Vec<u8>,
}

impl fmt::Debug for UdpClientSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TsudokuUdpClientSocket")
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for UdpClientSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        let routed = match &self.state.udp {
            UdpCarrier::Direct(..) => None,
            UdpCarrier::Routed(queue) => Some(RoutedSender {
                sender: Mutex::new(PollSender::new(queue.sender())),
                fragments: VecDeque::new(),
                pending: None,
            }),
        };
        Box::pin(UdpClientSender {
            state: self.state.clone(),
            routed,
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(output), Some(slot)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        for _ in 0..32 {
            let mut routed;
            let packet = match &self.state.udp {
                UdpCarrier::Direct(socket, _) => {
                    let mut rb = ReadBuf::new(&mut self.recv_buf);
                    match ready!(socket.poll_recv_from(cx, &mut rb)) {
                        Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => continue,
                        Err(err) => return Poll::Ready(Err(err)),
                        Ok(_) => {}
                    }
                    let n = rb.filled().len();
                    &mut self.recv_buf[..n]
                }
                UdpCarrier::Routed(queue) => {
                    routed = ready!(queue.poll_recv_packet(cx))?;
                    routed.as_mut_slice()
                }
            };
            if !self.state.ready.load(Ordering::Acquire) {
                if self.state.finish.finish(packet).is_ok() {
                    self.state.ready.store(true, Ordering::Release);
                }
                continue;
            }
            if let Some(msg) = self.state.packets.decode(packet)
                && !msg.is_empty()
                && msg.len() <= output.len()
            {
                output[..msg.len()].copy_from_slice(&msg);
                slot.addr = self.state.server;
                slot.len = msg.len();
                slot.stride = msg.len();
                slot.ecn = None;
                slot.dst_ip = None;
                return Poll::Ready(Ok(1));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        match &self.state.udp {
            UdpCarrier::Direct(socket, _) => socket.local_addr(),
            UdpCarrier::Routed(_) => Ok(wildcard_addr(self.state.server)),
        }
    }
}

struct UdpClientSender {
    state: Arc<UdpClientState>,
    routed: Option<RoutedSender>,
}

struct RoutedSender {
    sender: Mutex<PollSender<Vec<u8>>>,
    fragments: VecDeque<Vec<u8>>,
    pending: Option<Vec<u8>>,
}

impl fmt::Debug for UdpClientSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TsudokuUdpClientSender")
            .finish_non_exhaustive()
    }
}

impl UdpSender for UdpClientSender {
    fn poll_send(
        self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let state = &this.state;
        if let UdpCarrier::Direct(socket, _) = &state.udp {
            if !state.ready.load(Ordering::Acquire) {
                let _ = socket.try_send_to(&state.hello, state.server);
            }
            state.packets.encode(transmit.contents, |pkt| {
                let _ = socket.try_send_to(pkt, state.server);
                Ok(())
            })?;
            return Poll::Ready(Ok(()));
        }

        // A single QUIC transmit can require a hello and multiple datagrams.
        // Resume the same encoded fragments after queue backpressure.
        let relay = this.routed.as_mut().expect("routed Sudoku sender");
        if relay.pending.as_deref() != Some(transmit.contents) {
            relay.pending = None;
            relay.fragments.clear();
            if !state.ready.load(Ordering::Acquire) {
                relay.fragments.push_back(state.hello.clone());
            }
            state.packets.encode(transmit.contents, |pkt| {
                relay.fragments.push_back(pkt.to_vec());
                Ok(())
            })?;
        }
        let sender = relay.sender.get_mut().expect("routed Sudoku writer lock");
        while !relay.fragments.is_empty() {
            match sender.poll_reserve(cx) {
                Poll::Pending => {
                    relay
                        .pending
                        .get_or_insert_with(|| transmit.contents.to_vec());
                    return Poll::Pending;
                }
                Poll::Ready(result) => result.map_err(|_| io::ErrorKind::BrokenPipe)?,
            }
            sender
                .send_item(relay.fragments.pop_front().unwrap())
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        relay.pending = None;
        Poll::Ready(Ok(()))
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }
}

// The keepalive holds a Quinn connection clone, so it must not outlive the
// pool and its last open stream, even if the peer never closes the connection.
struct KeepAlive {
    open: Arc<AtomicI32>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for KeepAlive {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Shared client-side QUIC connection over Sudoku v2 native UDP.
pub struct QuicClientConn {
    conn: Connection,
    _endpoint: Endpoint,
    keep_alive: Arc<KeepAlive>,
}

impl QuicClientConn {
    pub async fn dial(hs: &session::Client, udp: UdpCarrier) -> io::Result<Arc<Self>> {
        let (server, recv_buf) = match &udp {
            UdpCarrier::Direct(_, peer) => (*peer, vec![0u8; UDP_RECV_BUF]),
            UdpCarrier::Routed(queue) => (queue.peer(), Vec::new()),
        };
        let server = normalize_addr(server);
        let (hello, packets, finish) = hs.packet_hello()?;
        let client_cfg = build_client_config(packets.clone())?;
        let state = Arc::new(UdpClientState {
            udp,
            server,
            hello,
            packets,
            finish,
            ready: AtomicBool::new(false),
        });
        let socket = UdpClientSocket { state, recv_buf };
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            Box::new(socket),
            Arc::new(TokioRuntime),
        )?;
        endpoint.set_default_client_config(client_cfg);
        let connecting = endpoint.connect(server, ALPN).map_err(io::Error::other)?;
        let conn = tokio::time::timeout(DIAL_TIMEOUT, connecting)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "sudoku: QUIC dial timed out"))?
            .map_err(io::Error::other)?;
        let open = Arc::new(AtomicI32::new(0));
        let keep_conn = conn.clone();
        let keep_open = open.clone();
        let task = tokio::spawn(async move {
            loop {
                let mut r = [0u8; 8];
                let _ = getrandom::fill(&mut r);
                let jitter_ms = u64::from_le_bytes(r) % (KEEP_MIN.as_millis() as u64);
                let delay = KEEP_MIN + Duration::from_millis(jitter_ms);
                tokio::select! {
                    () = tokio::time::sleep(delay) => {}
                    _ = keep_conn.closed() => return,
                }
                if keep_conn.close_reason().is_some() {
                    return;
                }
                if keep_open.load(Ordering::Relaxed) > 0 {
                    let _ = keep_conn.send_datagram(Bytes::new());
                }
            }
        });
        Ok(Arc::new(Self {
            conn,
            _endpoint: endpoint,
            keep_alive: Arc::new(KeepAlive { open, task }),
        }))
    }

    pub fn is_alive(&self) -> bool {
        self.conn.close_reason().is_none()
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"");
    }

    pub async fn open_tcp(&self, socks_addr: &[u8]) -> io::Result<QuicStreamConn> {
        let mut header = Vec::with_capacity(1 + socks_addr.len());
        header.push(KIND_STREAM);
        header.extend_from_slice(socks_addr);
        let (send, recv) = self.open_stream(&header).await?;
        let counter = self.keep_alive.clone();
        counter.open.fetch_add(1, Ordering::Relaxed);
        Ok(QuicStreamConn::new(
            send,
            recv,
            self.conn.remote_address(),
            Some(counter),
        ))
    }

    pub async fn open_udp(&self) -> io::Result<QuicDatagrams> {
        let (send, recv) = self.open_stream(&[KIND_DATAGRAM]).await?;
        let counter = self.keep_alive.clone();
        counter.open.fetch_add(1, Ordering::Relaxed);
        Ok(QuicDatagrams::new(
            send,
            recv,
            self.conn.remote_address(),
            Some(counter),
        ))
    }

    async fn open_stream(&self, header: &[u8]) -> io::Result<(SendStream, RecvStream)> {
        let (mut send, mut recv) = tokio::time::timeout(DIAL_TIMEOUT, self.conn.open_bi())
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "sudoku: QUIC stream open timed out",
                )
            })?
            .map_err(io::Error::other)?;
        if let Err(err) = send.write_all(header).await {
            let _ = recv.stop(0u32.into());
            let _ = send.reset(0u32.into());
            return Err(io::Error::other(err));
        }
        Ok((send, recv))
    }
}

/// TCP connection carried over a native-UDP QUIC bidirectional stream.
pub struct QuicStreamConn {
    send: SendStream,
    recv: RecvStream,
    remote: SocketAddr,
    fin_sent: bool,
    open_counter: Option<Arc<KeepAlive>>,
}

impl QuicStreamConn {
    fn new(
        send: SendStream,
        recv: RecvStream,
        remote: SocketAddr,
        open_counter: Option<Arc<KeepAlive>>,
    ) -> Self {
        Self {
            send,
            recv,
            remote,
            fin_sent: false,
            open_counter,
        }
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.remote
    }
}

impl Drop for QuicStreamConn {
    fn drop(&mut self) {
        let _ = self.recv.stop(0u32.into());
        if !self.fin_sent {
            let _ = self.send.reset(0u32.into());
        }
        if let Some(counter) = self.open_counter.take() {
            counter.open.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl AsyncRead for QuicStreamConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStreamConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.fin_sent = true;
        Pin::new(&mut this.send).poll_shutdown(cx)
    }
}

/// UDP association carried as `u16 BE`-framed messages on a QUIC bidirectional stream.
pub struct QuicDatagrams {
    recv: tokio::sync::Mutex<RecvStream>,
    writer: Arc<QuicDatagramWriter>,
    remote: SocketAddr,
    open_counter: Option<Arc<KeepAlive>>,
}

struct QuicDatagramWriter {
    state: Mutex<DgramWriteState>,
    wake: Notify,
}

struct DgramWriteState {
    queue: Vec<u8>,
    err: Option<String>,
    closed: bool,
}

impl QuicDatagrams {
    fn new(
        mut send: SendStream,
        recv: RecvStream,
        remote: SocketAddr,
        open_counter: Option<Arc<KeepAlive>>,
    ) -> Self {
        let writer = Arc::new(QuicDatagramWriter {
            state: Mutex::new(DgramWriteState {
                queue: Vec::new(),
                err: None,
                closed: false,
            }),
            wake: Notify::new(),
        });
        let w = writer.clone();
        tokio::spawn(async move {
            let mut out = Vec::new();
            loop {
                let notified = w.wake.notified();
                {
                    let mut st = w
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if st.closed {
                        let _ = send.reset(0u32.into());
                        return;
                    }
                    if !st.queue.is_empty() {
                        std::mem::swap(&mut out, &mut st.queue);
                    }
                }
                if !out.is_empty() {
                    if let Err(err) = send.write_all(&out).await {
                        let mut st = w
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        st.err = Some(err.to_string());
                        return;
                    }
                    out.clear();
                    continue;
                }
                notified.await;
            }
        });
        Self {
            recv: tokio::sync::Mutex::new(recv),
            writer,
            remote,
            open_counter,
        }
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.remote
    }

    pub async fn read_datagram(&self) -> io::Result<Vec<u8>> {
        let mut recv = self.recv.lock().await;
        let mut header = [0u8; 2];
        recv.read_exact(&mut header)
            .await
            .map_err(io::Error::other)?;
        let len = usize::from(u16::from_be_bytes(header));
        if len > MAX_DATAGRAM {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sudoku: datagram message too long",
            ));
        }
        let mut msg = vec![0u8; len];
        if len > 0 {
            recv.read_exact(&mut msg).await.map_err(io::Error::other)?;
        }
        Ok(msg)
    }

    pub fn write_datagram(&self, msg: &[u8]) -> io::Result<()> {
        if msg.len() > MAX_DATAGRAM {
            return Ok(());
        }
        let mut st = self
            .writer
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(err) = &st.err {
            return Err(io::Error::other(err.clone()));
        }
        if st.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "sudoku: datagram stream closed",
            ));
        }
        if st.queue.len() < DGRAM_QUEUE {
            st.queue
                .extend_from_slice(&(msg.len() as u16).to_be_bytes());
            st.queue.extend_from_slice(msg);
        }
        drop(st);
        self.writer.wake.notify_one();
        Ok(())
    }

    pub fn close(&mut self) {
        let mut st = self
            .writer
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.closed = true;
        drop(st);
        self.writer.wake.notify_one();
        if let Ok(mut recv) = self.recv.try_lock() {
            let _ = recv.stop(0u32.into());
        }
        if let Some(counter) = self.open_counter.take() {
            counter.open.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl Drop for QuicDatagrams {
    fn drop(&mut self) {
        self.close();
    }
}
