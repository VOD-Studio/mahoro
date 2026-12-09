//! UDP session dispatch and async byte streams for mKCP.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use mahoro_common::structure::StructureDecoder;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, MissedTickBehavior, interval};

use super::session::{Limits, Session};
use super::{COMMAND_TERMINATE, DATA_OVERHEAD, NONCE_SIZE, PacketCodec, Payload, Segment};

const MAX_UDP_PAYLOAD: usize = 65_507;
const DEFAULT_BUFFER: u32 = 2 * 1024 * 1024;
const QUEUE_CAPACITY: usize = 1024;
static NEXT_CONVERSATION: LazyLock<AtomicU16> = LazyLock::new(|| AtomicU16::new(rand::random()));

/// mKCP socket settings. Numeric zero values use the reference defaults.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Config {
    pub mtu: u32,
    pub tti: u32,
    pub uplink_capacity: u32,
    pub downlink_capacity: u32,
    pub congestion: bool,
    pub write_buffer: u32,
    pub read_buffer: u32,
    pub seed: String,
    pub header: String,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Config")
            .field("mtu", &self.mtu)
            .field("tti", &self.tti)
            .field("uplink_capacity", &self.uplink_capacity)
            .field("downlink_capacity", &self.downlink_capacity)
            .field("congestion", &self.congestion)
            .field("write_buffer", &self.write_buffer)
            .field("read_buffer", &self.read_buffer)
            .field("header", &self.header)
            .finish_non_exhaustive()
    }
}

impl Config {
    pub fn decode(fields: &StructureDecoder<'_>) -> Result<Self, String> {
        let number = |key| {
            let value = fields
                .get_u64_opt(key)
                .map_err(|error| error.to_string())?
                .unwrap_or_default();
            u32::try_from(value).map_err(|_| format!("'{key}' exceeds the 32-bit range"))
        };
        let text = |key| {
            fields
                .get_string_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        Ok(Self {
            mtu: number("mtu")?,
            tti: number("tti")?,
            uplink_capacity: number("uplink-capacity")?,
            downlink_capacity: number("downlink-capacity")?,
            congestion: fields
                .get_bool_opt("congestion")
                .map_err(|error| error.to_string())?
                .unwrap_or_default(),
            write_buffer: number("write-buffer")?,
            read_buffer: number("read-buffer")?,
            seed: text("seed")?,
            header: text("header")?,
        })
    }

    pub fn validate(&self) -> io::Result<()> {
        if self.mtu as usize > MAX_UDP_PAYLOAD || self.tti > 1000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid mKCP MTU or TTI",
            ));
        }
        Ok(())
    }

    fn limits(&self, codec: &PacketCodec) -> io::Result<Limits> {
        self.validate()?;
        let mtu = with_default(self.mtu, 1350);
        let tick = with_default(self.tti, 50);
        // The reference sizes segments without accounting for the AES-GCM nonce.
        let overhead = codec.overhead() - usize::from(!self.seed.is_empty()) * NONCE_SIZE;
        let mss = (mtu as usize)
            .saturating_sub(overhead + DATA_OVERHEAD)
            .clamp(576, MAX_UDP_PAYLOAD - codec.overhead() - DATA_OVERHEAD);
        let window =
            |capacity: u32| (capacity.wrapping_mul(1024 * 1024) / mtu / (1000 / tick)).max(8);
        Ok(Limits {
            tick,
            mss,
            send_queue: (with_default(self.write_buffer, DEFAULT_BUFFER) / mtu) as usize + 1,
            receive_bytes: with_default(self.read_buffer, DEFAULT_BUFFER) as usize,
            send_window: window(with_default(self.uplink_capacity, 5)),
            receive_window: window(with_default(self.downlink_capacity, 20)),
            congestion: self.congestion,
        })
    }
}

fn with_default(value: u32, default: u32) -> u32 {
    if value == 0 { default } else { value }
}

type DatagramIo<'a> = Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>>;

/// A datagram path bound to one remote peer.
pub trait Datagram: Send + Sync + 'static {
    fn send<'a>(&'a self, payload: &'a [u8]) -> DatagramIo<'a>;
    fn recv<'a>(&'a self, buffer: &'a mut [u8]) -> DatagramIo<'a>;
}

/// An async stream multiplexed by peer address and mKCP conversation ID.
pub struct Stream {
    io: DuplexStream,
    local: SocketAddr,
    peer: SocketAddr,
}

impl Stream {
    /// Starts a conversation over a connected UDP socket.
    pub fn connect(socket: UdpSocket, config: &Config) -> io::Result<Self> {
        let local = socket.local_addr()?;
        let peer = socket.peer_addr()?;
        Self::start(Endpoint::Connected(socket), local, peer, config)
    }

    pub fn connect_datagram(
        transport: Box<dyn Datagram>,
        peer: SocketAddr,
        config: &Config,
    ) -> io::Result<Self> {
        let local = if peer.is_ipv4() {
            (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
        };
        Self::start(Endpoint::Proxied(transport), local, peer, config)
    }

    fn start(
        endpoint: Endpoint,
        local: SocketAddr,
        peer: SocketAddr,
        config: &Config,
    ) -> io::Result<Self> {
        let codec = PacketCodec::new(&config.seed, &config.header);
        let limits = config.limits(&codec)?;
        let conv = NEXT_CONVERSATION.fetch_add(1, Ordering::Relaxed);
        let (stream, worker) = stream_pair(limits, local, peer);
        tokio::spawn(run(worker, endpoint, codec, limits, conv));
        Ok(stream)
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    #[must_use]
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

fn stream_pair(limits: Limits, local: SocketAddr, peer: SocketAddr) -> (Stream, DuplexStream) {
    let (io, worker) = tokio::io::duplex(limits.mss * 8);
    (Stream { io, local, peer }, worker)
}

/// Accepts asynchronous mKCP conversations on a bound UDP socket.
pub struct Listener {
    accepted: mpsc::Receiver<Stream>,
    task: JoinHandle<()>,
    stop: Option<oneshot::Sender<()>>,
    local: SocketAddr,
}

impl Listener {
    pub fn bind(socket: UdpSocket, config: Config) -> io::Result<Self> {
        let local = socket.local_addr()?;
        Self::start(ListenerSocket::Udp(Arc::new(socket)), local, config)
    }

    pub(crate) fn listen_relay(
        incoming: mpsc::Receiver<RelayedPacket>,
        local: SocketAddr,
        config: Config,
    ) -> io::Result<Self> {
        Self::start(ListenerSocket::Relay(incoming), local, config)
    }

    fn start(input: ListenerSocket, local: SocketAddr, config: Config) -> io::Result<Self> {
        let codec = PacketCodec::new(&config.seed, &config.header);
        let limits = config.limits(&codec)?;
        let (accept, accepted) = mpsc::channel(QUEUE_CAPACITY);
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(listen(input, config, codec, limits, local, accept, stopped));
        Ok(Self {
            accepted,
            task,
            stop: Some(stop),
            local,
        })
    }

    pub async fn accept(&mut self) -> io::Result<Stream> {
        self.accepted
            .recv()
            .await
            .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }

    /// Close all sessions and release the UDP socket before rebinding.
    pub async fn shutdown(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = (&mut self.task).await;
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(crate) trait DatagramReply: Send + Sync {
    fn send(&self, packet: &[u8]);
}

pub(crate) struct RelayedPacket {
    pub payload: Bytes,
    pub route: u64,
    pub peer: SocketAddr,
    pub reply: Arc<dyn DatagramReply>,
}

enum ListenerSocket {
    Udp(Arc<UdpSocket>),
    Relay(mpsc::Receiver<RelayedPacket>),
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
enum PeerKey {
    Udp(SocketAddr),
    Relay(u64),
}

enum Reply {
    Udp(Arc<UdpSocket>, SocketAddr),
    Relay(Arc<dyn DatagramReply>),
}

struct ReceivedPacket {
    size: usize,
    peer: SocketAddr,
    key: PeerKey,
    reply: Reply,
}

impl ListenerSocket {
    async fn recv(&mut self, buffer: &mut [u8]) -> io::Result<ReceivedPacket> {
        match self {
            Self::Udp(socket) => {
                let (size, peer) = socket.recv_from(buffer).await?;
                Ok(ReceivedPacket {
                    size,
                    peer,
                    key: PeerKey::Udp(peer),
                    reply: Reply::Udp(socket.clone(), peer),
                })
            }
            Self::Relay(incoming) => {
                let packet = incoming.recv().await.ok_or(io::ErrorKind::NotConnected)?;
                let size = packet.payload.len().min(buffer.len());
                buffer[..size].copy_from_slice(&packet.payload[..size]);
                Ok(ReceivedPacket {
                    size,
                    peer: packet.peer,
                    key: PeerKey::Relay(packet.route),
                    reply: Reply::Relay(packet.reply),
                })
            }
        }
    }
}

async fn listen(
    mut input: ListenerSocket,
    config: Config,
    codec: PacketCodec,
    limits: Limits,
    local: SocketAddr,
    accept: mpsc::Sender<Stream>,
    mut stopped: oneshot::Receiver<()>,
) {
    let mut sessions: HashMap<_, mpsc::Sender<Vec<Segment>>> = HashMap::new();
    let mut tasks = JoinSet::new();
    let mut buffer = vec![0; 65_536];
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            received = input.recv(&mut buffer) => {
                let Ok(packet) = received else { break };
                let segments = codec.open(&mut buffer[..packet.size]);
                let Some(first) = segments.first() else { continue };
                let conv = first.conversation;
                let key = (packet.key, conv);
                if let Some(sender) = sessions.get(&key) {
                    let _ = sender.try_send(segments);
                    continue;
                }
                if matches!(first.payload, Payload::Control { command: COMMAND_TERMINATE, .. }) {
                    continue;
                }
                let Ok(permit) = accept.try_reserve() else { continue };
                let (sender, receiver) = mpsc::channel(QUEUE_CAPACITY);
                let _ = sender.try_send(segments);
                sessions.insert(key, sender);
                let (stream, worker) = stream_pair(limits, local, packet.peer);
                let endpoint = Endpoint::Accepted { reply: packet.reply, receiver };
                let codec = PacketCodec::new(&config.seed, &config.header);
                tasks.spawn(async move {
                    run(worker, endpoint, codec, limits, conv).await;
                    key
                });
                permit.send(stream);
            }
            Some(Ok(key)) = tasks.join_next(), if !tasks.is_empty() => {
                sessions.remove(&key);
            }
        }
    }
    tasks.shutdown().await;
}

enum Endpoint {
    Connected(UdpSocket),
    Proxied(Box<dyn Datagram>),
    Accepted {
        reply: Reply,
        receiver: mpsc::Receiver<Vec<Segment>>,
    },
}

impl Endpoint {
    async fn receive(
        &mut self,
        codec: &PacketCodec,
        scratch: &mut [u8],
    ) -> io::Result<Option<Vec<Segment>>> {
        let size = match self {
            Self::Connected(socket) => socket.recv(scratch).await?,
            Self::Proxied(transport) => transport.recv(scratch).await?,
            Self::Accepted { receiver, .. } => return Ok(receiver.recv().await),
        };
        Ok(Some(codec.open(&mut scratch[..size])))
    }

    async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        match self {
            Self::Connected(socket) => socket.send(packet).await,
            Self::Proxied(transport) => transport.send(packet).await,
            Self::Accepted {
                reply: Reply::Udp(socket, peer),
                ..
            } => socket.send_to(packet, *peer).await,
            Self::Accepted {
                reply: Reply::Relay(output),
                ..
            } => {
                output.send(packet);
                Ok(packet.len())
            }
        }
    }
}

async fn run(
    worker: DuplexStream,
    mut endpoint: Endpoint,
    mut codec: PacketCodec,
    limits: Limits,
    conv: u16,
) {
    let mut state = Session::new(conv, limits);
    let mut scratch = if matches!(endpoint, Endpoint::Accepted { .. }) {
        Vec::new()
    } else {
        vec![0; 65_536]
    };
    let mut application = vec![0; limits.mss];
    let (mut input, mut output) = tokio::io::split(worker);
    let mut input_open = true;
    let mut output_open = true;
    let start = Instant::now();
    let mut tick = interval(Duration::from_millis(u64::from(limits.tick)));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let elapsed = || start.elapsed().as_millis() as u32;
    loop {
        if state.read_closed() && output_open {
            let _ = output.shutdown().await;
            output_open = false;
        }
        if state.terminated() && !output_open {
            break;
        }
        let ready = state.ready();
        tokio::select! {
            result = endpoint.receive(&codec, &mut scratch), if !state.terminated() => {
                let Ok(Some(segments)) = result else { break };
                if segments.is_empty() {
                    continue;
                }
                state.input(segments, elapsed());
            }
            result = input.read(&mut application), if input_open && state.can_queue() => {
                match result {
                    Ok(count) if count != 0 => state.queue(Bytes::copy_from_slice(&application[..count])),
                    _ => {
                        input_open = false;
                        state.close(elapsed());
                    }
                }
            }
            result = output.write(ready), if output_open && !ready.is_empty() => {
                match result {
                    Ok(count) if count != 0 => state.consume(count),
                    _ => output_open = false,
                }
            }
            _ = tick.tick(), if !state.terminated() => {}
        }
        for segment in state.flush(elapsed()) {
            if let Ok(packet) = codec.seal(&segment) {
                let _ = endpoint.send(&packet).await;
            }
        }
    }
}
