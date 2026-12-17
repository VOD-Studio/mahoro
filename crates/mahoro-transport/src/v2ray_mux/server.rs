//! Server-side VMess Mux.Cool with TCP children and addressed UDP frames.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio_util::sync::PollSender;

use crate::packetaddr;
use crate::socks5::SocksAddr;
use crate::vmess::{decode_address, encode_address};

pub const DESTINATION: &str = "v1.mux.cool";

const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const KEEP_ALIVE: u8 = 4;
const DATA: u8 = 1;
const ERROR: u8 = 2;
const TCP: u8 = 1;
const UDP: u8 = 2;
const TCP_REPLY_CHUNK: usize = 16 * 1024;

pub enum Child {
    Tcp(TcpStream, SocksAddr),
    Udp(UdpReceiver, UdpSender),
}

pub struct UdpReceiver {
    incoming: mpsc::Receiver<(SocksAddr, Vec<u8>)>,
    packetaddr: bool,
}

impl UdpReceiver {
    pub fn can_reply(&self) -> bool {
        !self.packetaddr
    }

    pub async fn recv(&mut self) -> io::Result<(SocksAddr, Vec<u8>)> {
        self.incoming
            .recv()
            .await
            .ok_or(io::ErrorKind::UnexpectedEof.into())
    }
}

pub struct UdpSender {
    id: u16,
    wire: mpsc::Sender<Reply>,
}

impl UdpSender {
    pub async fn send(&self, address: SocketAddr, payload: Vec<u8>) -> io::Result<()> {
        send_reply(
            &self.wire,
            Reply::Data(self.id, Some(address), Bytes::from(payload)),
        )
        .await
    }
}

enum Reply {
    Data(u16, Option<SocketAddr>, Bytes),
    End(u16, bool),
    Flush(oneshot::Sender<()>),
}

struct Frame {
    id: u16,
    status: u8,
    options: u8,
    destination: Option<(u8, SocksAddr)>,
    payload: Bytes,
}

struct Frames<R> {
    reader: R,
    buffer: BytesMut,
}

impl<R: AsyncRead + Unpin> Frames<R> {
    async fn next(&mut self) -> io::Result<Frame> {
        loop {
            if let Some(frame) = self.decode()? {
                return Ok(frame);
            }
            if self.reader.read_buf(&mut self.buffer).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }

    fn decode(&mut self) -> io::Result<Option<Frame>> {
        let Some(length) = self.buffer.first_chunk::<2>() else {
            return Ok(None);
        };
        let meta_len = usize::from(u16::from_be_bytes(*length));
        if meta_len < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short VMess Mux header",
            ));
        }
        let metadata_end = 2 + meta_len;
        let Some(metadata) = self.buffer.get(2..metadata_end) else {
            return Ok(None);
        };
        let [high, low, status, options] =
            *metadata.first_chunk::<4>().expect("four metadata bytes");
        let extra = &metadata[4..];
        let (start, end) = if options & DATA != 0 {
            let Some(size) = self.buffer[metadata_end..].first_chunk::<2>() else {
                return Ok(None);
            };
            let start = metadata_end + 2;
            (start, start + usize::from(u16::from_be_bytes(*size)))
        } else {
            (metadata_end, metadata_end)
        };
        if self.buffer.len() < end {
            return Ok(None);
        }
        let destination = match extra.split_first() {
            Some((&network, address)) => Some((network, decode_address(address)?)),
            None => None,
        };
        let payload = self.buffer.split_to(end).freeze().slice(start..);
        Ok(Some(Frame {
            id: u16::from_be_bytes([high, low]),
            status,
            options,
            destination,
            payload,
        }))
    }
}

struct Peer {
    generation: u64,
    destination: SocksAddr,
    input: Option<Input>,
}

enum Input {
    Tcp(mpsc::Sender<Bytes>, Arc<TcpState>),
    Udp(mpsc::Sender<(SocksAddr, Vec<u8>)>, bool),
}

impl Input {
    async fn send(&self, payload: Bytes, target: &SocksAddr) -> io::Result<()> {
        match self {
            Self::Tcp(queue, _) => queue.send(payload).await.map_err(io::Error::other),
            Self::Udp(queue, packetaddr) => {
                let (target, payload) = if *packetaddr {
                    let (target, payload) = packetaddr::decode_packet(&payload)?;
                    (SocksAddr::from_socket_addr(target), payload)
                } else {
                    (target.clone(), payload.as_ref())
                };
                queue
                    .send((target, payload.to_vec()))
                    .await
                    .map_err(io::Error::other)
            }
        }
    }

    fn finish(self, failed: bool) {
        if let Self::Tcp(_, state) = self {
            state.remote_failed.store(failed, Relaxed);
            state.remote_ended.store(true, Relaxed);
        }
    }

    fn ended_locally(&self) -> bool {
        matches!(self, Self::Tcp(_, state) if state.local_ended.load(Relaxed))
    }
}

struct Server {
    peers: HashMap<u16, Peer>,
    children: JoinSet<(u16, u64)>,
    wire: mpsc::Sender<Reply>,
    generation: u64,
}

type BoxFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Routes each VMess Mux child independently while the parent drives wire framing.
pub async fn serve<IO, Handle, Task>(mut io: IO, handle: Handle) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
    Handle: Fn(Child) -> Task + Send,
    Task: Future<Output = ()> + Send + 'static,
{
    let mut handle = move |child: Child| -> BoxFuture { Box::pin(handle(child)) };
    serve_inner(&mut io, &mut handle).await
}

async fn serve_inner(
    io: &mut dyn crate::sing_mux::MuxStream,
    handle: &mut (dyn FnMut(Child) -> BoxFuture + Send),
) -> io::Result<()> {
    let (reader, writer) = tokio::io::split(io);
    let (wire, replies) = mpsc::channel(128);
    let mut server = Server {
        peers: HashMap::new(),
        children: JoinSet::new(),
        wire,
        generation: 0,
    };
    let result = tokio::select! {
        result = server.run(reader, handle) => result,
        result = write_frames(writer, replies) => result,
    };
    server.peers.clear();
    server.children.detach_all();
    result
}

impl Server {
    async fn run(
        &mut self,
        reader: tokio::io::ReadHalf<&mut dyn crate::sing_mux::MuxStream>,
        handle: &mut (dyn FnMut(Child) -> BoxFuture + Send),
    ) -> io::Result<()> {
        let mut frames = Frames {
            reader,
            buffer: BytesMut::with_capacity(4096),
        };
        loop {
            tokio::select! {
                biased;
                finished = self.children.join_next(), if !self.children.is_empty() => {
                    if let Some(Ok((id, generation))) = finished
                        && self.peers.get(&id).is_some_and(|peer| peer.generation == generation)
                        && let Some(peer) = self.peers.remove(&id)
                        && peer.input.is_some_and(|input| !input.ended_locally())
                    {
                        send_reply(&self.wire, Reply::End(id, false)).await?;
                    }
                }
                frame = frames.next() => self.receive(frame?, handle).await?,
            }
        }
    }

    async fn receive(
        &mut self,
        frame: Frame,
        handle: &mut (dyn FnMut(Child) -> BoxFuture + Send),
    ) -> io::Result<()> {
        let id = frame.id;
        match frame.status {
            NEW => {
                let (network, destination) = frame.destination.as_ref().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "missing VMess Mux destination")
                })?;
                self.open(id, *network, destination.clone(), handle)?;
            }
            KEEP => {}
            END => {
                if let Some(peer) = self.peers.get_mut(&id)
                    && let Some(input) = peer.input.take()
                {
                    input.finish(frame.options & ERROR != 0);
                }
                return Ok(());
            }
            KEEP_ALIVE => return Ok(()),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid VMess Mux status",
                ));
            }
        }
        let Some(peer) = self.peers.get_mut(&id) else {
            return send_reply(&self.wire, Reply::End(id, true)).await;
        };
        let Some(input) = peer.input.as_ref() else {
            return send_reply(&self.wire, Reply::End(id, true)).await;
        };
        if !frame.payload.is_empty() {
            let target = frame
                .destination
                .as_ref()
                .map_or(&peer.destination, |(_, target)| target);
            if input.send(frame.payload, target).await.is_err() {
                self.peers.remove(&id);
                send_reply(&self.wire, Reply::End(id, true)).await?;
            }
        }
        Ok(())
    }

    fn open(
        &mut self,
        id: u16,
        network: u8,
        destination: SocksAddr,
        handle: &mut (dyn FnMut(Child) -> BoxFuture + Send),
    ) -> io::Result<()> {
        self.generation += 1;
        let generation = self.generation;
        let wire = self.wire.clone();
        let input = match network {
            TCP => {
                let (input, incoming) = mpsc::channel(4);
                let state = Arc::new(TcpState::default());
                let child = TcpStream {
                    id,
                    state: state.clone(),
                    incoming,
                    buffered: Bytes::new(),
                    wire: PollSender::new(wire),
                    dirty: false,
                    flush: None,
                };
                let route = handle(Child::Tcp(child, destination.clone()));
                self.children.spawn(async move {
                    route.await;
                    (id, generation)
                });
                Input::Tcp(input, state)
            }
            UDP => {
                let (input, incoming) = mpsc::channel(16);
                let packetaddr = matches!(&destination, SocksAddr::Domain(host, _) if host == packetaddr::MAGIC_ADDRESS);
                let route = handle(Child::Udp(
                    UdpReceiver {
                        incoming,
                        packetaddr,
                    },
                    UdpSender { id, wire },
                ));
                self.children.spawn(async move {
                    route.await;
                    (id, generation)
                });
                Input::Udp(input, packetaddr)
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid VMess Mux network",
                ));
            }
        };
        self.peers.insert(
            id,
            Peer {
                destination,
                generation,
                input: Some(input),
            },
        );
        Ok(())
    }
}

async fn send_reply(wire: &mpsc::Sender<Reply>, reply: Reply) -> io::Result<()> {
    wire.send(reply)
        .await
        .map_err(|_| io::ErrorKind::BrokenPipe.into())
}

async fn write_frames(
    mut writer: impl AsyncWrite + Unpin,
    mut replies: mpsc::Receiver<Reply>,
) -> io::Result<()> {
    let mut header = Vec::with_capacity(32);
    while let Some(reply) = replies.recv().await {
        header.clear();
        match reply {
            Reply::Flush(done) => {
                writer.flush().await?;
                let _ = done.send(());
                continue;
            }
            Reply::End(id, failed) => {
                header.extend_from_slice(&4u16.to_be_bytes());
                header.extend_from_slice(&id.to_be_bytes());
                header.extend_from_slice(&[END, if failed { ERROR } else { 0 }]);
                writer.write_all(&header).await?;
            }
            Reply::Data(id, source, payload) => {
                header.extend_from_slice(&[0; 2]);
                header.extend_from_slice(&id.to_be_bytes());
                header.extend_from_slice(&[KEEP, DATA]);
                if let Some(source) = source {
                    header.push(UDP);
                    encode_address(&SocksAddr::from_socket_addr(source), &mut header)?;
                }
                let metadata_len = (header.len() - 2) as u16;
                header[..2].copy_from_slice(&metadata_len.to_be_bytes());
                let length = u16::try_from(payload.len()).map_err(io::Error::other)?;
                header.extend_from_slice(&length.to_be_bytes());
                writer.write_all(&header).await?;
                writer.write_all(&payload).await?;
            }
        }
        writer.flush().await?;
    }
    Ok(())
}

#[derive(Default)]
struct TcpState {
    local_ended: AtomicBool,
    remote_ended: AtomicBool,
    remote_failed: AtomicBool,
}

pub struct TcpStream {
    id: u16,
    state: Arc<TcpState>,
    incoming: mpsc::Receiver<Bytes>,
    buffered: Bytes,
    wire: PollSender<Reply>,
    dirty: bool,
    flush: Option<oneshot::Receiver<()>>,
}

impl TcpStream {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        reply: impl FnOnce() -> Reply,
    ) -> Poll<io::Result<()>> {
        ready!(self.wire.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.wire
            .send_item(reply())
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.dirty = true;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 || self.state.local_ended.load(Relaxed) {
            return Poll::Ready(Ok(()));
        }
        if self.state.remote_failed.load(Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        if self.buffered.is_empty() {
            let Some(payload) = ready!(self.incoming.poll_recv(cx)) else {
                return Poll::Ready(Ok(()));
            };
            self.buffered = payload;
        }
        let size = output.remaining().min(self.buffered.len());
        output.put_slice(&self.buffered[..size]);
        self.buffered.advance(size);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        payload: &[u8],
    ) -> Poll<io::Result<usize>> {
        if payload.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.state.local_ended.load(Relaxed) || self.state.remote_failed.load(Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let id = self.id;
        let size = payload.len().min(TCP_REPLY_CHUNK);
        ready!(self.poll_send(cx, || Reply::Data(
            id,
            None,
            Bytes::copy_from_slice(&payload[..size])
        )))?;
        Poll::Ready(Ok(size))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(ack) = &mut self.flush {
                ready!(Pin::new(ack).poll(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
                self.flush = None;
            }
            if !self.dirty {
                return Poll::Ready(Ok(()));
            }
            let (done, ack) = oneshot::channel();
            ready!(self.poll_send(cx, || Reply::Flush(done)))?;
            self.flush = Some(ack);
            self.dirty = false;
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.state.local_ended.load(Relaxed) {
            if !self.state.remote_ended.load(Relaxed) {
                let id = self.id;
                ready!(self.poll_send(cx, || Reply::End(id, false)))?;
            }
            self.state.local_ended.store(true, Relaxed);
            self.incoming.close();
            cx.waker().wake_by_ref();
        }
        self.poll_flush(cx)
    }
}
