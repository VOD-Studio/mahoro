//! smux v1 sessions shared by the Trojan listener and sing-mux.

mod client;

pub(crate) use client::ClientSession;

/// Opens one SMUX v1 stream and keeps its dedicated session alive until the stream is dropped.
pub async fn open_single(
    carrier: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
) -> io::Result<impl AsyncRead + AsyncWrite + Unpin + Send> {
    ClientSession::start(carrier).reserve()?.open().await
}

/// Opens one SMUX v1 stream with an explicit maximum outbound data payload per frame.
pub async fn open_single_with_max_frame_size(
    carrier: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    max_frame_size: NonZeroU16,
) -> io::Result<impl AsyncRead + AsyncWrite + Unpin + Send> {
    ClientSession::start_with_max_frame_size(carrier, max_frame_size)
        .reserve()?
        .open()
        .await
}

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::io;
use std::num::NonZeroU16;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio_util::sync::PollSender;

const VERSION: u8 = 1;
const OPEN: u8 = 0;
const FIN: u8 = 1;
const DATA: u8 = 2;
const NOP: u8 = 3;
const WINDOW_UPDATE: u8 = 4;
const DEFAULT_MAX_FRAME_SIZE: NonZeroU16 = NonZeroU16::new(32768).unwrap();
const RECEIVE_BUFFER: usize = 4194304;

struct Chunk {
    payload: Bytes,
    permits: OwnedSemaphorePermit,
}

enum Outgoing {
    Open(u32),
    Data(u32, Bytes),
    Fin(u32),
    Flush(oneshot::Sender<()>),
}

struct Peer {
    queue: Option<mpsc::UnboundedSender<Chunk>>,
    finished: Arc<AtomicBool>,
}

type Peers = Arc<Mutex<HashMap<u32, Peer>>>;

/// Accepts child streams and applies session-wide backpressure to the byte queues.
pub async fn serve<IO, Handle, Task>(io: IO, handle: Handle) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Handle: Fn(SmuxStream) -> Task,
    Task: Future<Output = ()> + Send + 'static,
{
    serve_with_max_frame_size(io, DEFAULT_MAX_FRAME_SIZE, handle).await
}

/// Accepts SMUX v1 child streams with an explicit maximum outbound data payload per frame.
pub async fn serve_with_max_frame_size<IO, Handle, Task>(
    io: IO,
    max_frame_size: NonZeroU16,
    handle: Handle,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Handle: Fn(SmuxStream) -> Task,
    Task: Future<Output = ()> + Send + 'static,
{
    let (outgoing, frames) = mpsc::channel(128);
    let peers = Peers::default();
    drive_session(io, frames, &peers, |id| {
        if let Some(stream) = open_stream(&peers, &outgoing, id, max_frame_size) {
            let finished = stream.local_finished.clone();
            let peers = peers.clone();
            let outgoing = outgoing.clone();
            let task = handle(stream);
            tokio::spawn(async move {
                task.await;
                if !finished.swap(true, Relaxed) {
                    let _ = outgoing.send(Outgoing::Fin(id)).await;
                }
                peers.lock().unwrap().remove(&id);
            });
        }
    })
    .await
}

async fn drive_session(
    io: impl AsyncRead + AsyncWrite + Unpin,
    frames: mpsc::Receiver<Outgoing>,
    peers: &Peers,
    handle_open: impl Fn(u32),
) -> io::Result<()> {
    let (read, write) = tokio::io::split(io);
    let result = tokio::select! {
        result = read_frames(read, peers, handle_open) => result,
        result = write_frames(write, frames) => result,
    };
    // Wake all child readers when the session ends so their handlers can clean up.
    peers.lock().unwrap().clear();
    result
}

async fn read_frames(
    mut read: impl AsyncRead + Unpin,
    peers: &Peers,
    handle_open: impl Fn(u32),
) -> io::Result<()> {
    let buffer_space = Arc::new(Semaphore::new(RECEIVE_BUFFER));
    loop {
        let mut header = [0; 8];
        read.read_exact(&mut header).await?;
        let [version, command, low, high, a, b, c, d] = header;
        let length = u16::from_le_bytes([low, high]);
        let id = u32::from_le_bytes([a, b, c, d]);
        if version != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported smux version",
            ));
        }
        match command {
            OPEN if length == 0 => handle_open(id),
            FIN if length == 0 => {
                if let Some(peer) = peers.lock().unwrap().get_mut(&id) {
                    peer.finished.store(true, Relaxed);
                    peer.queue = None;
                }
            }
            DATA if length != 0 => {
                let mut payload = vec![0u8; usize::from(length)];
                read.read_exact(&mut payload).await?;
                let queue = peers
                    .lock()
                    .unwrap()
                    .get(&id)
                    .and_then(|peer| peer.queue.clone());
                if let Some(queue) = queue {
                    let permits = buffer_space
                        .clone()
                        .acquire_many_owned(u32::from(length))
                        .await
                        .map_err(io::Error::other)?;
                    let _ = queue.send(Chunk {
                        payload: Bytes::from(payload),
                        permits,
                    });
                }
            }
            DATA | NOP if length == 0 => {}
            WINDOW_UPDATE if length == 8 => {
                // The v1 stream uses session backpressure and has no advertised window.
                let mut ignored = [0; 8];
                read.read_exact(&mut ignored).await?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid smux frame",
                ));
            }
        }
    }
}

fn open_stream(
    peers: &Peers,
    outgoing: &mpsc::Sender<Outgoing>,
    id: u32,
    max_frame_size: NonZeroU16,
) -> Option<SmuxStream> {
    let mut peers = peers.lock().unwrap();
    let Entry::Vacant(slot) = peers.entry(id) else {
        return None;
    };
    let (queue, receiver) = mpsc::unbounded_channel();
    let remote_finished = Arc::new(AtomicBool::new(false));
    slot.insert(Peer {
        queue: Some(queue),
        finished: remote_finished.clone(),
    });
    Some(SmuxStream {
        id,
        max_frame_size,
        receiver,
        current: None,
        outgoing: PollSender::new(outgoing.clone()),
        local_finished: Arc::new(AtomicBool::new(false)),
        remote_finished,
        flush: None,
        dirty: false,
    })
}

async fn write_frames(
    mut write: impl AsyncWrite + Unpin,
    mut receiver: mpsc::Receiver<Outgoing>,
) -> io::Result<()> {
    let mut wire = Vec::with_capacity(8 + usize::from(DEFAULT_MAX_FRAME_SIZE.get()));
    while let Some(frame) = receiver.recv().await {
        let (command, id, data) = match frame {
            Outgoing::Open(id) => (OPEN, id, None),
            Outgoing::Data(id, data) => (DATA, id, Some(data)),
            Outgoing::Fin(id) => (FIN, id, None),
            Outgoing::Flush(complete) => {
                write.flush().await?;
                let _ = complete.send(());
                continue;
            }
        };
        let length = data.as_ref().map_or(0, Bytes::len) as u16;
        wire.clear();
        wire.extend_from_slice(&[VERSION, command]);
        wire.extend_from_slice(&length.to_le_bytes());
        wire.extend_from_slice(&id.to_le_bytes());
        if let Some(data) = data {
            wire.extend_from_slice(&data);
        }
        write.write_all(&wire).await?;
        write.flush().await?;
    }
    Ok(())
}

/// A reliable bidirectional child stream, independent from the other stream IDs.
pub struct SmuxStream {
    id: u32,
    max_frame_size: NonZeroU16,
    receiver: mpsc::UnboundedReceiver<Chunk>,
    current: Option<Chunk>,
    outgoing: PollSender<Outgoing>,
    local_finished: Arc<AtomicBool>,
    remote_finished: Arc<AtomicBool>,
    flush: Option<oneshot::Receiver<()>>,
    dirty: bool,
}

impl SmuxStream {
    fn send(
        &mut self,
        cx: &mut Context<'_>,
        frame: impl FnOnce() -> Outgoing,
    ) -> Poll<io::Result<()>> {
        ready!(self.outgoing.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.outgoing
            .send_item(frame())
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SmuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.current.is_none() {
            self.current = ready!(self.receiver.poll_recv(cx));
        }
        if let Some(current) = &mut self.current {
            let count = output.remaining().min(current.payload.len());
            output.put_slice(&current.payload[..count]);
            current.payload.advance(count);
            drop(current.permits.split(count));
            if current.payload.is_empty() {
                self.current = None;
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SmuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.local_finished.load(Relaxed) || self.remote_finished.load(Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let id = self.id;
        let count = input.len().min(usize::from(self.max_frame_size.get()));
        ready!(self.send(cx, || Outgoing::Data(
            id,
            Bytes::copy_from_slice(&input[..count])
        )))?;
        self.dirty = true;
        Poll::Ready(Ok(count))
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
            let (send, receive) = oneshot::channel();
            ready!(self.send(cx, || Outgoing::Flush(send)))?;
            self.flush = Some(receive);
            self.dirty = false;
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.local_finished.load(Relaxed) {
            let id = self.id;
            ready!(self.send(cx, || Outgoing::Fin(id)))?;
            self.local_finished.store(true, Relaxed);
            self.dirty = true;
        }
        self.poll_flush(cx)
    }
}
