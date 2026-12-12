//! smux v1 sessions shared by the Trojan listener and sing-mux.

mod client;

pub use client::{ClientSession, ClientStream};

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

/// Opens one SMUX v1 stream with the supplied session settings.
pub async fn open_single_with_options(
    carrier: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    options: SessionOptions,
) -> io::Result<impl AsyncRead + AsyncWrite + Unpin + Send> {
    ClientSession::start_with_options(carrier, options)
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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at};
use tokio_util::sync::PollSender;

const VERSION: u8 = 1;
const OPEN: u8 = 0;
const FIN: u8 = 1;
const DATA: u8 = 2;
const NOP: u8 = 3;
const WINDOW_UPDATE: u8 = 4;
const DEFAULT_MAX_FRAME_SIZE: NonZeroU16 = NonZeroU16::new(32768).unwrap();
const RECEIVE_BUFFER: usize = 4194304;
const MAX_KEEP_ALIVE_INTERVAL: Duration = Duration::from_nanos(i64::MAX as u64);

/// Settings for a SMUX v1 client or server session.
#[derive(Clone, Copy, Debug)]
pub struct SessionOptions {
    pub max_frame_size: NonZeroU16,
    pub keep_alive: Option<KeepAlive>,
    pub receive_limit: Option<ReceiveBufferLimit>,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            keep_alive: None,
            receive_limit: None,
        }
    }
}

/// Limits for the v1 receive pool. The stream limit is validated by both SMUX
/// versions. V1 consumes session credit and v2 also advertises stream credit.
#[derive(Clone, Copy, Debug)]
pub struct ReceiveBufferLimit {
    total: usize,
}

impl ReceiveBufferLimit {
    pub fn new(total: i64, stream: i64) -> io::Result<Self> {
        let invalid = |message| io::Error::new(io::ErrorKind::InvalidInput, message);
        if total <= 0 {
            return Err(invalid("max receive buffer must be positive"));
        }
        if total > i64::from(i32::MAX) {
            return Err(invalid(
                "max receive buffer cannot be larger than 2147483647",
            ));
        }
        if stream <= 0 {
            return Err(invalid("max stream buffer must be positive"));
        }
        if stream > total {
            return Err(invalid(
                "max stream buffer must not be larger than max receive buffer",
            ));
        }
        Ok(Self {
            total: total as usize,
        })
    }
}

/// Periodic NOP transmission and receive-activity checks for one session.
#[derive(Clone, Copy, Debug)]
pub struct KeepAlive {
    ping_interval: Duration,
    idle_interval: Duration,
}

impl KeepAlive {
    /// Creates keepalive settings with a positive ping interval and an idle
    /// interval at least as long as the ping interval. Both intervals fit Go's
    /// signed 64-bit nanosecond duration.
    pub fn new(ping_interval: Duration, idle_interval: Duration) -> io::Result<Self> {
        if ping_interval.is_zero()
            || idle_interval < ping_interval
            || idle_interval > MAX_KEEP_ALIVE_INTERVAL
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid smux keepalive intervals",
            ));
        }
        Ok(Self {
            ping_interval,
            idle_interval,
        })
    }
}

#[derive(Default)]
struct ReceiveActivity {
    received_header: AtomicBool,
    waiting_for_buffer: AtomicBool,
}

struct ReceiveBuffer {
    limit: usize,
    allow_final_frame: bool,
    buffered: AtomicUsize,
    released: Notify,
}

impl ReceiveBuffer {
    fn new(limit: Option<ReceiveBufferLimit>) -> Self {
        Self {
            limit: limit.map_or(RECEIVE_BUFFER, |limit| limit.total),
            allow_final_frame: limit.is_some(),
            buffered: AtomicUsize::new(0),
            released: Notify::new(),
        }
    }

    fn available(&self) -> usize {
        self.limit.saturating_sub(self.buffered.load(Relaxed))
    }

    async fn wait_for(&self, bytes: usize) {
        while self.available() < bytes {
            self.released.notified().await;
        }
    }

    fn release(&self, bytes: usize) {
        if bytes != 0 && self.buffered.fetch_sub(bytes, Relaxed) - bytes < self.limit {
            self.released.notify_one();
        }
    }
}

struct Chunk {
    payload: Bytes,
    buffer: Arc<ReceiveBuffer>,
}

impl Drop for Chunk {
    fn drop(&mut self) {
        self.buffer.release(self.payload.len());
    }
}

enum Outgoing {
    Open(u32),
    Data(u32, Bytes),
    Fin(u32),
    Nop,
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
    serve_with_options(io, SessionOptions::default(), handle).await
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
    serve_with_options(
        io,
        SessionOptions {
            max_frame_size,
            ..SessionOptions::default()
        },
        handle,
    )
    .await
}

/// Accepts SMUX v1 child streams with the supplied session settings.
pub async fn serve_with_options<IO, Handle, Task>(
    io: IO,
    options: SessionOptions,
    handle: Handle,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Handle: Fn(SmuxStream) -> Task,
    Task: Future<Output = ()> + Send + 'static,
{
    let (outgoing, frames) = mpsc::channel(128);
    let peers = Peers::default();
    drive_session(io, frames, &peers, options, |id| {
        if let Some(stream) = open_stream(&peers, &outgoing, id, options.max_frame_size) {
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
    options: SessionOptions,
    handle_open: impl Fn(u32),
) -> io::Result<()> {
    let (read, write) = tokio::io::split(io);
    let keep_alive = options.keep_alive;
    let buffer_space = Arc::new(ReceiveBuffer::new(options.receive_limit));
    let activity = ReceiveActivity::default();
    let result = tokio::select! {
        result = read_frames(read, peers, &buffer_space, keep_alive.map(|_| &activity), handle_open) => result,
        result = write_frames(write, frames, keep_alive.map(|settings| settings.ping_interval)) => result,
        result = check_idle(keep_alive, &activity, &buffer_space), if keep_alive.is_some() => result,
    };
    // Wake all child readers when the session ends so their handlers can clean up.
    peers.lock().unwrap().clear();
    result
}

fn periodic_timer(period: Duration) -> Interval {
    let mut timer = interval_at(Instant::now() + period, period);
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    timer
}

async fn check_idle(
    keep_alive: Option<KeepAlive>,
    activity: &ReceiveActivity,
    buffer_space: &ReceiveBuffer,
) -> io::Result<()> {
    let Some(settings) = keep_alive else {
        return std::future::pending().await;
    };
    let mut timer = periodic_timer(settings.idle_interval);
    loop {
        timer.tick().await;
        // The peer supplies activity once per timeout interval. A full receive
        // queue can hold off reading the next header, including a pending NOP.
        if !activity.received_header.swap(false, Relaxed)
            && !activity.waiting_for_buffer.load(Relaxed)
            && buffer_space.available() > 0
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "smux receive idle timeout",
            ));
        }
    }
}

async fn read_frames(
    mut read: impl AsyncRead + Unpin,
    peers: &Peers,
    buffer_space: &Arc<ReceiveBuffer>,
    activity: Option<&ReceiveActivity>,
    handle_open: impl Fn(u32),
) -> io::Result<()> {
    loop {
        // With an explicit limit the pinned receiver reads a whole frame as
        // long as at least one byte of session credit remains.
        if buffer_space.allow_final_frame || activity.is_some() {
            buffer_space.wait_for(1).await;
        }
        let mut header = [0; 8];
        read.read_exact(&mut header).await?;
        if let Some(activity) = activity {
            activity.received_header.store(true, Relaxed);
        }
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
                    let length = usize::from(length);
                    if !buffer_space.allow_final_frame && buffer_space.available() < length {
                        if let Some(activity) = activity {
                            activity.waiting_for_buffer.store(true, Relaxed);
                        }
                        buffer_space.wait_for(length).await;
                        if let Some(activity) = activity {
                            activity.waiting_for_buffer.store(false, Relaxed);
                        }
                    }
                    buffer_space.buffered.fetch_add(length, Relaxed);
                    let _ = queue.send(Chunk {
                        payload: Bytes::from(payload),
                        buffer: buffer_space.clone(),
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
    ping_interval: Option<Duration>,
) -> io::Result<()> {
    let mut wire = Vec::with_capacity(8 + usize::from(DEFAULT_MAX_FRAME_SIZE.get()));
    let mut ping = ping_interval.map(periodic_timer);
    loop {
        let frame = if let Some(ping) = &mut ping {
            tokio::select! {
                biased;
                _ = ping.tick() => Some(Outgoing::Nop),
                frame = receiver.recv() => frame,
            }
        } else {
            receiver.recv().await
        };
        let Some(frame) = frame else { break };
        let (command, id, data) = match frame {
            Outgoing::Open(id) => (OPEN, id, None),
            Outgoing::Data(id, data) => (DATA, id, Some(data)),
            Outgoing::Fin(id) => (FIN, id, None),
            Outgoing::Nop => (NOP, 0, None),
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
            current.buffer.release(count);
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
