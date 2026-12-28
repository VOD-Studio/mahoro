//! SMUX sessions shared by the Trojan listener, sing-mux, and Kcptun.

mod client;
#[cfg(test)]
mod kcptun_tests;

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

/// Opens one SMUX stream with the supplied session settings.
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
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at};
use tokio_util::sync::PollSender;

const OPEN: u8 = 0;
const FIN: u8 = 1;
const DATA: u8 = 2;
const NOP: u8 = 3;
const WINDOW_UPDATE: u8 = 4;
const DEFAULT_MAX_FRAME_SIZE: NonZeroU16 = NonZeroU16::new(32768).unwrap();
const RECEIVE_BUFFER: usize = 4194304;
const DEFAULT_STREAM_BUFFER: u32 = 65536;
const INITIAL_PEER_WINDOW: u32 = 262144;
const FRAME_QUEUE_SIZE: usize = 128;
// OPEN frames consume no receive credit, even if the handler stalls forever.
const MAX_SERVER_STREAMS: usize = 1024;
const MAX_KEEP_ALIVE_INTERVAL: Duration = Duration::from_nanos(i64::MAX as u64);

/// The wire version used by both ends of a session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Version {
    #[default]
    V1 = 1,
    V2 = 2,
}

/// Settings for a SMUX client or server session.
#[derive(Clone, Copy, Debug)]
pub struct SessionOptions {
    pub version: Version,
    pub max_frame_size: NonZeroU16,
    pub keep_alive: Option<KeepAlive>,
    pub receive_limit: Option<ReceiveBufferLimit>,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            version: Version::V1,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            keep_alive: None,
            receive_limit: None,
        }
    }
}

/// Defaulted Kcptun options. SMUX validates these when a carrier opens.
#[derive(Clone, Copy, Debug)]
pub struct KcptunOptions {
    pub version: i64,
    pub keep_alive_seconds: i64,
    pub max_frame_size: i64,
    pub receive_buffer: i64,
    pub stream_buffer: i64,
}

impl KcptunOptions {
    pub fn session(self) -> io::Result<SessionOptions> {
        let invalid = |message| io::Error::new(io::ErrorKind::InvalidInput, message);
        let version = match self.version {
            1 => Version::V1,
            2 => Version::V2,
            _ => return Err(invalid("unsupported protocol version")),
        };
        // Go multiplies a signed time.Duration by time.Second before comparing
        // with the default timeout. The derived timeout can also wrap.
        const SECOND: i64 = 1_000_000_000;
        let interval = self.keep_alive_seconds.wrapping_mul(SECOND);
        if interval <= 0 {
            return Err(invalid("keep-alive interval must be positive"));
        }
        let timeout = if interval >= 30 * SECOND {
            interval.wrapping_mul(3)
        } else {
            30 * SECOND
        };
        if timeout < interval {
            return Err(invalid(
                "keep-alive timeout must be larger than keep-alive interval",
            ));
        }
        if self.max_frame_size <= 0 {
            return Err(invalid("max frame size must be positive"));
        }
        let max_frame_size = u16::try_from(self.max_frame_size)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or_else(|| invalid("max frame size must not be larger than 65535"))?;
        Ok(SessionOptions {
            version,
            max_frame_size,
            keep_alive: Some(KeepAlive::new(
                Duration::from_nanos(interval as u64),
                Duration::from_nanos(timeout as u64),
            )?),
            receive_limit: Some(ReceiveBufferLimit::new(
                self.receive_buffer,
                self.stream_buffer,
            )?),
        })
    }
}

/// Session receive capacity and the per-stream window advertised by v2.
#[derive(Clone, Copy, Debug)]
pub struct ReceiveBufferLimit {
    total: usize,
    stream: u32,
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
            stream: stream as u32,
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
    fn new(options: SessionOptions) -> Self {
        Self {
            limit: options
                .receive_limit
                .map_or(RECEIVE_BUFFER, |limit| limit.total),
            allow_final_frame: options.receive_limit.is_some() || options.version == Version::V2,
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
    Update(WindowUpdate),
    Flush(oneshot::Sender<()>),
}

struct WindowUpdate {
    id: u32,
    consumed: u32,
    window: u32,
}

struct PeerWindow {
    consumed: u32,
    size: u32,
    waiter: Option<Waker>,
}

impl PeerWindow {
    fn new() -> Self {
        Self {
            consumed: 0,
            size: INITIAL_PEER_WINDOW,
            waiter: None,
        }
    }
}

struct FlowControl {
    peer: Arc<Mutex<PeerWindow>>,
    written: u32,
    consumed: u32,
    until_update: u32,
    window: u32,
    updates: PollSender<WindowUpdate>,
}

impl FlowControl {
    fn poll_credit(&self, cx: &Context<'_>, finished: &AtomicBool) -> Poll<io::Result<usize>> {
        let mut peer = self.peer.lock().unwrap();
        if finished.load(Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let inflight = self.written.wrapping_sub(peer.consumed) as i32;
        if inflight < 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid smux consumed count",
            )));
        }
        let credit = peer.size.saturating_sub(inflight as u32);
        if credit == 0 {
            peer.waiter = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(credit as usize))
    }

    fn report_read(&mut self, cx: &mut Context<'_>, id: u32, count: u32) -> Poll<()> {
        let consumed = self.consumed.wrapping_add(count);
        // The cumulative wire count can wrap to zero on any update.
        if count >= self.until_update {
            // Reserve space before exposing bytes to the application, so a canceled
            // read never releases credit for bytes it has yet to receive.
            if ready!(self.updates.poll_reserve(cx)).is_ok() {
                let _ = self.updates.send_item(WindowUpdate {
                    id,
                    consumed,
                    window: self.window,
                });
            }
            self.until_update = self.window / 2;
        } else {
            self.until_update -= count;
        }
        self.consumed = consumed;
        Poll::Ready(())
    }
}

struct Peer {
    queue: Option<mpsc::UnboundedSender<Chunk>>,
    finished: Arc<AtomicBool>,
    window: Option<Arc<Mutex<PeerWindow>>>,
}

impl Peer {
    fn finish(&mut self) {
        self.finished.store(true, Relaxed);
        self.queue = None;
        if let Some(window) = &self.window {
            let waiter = window.lock().unwrap().waiter.take();
            if let Some(waiter) = waiter {
                waiter.wake();
            }
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        if self.window.is_some() {
            self.finish();
        }
    }
}

type Peers = Arc<Mutex<HashMap<u32, Peer>>>;

/// Accepts child streams and applies session-wide backpressure to the byte queues.
pub async fn serve<IO, Handle, Task>(io: IO, handle: Handle) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
    Handle: FnMut(SmuxStream) -> Task + Send,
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
    IO: AsyncRead + AsyncWrite + Unpin + Send,
    Handle: FnMut(SmuxStream) -> Task + Send,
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

/// Accepts SMUX child streams with the supplied session settings.
pub async fn serve_with_options<IO, Handle, Task>(
    mut io: IO,
    options: SessionOptions,
    mut handle: Handle,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
    Handle: FnMut(SmuxStream) -> Task + Send,
    Task: Future<Output = ()> + Send + 'static,
{
    let mut handle = |stream: SmuxStream| -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(handle(stream))
    };
    serve_with_options_inner(&mut io, options, &mut handle).await
}

async fn serve_with_options_inner(
    io: &mut dyn crate::sing_mux::MuxStream,
    options: SessionOptions,
    handle: &mut (dyn FnMut(SmuxStream) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send),
) -> io::Result<()> {
    let (outgoing, frames) = mpsc::channel(FRAME_QUEUE_SIZE);
    let (updates, update_frames) = update_channel(options.version);
    let peers = Peers::default();
    let mut children = JoinSet::new();
    let result = drive_session(io, frames, update_frames, &peers, options, |id| {
        while let Some(result) = children.try_join_next() {
            result.map_err(io::Error::other)?;
        }
        if children.len() >= MAX_SERVER_STREAMS {
            if !peers.lock().unwrap().contains_key(&id) {
                outgoing.try_send(Outgoing::Fin(id)).map_err(|_| {
                    io::Error::new(io::ErrorKind::WouldBlock, "smux refusal queue full")
                })?;
            }
            return Ok(());
        }
        if let Some(stream) = open_stream(&peers, &outgoing, updates.as_ref(), id, options) {
            let finished = stream.local_finished.clone();
            let peers = peers.clone();
            let outgoing = outgoing.clone();
            let task = handle(stream);
            children.spawn(async move {
                task.await;
                if !finished.swap(true, Relaxed) {
                    let _ = outgoing.send(Outgoing::Fin(id)).await;
                }
                peers.lock().unwrap().remove(&id);
            });
        }
        Ok(())
    })
    .await;
    crate::sing_mux::finish_streams(children, result).await
}

fn update_channel(
    version: Version,
) -> (
    Option<mpsc::Sender<WindowUpdate>>,
    Option<mpsc::Receiver<WindowUpdate>>,
) {
    (version == Version::V2)
        .then(|| mpsc::channel(FRAME_QUEUE_SIZE))
        .unzip()
}

async fn drive_session(
    io: &mut dyn crate::sing_mux::MuxStream,
    frames: mpsc::Receiver<Outgoing>,
    updates: Option<mpsc::Receiver<WindowUpdate>>,
    peers: &Peers,
    options: SessionOptions,
    handle_open: impl FnMut(u32) -> io::Result<()>,
) -> io::Result<()> {
    let (read, write) = tokio::io::split(io);
    let keep_alive = options.keep_alive;
    let buffer_space = Arc::new(ReceiveBuffer::new(options));
    let activity = ReceiveActivity::default();
    let result = tokio::select! {
        result = read_frames(read, options.version, peers, &buffer_space, keep_alive.map(|_| &activity), handle_open) => result,
        result = write_frames(write, options.version, frames, updates, keep_alive.map(|settings| settings.ping_interval)) => result,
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
    version: Version,
    peers: &Peers,
    buffer_space: &Arc<ReceiveBuffer>,
    activity: Option<&ReceiveActivity>,
    mut handle_open: impl FnMut(u32) -> io::Result<()>,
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
        let [wire_version, command, low, high, a, b, c, d] = header;
        let length = u16::from_le_bytes([low, high]);
        let id = u32::from_le_bytes([a, b, c, d]);
        if wire_version != version as u8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported smux version",
            ));
        }
        match command {
            OPEN if length == 0 => handle_open(id)?,
            FIN if length == 0 => {
                if let Some(peer) = peers.lock().unwrap().get_mut(&id) {
                    peer.finish();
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
                let mut payload = [0; 8];
                read.read_exact(&mut payload).await?;
                let window = peers
                    .lock()
                    .unwrap()
                    .get(&id)
                    .and_then(|peer| peer.window.clone());
                if let Some(window) = window {
                    let [a, b, c, d, e, f, g, h] = payload;
                    let size = u32::from_le_bytes([e, f, g, h]);
                    if size > i32::MAX as u32 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid smux window",
                        ));
                    }
                    let mut peer = window.lock().unwrap();
                    peer.consumed = u32::from_le_bytes([a, b, c, d]);
                    peer.size = size;
                    let waiter = peer.waiter.take();
                    drop(peer);
                    if let Some(waiter) = waiter {
                        waiter.wake();
                    }
                }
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
    updates: Option<&mpsc::Sender<WindowUpdate>>,
    id: u32,
    options: SessionOptions,
) -> Option<SmuxStream> {
    let mut peers = peers.lock().unwrap();
    let Entry::Vacant(slot) = peers.entry(id) else {
        return None;
    };
    let (queue, receiver) = mpsc::unbounded_channel();
    let remote_finished = Arc::new(AtomicBool::new(false));
    let flow = updates.map(|updates| FlowControl {
        peer: Arc::new(Mutex::new(PeerWindow::new())),
        written: 0,
        consumed: 0,
        until_update: 0, // Advertise the stream window on the first read.
        window: options
            .receive_limit
            .map_or(DEFAULT_STREAM_BUFFER, |limit| limit.stream),
        updates: PollSender::new(updates.clone()),
    });
    slot.insert(Peer {
        queue: Some(queue),
        finished: remote_finished.clone(),
        window: flow.as_ref().map(|flow| flow.peer.clone()),
    });
    Some(SmuxStream {
        id,
        max_frame_size: options.max_frame_size,
        receiver,
        current: None,
        outgoing: PollSender::new(outgoing.clone()),
        local_finished: Arc::new(AtomicBool::new(false)),
        remote_finished,
        flow,
        flush: None,
        dirty: false,
    })
}

async fn write_frames(
    mut write: impl AsyncWrite + Unpin,
    version: Version,
    mut receiver: mpsc::Receiver<Outgoing>,
    mut updates: Option<mpsc::Receiver<WindowUpdate>>,
    ping_interval: Option<Duration>,
) -> io::Result<()> {
    let mut wire = Vec::with_capacity(8 + usize::from(DEFAULT_MAX_FRAME_SIZE.get()));
    let mut ping = ping_interval.map(periodic_timer);
    loop {
        let frame = tokio::select! {
            biased;
            _ = async {
                match &mut ping {
                    Some(ping) => ping.tick().await,
                    None => std::future::pending().await,
                }
            } => Some(Outgoing::Nop),
            Some(update) = async {
                match &mut updates {
                    Some(updates) => updates.recv().await,
                    None => std::future::pending().await,
                }
            } => Some(Outgoing::Update(update)),
            frame = receiver.recv() => frame,
        };
        let Some(frame) = frame else { break };
        let mut update_payload = [0; 8];
        let (command, id, data) = match frame {
            Outgoing::Open(id) => (OPEN, id, None),
            Outgoing::Data(id, ref data) => (DATA, id, Some(data.as_ref())),
            Outgoing::Fin(id) => (FIN, id, None),
            Outgoing::Nop => (NOP, 0, None),
            Outgoing::Update(update) => {
                update_payload[..4].copy_from_slice(&update.consumed.to_le_bytes());
                update_payload[4..].copy_from_slice(&update.window.to_le_bytes());
                (WINDOW_UPDATE, update.id, Some(update_payload.as_slice()))
            }
            Outgoing::Flush(complete) => {
                write.flush().await?;
                let _ = complete.send(());
                continue;
            }
        };
        let length = data.map_or(0, <[u8]>::len) as u16;
        wire.clear();
        wire.extend_from_slice(&[version as u8, command]);
        wire.extend_from_slice(&length.to_le_bytes());
        wire.extend_from_slice(&id.to_le_bytes());
        if let Some(data) = data {
            wire.extend_from_slice(data);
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
    flow: Option<FlowControl>,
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
        let stream = self.as_mut().get_mut();
        if stream.current.is_none() {
            stream.current = ready!(stream.receiver.poll_recv(cx));
        }
        if let Some(current) = &mut stream.current {
            let count = output.remaining().min(current.payload.len());
            if let Some(flow) = &mut stream.flow {
                ready!(flow.report_read(cx, stream.id, count as u32));
            }
            output.put_slice(&current.payload[..count]);
            current.payload.advance(count);
            current.buffer.release(count);
            if current.payload.is_empty() {
                stream.current = None;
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
        let mut count = input.len().min(usize::from(self.max_frame_size.get()));
        if let Some(flow) = &self.flow {
            count = count.min(ready!(flow.poll_credit(cx, &self.remote_finished))?);
        }
        ready!(self.send(cx, || Outgoing::Data(
            id,
            Bytes::copy_from_slice(&input[..count])
        )))?;
        if let Some(flow) = &mut self.flow {
            flow.written = flow.written.wrapping_add(count as u32);
        }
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
