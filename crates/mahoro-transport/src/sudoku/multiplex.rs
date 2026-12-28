//! Sudoku streams share a carrier while retaining their own receive queues and half-closes.

use std::collections::{HashMap, VecDeque, hash_map::Entry};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::time::{Instant, MissedTickBehavior, interval_at};
use tokio_util::sync::{CancellationToken, PollSemaphore};

const OPEN: u8 = 0x01;
const DATA: u8 = 0x02;
const CLOSE: u8 = 0x03;
const RESET: u8 = 0x04;
const PING: u8 = 0x05;
const PONG: u8 = 0x06;
const HEADER_LEN: usize = 9;
const RECEIVE_LIMIT: usize = 4 * 1024 * 1024;
const MAX_FRAME: usize = 256 * 1024;
const MAX_DATA: usize = 128 * 1024;
const KEEPALIVE: Duration = Duration::from_secs(15);
const COALESCE_MAX_PAYLOAD: usize = 4 * 1024;
const COALESCE_MAX_PENDING: usize = 64 * 1024;
const WRITE_QUEUE_SIZE: usize = MAX_FRAME + HEADER_LEN + COALESCE_MAX_PENDING;
const ACCEPT_BACKLOG: usize = 128;
const CONTROL_BACKLOG: usize = 1024;
const QUEUE_FULL: &str = "mux receive queue full";

#[cfg(test)]
mod tests;

#[derive(Clone)]
enum End {
    Eof,
    Error(io::ErrorKind, Arc<str>),
}

impl From<io::Error> for End {
    fn from(error: io::Error) -> Self {
        Self::Error(error.kind(), error.to_string().into())
    }
}

impl End {
    fn error(&self) -> io::Error {
        match self {
            Self::Eof => io::ErrorKind::BrokenPipe.into(),
            Self::Error(kind, message) => io::Error::new(*kind, message.to_string()),
        }
    }

    fn read(&self) -> io::Result<()> {
        match self {
            Self::Eof => Ok(()),
            Self::Error(..) => Err(self.error()),
        }
    }
}

struct Frame {
    command: u8,
    id: u32,
    payload: BytesMut,
}

enum Outgoing {
    Frame(u8, u32, Bytes, OwnedSemaphorePermit),
    Close(u32),
    Reset(u32, &'static str),
    Pong,
    Keepalive,
    Flush(oneshot::Sender<()>),
}

impl Frame {
    async fn read(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Self>> {
        let mut header = [0; HEADER_LEN];
        let count = reader.read(&mut header).await?;
        if count == 0 {
            return Ok(None);
        }
        reader.read_exact(&mut header[count..]).await?;
        let [command, a, b, c, d, e, f, g, h] = header;
        let id = u32::from_be_bytes([a, b, c, d]);
        let length = u32::from_be_bytes([e, f, g, h]) as usize;
        if length > MAX_FRAME {
            return Err(invalid(format!("invalid mux frame length: {length}")));
        }
        let mut payload = BytesMut::zeroed(length);
        reader.read_exact(&mut payload).await?;
        Ok(Some(Self {
            command,
            id,
            payload,
        }))
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn append_header(wire: &mut Vec<u8>, command: u8, id: u32, length: usize) {
    wire.push(command);
    wire.extend_from_slice(&id.to_be_bytes());
    wire.extend_from_slice(&(length as u32).to_be_bytes());
}

#[derive(Default)]
struct SessionState {
    streams: HashMap<u32, Peer>,
    next_id: u32,
    end: Option<End>,
}

struct Shared {
    state: Mutex<SessionState>,
    closed: CancellationToken,
    incoming: Option<Weak<Incoming>>,
    // One FIFO preserves wire order, including synchronous Drop. OPEN/DATA own byte
    // permits, flushes follow dirty frames, and control traffic has separate limits.
    outgoing: mpsc::UnboundedSender<Outgoing>,
    write_space: Arc<Semaphore>,
    queued_controls: AtomicUsize,
    control_space: Notify,
    wrote_since_tick: AtomicBool,
    pong_pending: AtomicBool,
    keepalive_pending: AtomicBool,
}

type Peer = Arc<Mutex<StreamState>>;

struct Incoming {
    queue: Mutex<VecDeque<(Stream, Bytes)>>,
    ready: Semaphore,
    space: Arc<Semaphore>,
}

impl Incoming {
    fn push(
        &self,
        shared: &Shared,
        handle: Arc<Handle>,
        id: u32,
        payload: Bytes,
    ) -> Result<(), &'static str> {
        {
            let mut session = shared.state.lock().unwrap();
            if session.end.is_some() {
                return Ok(());
            }
            let Entry::Vacant(slot) = session.streams.entry(id) else {
                return Err("stream already exists");
            };
            let mut queue = self.queue.lock().unwrap();
            if queue.len() == ACCEPT_BACKLOG {
                return Err(QUEUE_FULL);
            }
            let permit = self
                .space
                .clone()
                .try_acquire_many_owned(payload.len() as u32)
                .map_err(|_| QUEUE_FULL)?;
            let state = Arc::new(Mutex::new(StreamState {
                pending_space: Some(permit),
                ..StreamState::default()
            }));
            slot.insert(state.clone());
            queue.push_back((Stream::new(handle, id, state), payload));
        }
        self.ready.add_permits(1);
        Ok(())
    }
}

// The driver owns Shared. A separate handle lets the last user of a session stop it.
struct Handle(Arc<Shared>);

impl Drop for Handle {
    fn drop(&mut self) {
        self.0
            .finish(io::Error::from(io::ErrorKind::BrokenPipe).into());
    }
}

/// A Sudoku multiplex carrier with independent logical streams.
#[derive(Clone)]
pub struct Session {
    handle: Arc<Handle>,
    incoming: Option<Arc<Incoming>>,
}

impl Session {
    pub fn client(io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Self {
        Self::start(io, false)
    }

    pub fn server(io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Self {
        Self::start(io, true)
    }

    fn start(io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static, server: bool) -> Self {
        let (outgoing, receiver) = mpsc::unbounded_channel();
        let incoming = server.then(|| {
            Arc::new(Incoming {
                queue: Mutex::default(),
                ready: Semaphore::new(0),
                // Unaccepted streams share one receive window plus a full OPEN.
                space: Arc::new(Semaphore::new(RECEIVE_LIMIT + MAX_FRAME)),
            })
        });
        let shared = Arc::new(Shared {
            state: Mutex::default(),
            closed: CancellationToken::new(),
            incoming: incoming.as_ref().map(Arc::downgrade),
            outgoing,
            write_space: Arc::new(Semaphore::new(WRITE_QUEUE_SIZE)),
            queued_controls: AtomicUsize::new(0),
            control_space: Notify::new(),
            wrote_since_tick: AtomicBool::new(false),
            pong_pending: AtomicBool::new(false),
            keepalive_pending: AtomicBool::new(false),
        });
        let handle = Arc::new(Handle(shared.clone()));
        let weak = Arc::downgrade(&handle);
        tokio::spawn(async move {
            let (read, write) = tokio::io::split(io);
            let end = tokio::select! {
                () = shared.closed.cancelled() => return,
                read_result = read_frames(read, &shared, &weak) => match read_result {
                    Ok(()) => End::Eof,
                    Err(error) => error.into(),
                },
                write_result = write_frames(write, receiver, &shared) => match write_result {
                    Ok(()) => End::Eof,
                    Err(error) => error.into(),
                },
                () = shared.keepalive() => End::Eof,
            };
            shared.finish(end);
        });
        Self { handle, incoming }
    }

    /// Starts a stream carrying the caller's OPEN payload, usually a SOCKS address.
    pub async fn open(&self, payload: Bytes) -> io::Result<Stream> {
        if payload.len() > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("mux payload too large: {}", payload.len()),
            ));
        }
        let shared = &self.handle.0;
        let permit = shared
            .write_space
            .clone()
            .acquire_many_owned((HEADER_LEN + payload.len()) as u32)
            .await
            .map_err(|_| shared.closed_error())?;
        let (id, state) = {
            let mut session = shared.state.lock().unwrap();
            if let Some(end) = &session.end {
                return Err(end.error());
            }
            let id = loop {
                session.next_id = session.next_id.wrapping_add(1).max(1);
                if !session.streams.contains_key(&session.next_id) {
                    break session.next_id;
                }
            };
            let state = Peer::default();
            session.streams.insert(id, state.clone());
            (id, state)
        };
        let mut stream = Stream::new(self.handle.clone(), id, state);
        shared.send(Outgoing::Frame(OPEN, id, payload, permit))?;
        stream.dirty = true;
        stream.flush().await?;
        Ok(stream)
    }

    /// Accepts the next logical stream and its complete OPEN payload.
    pub async fn accept(&self) -> io::Result<(Stream, Bytes)> {
        let shared = &self.handle.0;
        let incoming = self.incoming.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "accept is not supported on client sessions",
            )
        })?;
        incoming
            .ready
            .acquire()
            .await
            .map_err(|_| shared.closed_error())?
            .forget();
        let event = incoming.queue.lock().unwrap().pop_front();
        let (stream, payload) = event.ok_or_else(|| shared.closed_error())?;
        stream.state.lock().unwrap().pending_space = None;
        Ok((stream, payload))
    }

    pub fn close(&self) {
        self.handle
            .0
            .finish(io::Error::from(io::ErrorKind::BrokenPipe).into());
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.handle.0.closed.is_cancelled()
    }

    pub async fn closed(&self) {
        self.handle.0.closed.cancelled().await;
    }
}

impl Shared {
    fn peer(&self, id: u32) -> Option<Peer> {
        self.state.lock().unwrap().streams.get(&id).cloned()
    }

    fn remove(&self, id: u32, peer: &Peer) {
        let mut state = self.state.lock().unwrap();
        if let Entry::Occupied(entry) = state.streams.entry(id)
            && Arc::ptr_eq(entry.get(), peer)
        {
            entry.remove();
        }
    }

    fn closed_error(&self) -> io::Error {
        self.state
            .lock()
            .unwrap()
            .end
            .as_ref()
            .map_or_else(|| io::ErrorKind::BrokenPipe.into(), End::error)
    }

    fn finish(&self, end: End) {
        let peers = {
            let mut session = self.state.lock().unwrap();
            if session.end.is_some() {
                return;
            }
            session.end = Some(end.clone());
            std::mem::take(&mut session.streams)
        };
        self.write_space.close();
        for peer in peers.into_values() {
            finish_stream(&peer, end.clone());
        }
        if let Some(incoming) = self.incoming.as_ref().and_then(Weak::upgrade) {
            incoming.ready.close();
            let pending = std::mem::take(&mut *incoming.queue.lock().unwrap());
            drop(pending);
        }
        self.closed.cancel();
    }

    fn send(&self, item: Outgoing) -> io::Result<()> {
        if matches!(item, Outgoing::Close(_) | Outgoing::Reset(..)) {
            self.queued_controls.fetch_add(1, Relaxed);
        }
        self.outgoing.send(item).map_err(|_| self.closed_error())?;
        if !self.wrote_since_tick.load(Relaxed) {
            self.wrote_since_tick.store(true, Relaxed);
        }
        Ok(())
    }

    fn took_control(&self) {
        if self.queued_controls.fetch_sub(1, Relaxed) == CONTROL_BACKLOG {
            self.control_space.notify_one();
        }
    }

    async fn keepalive(&self) {
        let mut tick = interval_at(Instant::now() + KEEPALIVE, KEEPALIVE);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            // DATA on reserved stream zero keeps compatibility with v0.4.7 peers.
            if !self.wrote_since_tick.swap(false, Relaxed)
                && !self.keepalive_pending.swap(true, Relaxed)
                && self.outgoing.send(Outgoing::Keepalive).is_err()
            {
                return;
            }
        }
    }
}

async fn read_frames(
    mut reader: impl AsyncRead + Unpin,
    shared: &Shared,
    handle: &Weak<Handle>,
) -> io::Result<()> {
    while let Some(Frame {
        command,
        id,
        payload,
    }) = Frame::read(&mut reader).await?
    {
        match command {
            PING | PONG => {
                if id != 0 || !payload.is_empty() {
                    return Err(invalid(if command == PING {
                        "invalid mux ping frame"
                    } else {
                        "invalid mux pong frame"
                    }));
                }
                if command == PING && !shared.pong_pending.swap(true, Relaxed) {
                    shared.send(Outgoing::Pong)?;
                }
            }
            OPEN => {
                // Only OPEN can generate an unlimited sequence of controls. Each
                // existing stream can still retire without blocking Drop or DATA.
                while shared.queued_controls.load(Relaxed) >= CONTROL_BACKLOG {
                    shared.control_space.notified().await;
                }
                let Some(incoming) = &shared.incoming else {
                    shared.send(Outgoing::Reset(id, "unexpected open"))?;
                    continue;
                };
                if id == 0 {
                    shared.send(Outgoing::Reset(id, "invalid stream id"))?;
                    continue;
                }
                let Some(incoming) = incoming.upgrade() else {
                    if shared.peer(id).is_some() {
                        shared.send(Outgoing::Reset(id, "stream already exists"))?;
                    } else {
                        shared.send(Outgoing::Close(id))?;
                    }
                    continue;
                };
                let Some(handle) = handle.upgrade() else {
                    return Ok(());
                };
                if let Err(reason) = incoming.push(shared, handle, id, payload.freeze()) {
                    shared.send(Outgoing::Reset(id, reason))?;
                }
            }
            DATA if !payload.is_empty() => {
                if let Some(peer) = shared.peer(id)
                    && !enqueue(&peer, payload)
                {
                    finish_stream(
                        &peer,
                        End::Error(io::ErrorKind::ConnectionReset, QUEUE_FULL.into()),
                    );
                    shared.remove(id, &peer);
                    shared.send(Outgoing::Reset(id, QUEUE_FULL))?;
                }
            }
            DATA => {}
            CLOSE => {
                if let Some(peer) = shared.peer(id) {
                    let (waker, remove) = {
                        let mut state = peer.lock().unwrap();
                        state.remote_write_closed = true;
                        (state.reader.take(), state.local_write_closed)
                    };
                    if let Some(waker) = waker {
                        waker.wake();
                    }
                    if remove {
                        shared.remove(id, &peer);
                    }
                }
            }
            RESET => {
                if let Some(peer) = shared.peer(id) {
                    let message = String::from_utf8_lossy(&payload);
                    let message = message.trim_matches([' ', '\n', '\r', '\t']);
                    let message = if message.is_empty() { "reset" } else { message };
                    finish_stream(
                        &peer,
                        End::Error(io::ErrorKind::ConnectionReset, message.into()),
                    );
                    shared.remove(id, &peer);
                }
            }
            _ => return Err(invalid(format!("unknown mux frame type: {command}"))),
        }
    }
    Ok(())
}

async fn write_frames(
    mut writer: impl AsyncWrite + Unpin,
    mut frames: mpsc::UnboundedReceiver<Outgoing>,
    shared: &Shared,
) -> io::Result<()> {
    let mut batch = Vec::new();
    'batch: while let Some(mut outgoing) = frames.recv().await {
        loop {
            match outgoing {
                Outgoing::Frame(command, id, payload, _permit) => {
                    append_header(&mut batch, command, id, payload.len());
                    if payload.len() > COALESCE_MAX_PAYLOAD {
                        writer.write_all(&batch).await?;
                        batch.clear();
                        writer.write_all(&payload).await?;
                        writer.flush().await?;
                        continue 'batch;
                    }
                    batch.extend_from_slice(&payload);
                }
                Outgoing::Close(id) => {
                    shared.took_control();
                    append_header(&mut batch, CLOSE, id, 0);
                }
                Outgoing::Reset(id, message) => {
                    shared.took_control();
                    append_header(&mut batch, RESET, id, message.len());
                    batch.extend_from_slice(message.as_bytes());
                    append_header(&mut batch, CLOSE, id, 0);
                }
                Outgoing::Pong => {
                    shared.pong_pending.store(false, Relaxed);
                    append_header(&mut batch, PONG, 0, 0);
                }
                Outgoing::Keepalive => {
                    shared.keepalive_pending.store(false, Relaxed);
                    append_header(&mut batch, DATA, 0, 0);
                }
                Outgoing::Flush(ack) => {
                    writer.write_all(&batch).await?;
                    batch.clear();
                    writer.flush().await?;
                    let _ = ack.send(());
                    continue 'batch;
                }
            }
            if batch.len() >= COALESCE_MAX_PENDING {
                break;
            }
            match frames.try_recv() {
                Ok(next) => outgoing = next,
                Err(_) => break,
            }
        }
        writer.write_all(&batch).await?;
        batch.clear();
        writer.flush().await?;
    }
    Ok(())
}

#[derive(Default)]
struct StreamState {
    queue: VecDeque<BytesMut>,
    queued_bytes: usize,
    pending_space: Option<OwnedSemaphorePermit>,
    write_space: Option<PollSemaphore>,
    end: Option<End>,
    local_read_closed: bool,
    local_write_closed: bool,
    remote_write_closed: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

fn finish_stream(peer: &Peer, end: End) {
    let (reader, writer, space) = {
        let mut state = peer.lock().unwrap();
        if state.end.is_none() {
            state.end = Some(end);
        }
        (
            state.reader.take(),
            state.writer.take(),
            state.write_space.take(),
        )
    };
    // A canceled write may never poll again to release its semaphore reservation.
    drop(space);
    for waker in [reader, writer].into_iter().flatten() {
        waker.wake();
    }
}

fn enqueue(peer: &Peer, data: BytesMut) -> bool {
    let waker = {
        let mut state = peer.lock().unwrap();
        if state.end.is_some() || state.local_read_closed || state.remote_write_closed {
            return true;
        }
        if state.queued_bytes + data.len() > RECEIVE_LIMIT {
            return false;
        }
        if let Some(pending) = &mut state.pending_space {
            let Ok(permit) = pending
                .semaphore()
                .clone()
                .try_acquire_many_owned(data.len() as u32)
            else {
                return false;
            };
            pending.merge(permit);
        }
        state.queued_bytes += data.len();
        // Tiny frames must not turn a byte window into millions of allocations.
        if let Some(tail) = state.queue.back_mut()
            && tail.len() + data.len() <= COALESCE_MAX_PAYLOAD
        {
            tail.extend_from_slice(&data);
        } else {
            state.queue.push_back(data);
        }
        state.reader.take()
    };
    if let Some(waker) = waker {
        waker.wake();
    }
    true
}

/// One bidirectional logical stream. Shutdown sends CLOSE for the write half only.
pub struct Stream {
    handle: Arc<Handle>,
    id: u32,
    state: Peer,
    flush: Option<oneshot::Receiver<()>>,
    dirty: bool,
}

impl Stream {
    fn new(handle: Arc<Handle>, id: u32, state: Peer) -> Self {
        Self {
            handle,
            id,
            state,
            flush: None,
            dirty: false,
        }
    }

    fn register_writer(state: &mut StreamState, cx: &mut Context<'_>) {
        match &mut state.writer {
            Some(waker) => waker.clone_from(cx.waker()),
            None => state.writer = Some(cx.waker().clone()),
        }
    }

    /// Discards unread bytes and stops receiving without closing the write half.
    pub fn close_read(&self) {
        let (waker, remove) = {
            let mut state = self.state.lock().unwrap();
            if state.local_read_closed {
                return;
            }
            state.local_read_closed = true;
            state.queue = VecDeque::new();
            state.queued_bytes = 0;
            (state.reader.take(), state.local_write_closed)
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        if remove {
            self.handle.0.remove(self.id, &self.state);
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let send_close = {
            let mut state = self.state.lock().unwrap();
            let send_close = !state.local_write_closed && state.end.is_none();
            state.local_read_closed = true;
            state.local_write_closed = true;
            state.queue.clear();
            state.queued_bytes = 0;
            state.reader = None;
            state.writer = None;
            send_close
        };
        let shared = &self.handle.0;
        if send_close {
            let _ = shared.send(Outgoing::Close(self.id));
        }
        shared.remove(self.id, &self.state);
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut state = self.state.lock().unwrap();
        if let Some(bytes) = state.queue.front_mut() {
            let count = bytes.len().min(output.remaining());
            output.put_slice(&bytes[..count]);
            bytes.advance(count);
            if bytes.is_empty() {
                state.queue.pop_front();
            }
            state.queued_bytes -= count;
            return Poll::Ready(Ok(()));
        }
        if let Some(end) = &state.end {
            return Poll::Ready(end.read());
        }
        if state.local_read_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if state.remote_write_closed {
            return Poll::Ready(Ok(()));
        }
        match &mut state.reader {
            Some(waker) => waker.clone_from(cx.waker()),
            None => state.reader = Some(cx.waker().clone()),
        }
        Poll::Pending
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.as_mut().get_mut();
        let shared = &this.handle.0;
        let count = input.len().min(MAX_DATA);
        {
            let mut state = this.state.lock().unwrap();
            if let Some(end) = &state.end {
                return Poll::Ready(Err(end.error()));
            }
            if state.local_write_closed {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let space = state
                .write_space
                .get_or_insert_with(|| PollSemaphore::new(shared.write_space.clone()));
            let permit = match space.poll_acquire_many(cx, (HEADER_LEN + count) as u32) {
                Poll::Ready(permit) => permit.ok_or_else(|| shared.closed_error())?,
                Poll::Pending => {
                    Self::register_writer(&mut state, cx);
                    return Poll::Pending;
                }
            };
            state.writer = None;
            let data = Bytes::copy_from_slice(&input[..count]);
            shared.send(Outgoing::Frame(DATA, this.id, data, permit))?;
        }
        this.dirty = true;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let mut state = self.state.lock().unwrap();
            state.write_space = None;
            state.writer = None;
        }
        loop {
            if let Some(ack) = &mut self.flush {
                let result = match Pin::new(ack).poll(cx) {
                    Poll::Ready(result) => result,
                    Poll::Pending => {
                        let mut state = self.state.lock().unwrap();
                        if let Some(end) = &state.end {
                            let error = end.error();
                            drop(state);
                            self.flush = None;
                            return Poll::Ready(Err(error));
                        }
                        Self::register_writer(&mut state, cx);
                        return Poll::Pending;
                    }
                };
                self.flush = None;
                result.map_err(|_| self.handle.0.closed_error())?;
            }
            if !self.dirty {
                return Poll::Ready(Ok(()));
            }
            let (send, ack) = oneshot::channel();
            self.handle
                .0
                .outgoing
                .send(Outgoing::Flush(send))
                .map_err(|_| self.handle.0.closed_error())?;
            self.flush = Some(ack);
            self.dirty = false;
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let (send_close, remove) = {
            let mut state = self.state.lock().unwrap();
            let send_close = !state.local_write_closed && state.end.is_none();
            state.local_write_closed = true;
            (
                send_close,
                state.remote_write_closed || state.local_read_closed,
            )
        };
        if remove {
            self.handle.0.remove(self.id, &self.state);
        }
        if send_close {
            self.handle.0.send(Outgoing::Close(self.id))?;
            self.dirty = true;
        }
        self.poll_flush(cx)
    }
}
