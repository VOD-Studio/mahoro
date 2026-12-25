//! `tsumux` stream and datagram multiplexer for Sudoku v2 (`tsudoku`).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc};

const FRAME_DATA: u8 = 0x00;
const FRAME_OPEN: u8 = 0x01;
const FRAME_FIN: u8 = 0x02;
const FRAME_RESET: u8 = 0x03;
const FRAME_WINDOW: u8 = 0x04;
const FRAME_DGRAM: u8 = 0x05;
const FRAME_PING: u8 = 0x06;
const FRAME_PONG: u8 = 0x07;

/// Reliable byte stream (TCP).
pub const KIND_STREAM: u8 = 0x00;
/// Unreliable datagram association (UDP).
pub const KIND_DATAGRAM: u8 = 0x01;
/// Reverse-proxy name exposure (unused by proxy forwarding).
pub const KIND_EXPOSE: u8 = 0x02;

const HEADER_SIZE: usize = 7;
const MAX_PAYLOAD: usize = 16 << 10;

/// Largest single datagram carried by a `tsumux` datagram stream.
pub const MAX_DATAGRAM: usize = MAX_PAYLOAD;

const INITIAL_WINDOW: usize = 256 << 10;
const MAX_WINDOW: usize = 16 << 20;
const BATCH_SIZE: usize = 64 << 10;
const DGRAM_QUEUE: usize = 64 << 10;
const MAX_URGENT: usize = 1 << 20;
const ACCEPT_BACKLOG: usize = 256;
const DGRAM_BACKLOG: usize = 128;

const TICK_MIN: Duration = Duration::from_secs(10);
const PROBE_AFTER_NS: i64 = 10_000_000_000;
const SILENT_PING_NS: i64 = 120_000_000_000;
const PONG_TIMEOUT_NS: i64 = 30_000_000_000;
const RETIRE_AFTER_NS: i64 = 60_000_000_000;

fn closed_err() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "mux: session closed")
}

fn reset_err() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "mux: stream reset")
}

fn protocol_err() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "mux: protocol violation")
}

fn silent_err() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "mux: no reply from the peer")
}

fn write_closed_err() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "mux: write after CloseWrite")
}

fn nanotime() -> i64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let start = START.get_or_init(Instant::now);
    // Offset by 1 hour so nanotime is never 0 (which means "never").
    start.elapsed().as_nanos() as i64 + 3_600_000_000_000
}

fn append_frame(buf: &mut Vec<u8>, typ: u8, id: u32, p: &[u8], q: &[u8]) {
    buf.push(typ);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&((p.len() + q.len()) as u16).to_be_bytes());
    buf.extend_from_slice(p);
    buf.extend_from_slice(q);
}

/// Multiplexed Sudoku v2 session.
#[derive(Clone)]
pub struct MuxSession {
    inner: Arc<SessionInner>,
}

struct SessionInner {
    client: bool,
    state: Mutex<SessionState>,
    write: Mutex<WriteQueue>,
    wake_write: Notify,
    done_notify: Notify,
    rtt: AtomicI64,
    last_recv: AtomicI64,
    pinged: AtomicI64,
    busy: AtomicBool,
    closing: AtomicI64,
    accept_tx: Option<mpsc::Sender<MuxStream>>,
}

struct SessionState {
    streams: HashMap<u32, Arc<StreamInner>>,
    next_id: u32,
    err: Option<String>,
    retired: bool,
    empty: i64,
}

struct WriteQueue {
    urgent: Vec<u8>,
    ready: VecDeque<Arc<StreamInner>>,
}

/// Server-side acceptor paired with a [`MuxSession`].
pub struct MuxAcceptor {
    rx: mpsc::Receiver<MuxStream>,
    session: MuxSession,
}

impl MuxAcceptor {
    pub async fn accept(&mut self) -> io::Result<MuxStream> {
        match self.rx.recv().await {
            Some(stream) => Ok(stream),
            None => Err(self.session.error_or_closed()),
        }
    }

    pub fn session(&self) -> &MuxSession {
        &self.session
    }
}

impl MuxSession {
    /// Creates a client-side `tsumux` session (odd stream IDs).
    pub fn client<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static>(conn: IO) -> Self {
        let (session, _) = Self::spawn(conn, true, false);
        session
    }

    /// Creates a server-side `tsumux` session (even stream IDs, accepts peer streams).
    pub fn server<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        conn: IO,
    ) -> (Self, MuxAcceptor) {
        let (session, rx) = Self::spawn(conn, false, true);
        let acceptor = MuxAcceptor {
            rx: rx.expect("server accepts"),
            session: session.clone(),
        };
        (session, acceptor)
    }

    fn spawn<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        conn: IO,
        client: bool,
        accept: bool,
    ) -> (Self, Option<mpsc::Receiver<MuxStream>>) {
        let (accept_tx, accept_rx) = if accept {
            let (tx, rx) = mpsc::channel(ACCEPT_BACKLOG);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let now = nanotime();
        let inner = Arc::new(SessionInner {
            client,
            state: Mutex::new(SessionState {
                streams: HashMap::new(),
                next_id: if client { 1 } else { 2 },
                err: None,
                retired: false,
                empty: now,
            }),
            write: Mutex::new(WriteQueue {
                urgent: Vec::new(),
                ready: VecDeque::new(),
            }),
            wake_write: Notify::new(),
            done_notify: Notify::new(),
            rtt: AtomicI64::new(0),
            last_recv: AtomicI64::new(now),
            pinged: AtomicI64::new(0),
            busy: AtomicBool::new(false),
            closing: AtomicI64::new(0),
            accept_tx,
        });

        let (reader, writer) = tokio::io::split(conn);
        tokio::spawn(read_loop(inner.clone(), reader));
        tokio::spawn(write_loop(inner.clone(), writer));
        tokio::spawn(keepalive_loop(inner.clone()));

        (Self { inner }, accept_rx)
    }

    /// Opens a new multiplexed stream of `kind` (`KIND_STREAM` or `KIND_DATAGRAM`)
    /// with target `addr` bytes (SOCKS5-encoded for TCP, empty for UDP).
    pub fn open(&self, kind: u8, addr: &[u8]) -> io::Result<MuxStream> {
        let now = nanotime();
        let (stream, id) = {
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let retired = self.inner.retire_locked(&mut st, now);
            if st.err.is_some() || retired {
                let end = st.err.is_none() && st.streams.is_empty();
                let err = st
                    .err
                    .as_ref()
                    .map(|msg| io::Error::new(io::ErrorKind::BrokenPipe, msg.clone()))
                    .unwrap_or_else(closed_err);
                drop(st);
                if end {
                    self.inner.end();
                }
                return Err(err);
            }
            let id = st.next_id;
            st.next_id = st.next_id.wrapping_add(2);
            let stream = Arc::new(StreamInner::new(self.inner.clone(), id, kind, Vec::new()));
            st.streams.insert(id, stream.clone());
            (stream, id)
        };
        self.inner.control(FRAME_OPEN, id, &[kind], addr);
        Ok(MuxStream {
            inner: stream,
            dropped_closed: false,
        })
    }

    pub fn is_closed(&self) -> bool {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .err
            .is_some()
    }

    pub fn same_session(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    pub fn close(&self) {
        self.inner.fail(closed_err());
    }

    fn error_or_closed(&self) -> io::Error {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .err
            .as_ref()
            .map(|msg| io::Error::new(io::ErrorKind::BrokenPipe, msg.clone()))
            .unwrap_or_else(closed_err)
    }
}

impl SessionInner {
    fn fail(&self, err: io::Error) {
        let streams: Vec<Arc<StreamInner>> = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.err.is_some() {
                return;
            }
            st.err = Some(err.to_string());
            st.streams.values().cloned().collect()
        };
        for stream in streams {
            stream.session_failed(&err);
        }
        self.done_notify.notify_waiters();
        self.wake_write.notify_one();
    }

    fn is_done(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .err
            .is_some()
    }

    fn retire_locked(&self, st: &mut SessionState, now: i64) -> bool {
        if self.client
            && !st.retired
            && (now - self.last_recv.load(Ordering::Relaxed) > RETIRE_AFTER_NS
                || (st.streams.is_empty() && now - st.empty > RETIRE_AFTER_NS))
        {
            st.retired = true;
        }
        st.retired
    }

    fn remove(&self, id: u32) {
        let end = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.streams.remove(&id);
            if st.streams.is_empty() {
                st.empty = nanotime();
            }
            st.retired && st.streams.is_empty()
        };
        if end {
            self.end();
        }
    }

    fn end(&self) {
        let now = nanotime();
        if self
            .closing
            .compare_exchange(0, now, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.send_ping(now);
        }
    }

    fn control(&self, typ: u8, id: u32, a: &[u8], b: &[u8]) {
        let abusive = {
            let mut w = self
                .write
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            append_frame(&mut w.urgent, typ, id, a, b);
            w.urgent.len() > MAX_URGENT
        };
        if abusive {
            self.fail(protocol_err());
        }
        self.wake_write.notify_one();
    }

    fn datagram(&self, id: u32, payload: &[u8]) {
        {
            let mut w = self
                .write
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if w.urgent.len() < DGRAM_QUEUE {
                append_frame(&mut w.urgent, FRAME_DGRAM, id, payload, &[]);
            }
        }
        self.wake_write.notify_one();
    }

    fn schedule(&self, stream: &Arc<StreamInner>) {
        let mut w = self
            .write
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !stream.queued.swap(true, Ordering::AcqRel) {
            w.ready.push_back(stream.clone());
        }
        drop(w);
        self.wake_write.notify_one();
    }

    fn probe(&self) {
        let now = nanotime();
        if self.pinged.load(Ordering::Relaxed) == 0
            || now - self.last_recv.load(Ordering::Relaxed) > PROBE_AFTER_NS
        {
            self.ping(now);
        }
    }

    fn ping(&self, now: i64) {
        if self.pinged.load(Ordering::Relaxed) <= self.last_recv.load(Ordering::Relaxed) {
            self.send_ping(now);
        }
    }

    fn send_ping(&self, now: i64) {
        self.pinged.store(now, Ordering::Relaxed);
        self.control(FRAME_PING, 0, &(now as u64).to_be_bytes(), &[]);
    }

    fn sample_rtt(&self, delta_ns: i64) {
        let mut d = delta_ns.max(1);
        let old = self.rtt.load(Ordering::Relaxed);
        if old != 0 {
            d = (7 * old + d) / 8;
        }
        self.rtt.store(d, Ordering::Relaxed);
    }

    fn batch(&self, buf: &mut Vec<u8>) {
        let mut w = self
            .write
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        buf.extend_from_slice(&w.urgent);
        w.urgent.clear();
        let end = buf.len() + BATCH_SIZE;
        while buf.len() < end {
            let Some(stream) = w.ready.pop_front() else {
                break;
            };
            let more = stream.take(buf);
            if more {
                w.ready.push_back(stream);
            } else {
                stream.queued.store(false, Ordering::Release);
            }
        }
    }

    fn handle_frame(self: &Arc<Self>, typ: u8, id: u32, payload: &[u8]) -> io::Result<()> {
        if typ != FRAME_PING && typ != FRAME_PONG && !self.busy.load(Ordering::Relaxed) {
            self.busy.store(true, Ordering::Relaxed);
        }
        match typ {
            FRAME_PING => {
                self.control(FRAME_PONG, 0, payload, &[]);
                return Ok(());
            }
            FRAME_PONG => {
                if payload.len() == 8 {
                    let t = u64::from_be_bytes(payload.try_into().expect("8 bytes")) as i64;
                    self.sample_rtt(nanotime().saturating_sub(t));
                    if t == self.closing.load(Ordering::Relaxed) {
                        return Err(closed_err());
                    }
                }
                return Ok(());
            }
            FRAME_OPEN => {
                let Some(accept_tx) = &self.accept_tx else {
                    return Err(protocol_err());
                };
                if payload.is_empty() {
                    return Err(protocol_err());
                }
                let stream = {
                    let mut st = self
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if (id & 1) == (st.next_id & 1) || st.streams.contains_key(&id) {
                        return Err(protocol_err());
                    }
                    let stream = Arc::new(StreamInner::new(
                        self.clone(),
                        id,
                        payload[0],
                        payload[1..].to_vec(),
                    ));
                    st.streams.insert(id, stream.clone());
                    stream
                };
                if accept_tx
                    .try_send(MuxStream {
                        inner: stream.clone(),
                        dropped_closed: false,
                    })
                    .is_err()
                {
                    stream.abort();
                    self.control(FRAME_RESET, id, &[], &[]);
                }
                return Ok(());
            }
            _ => {}
        }
        if typ >= 0x80 {
            return Ok(());
        }
        if typ > FRAME_PONG {
            return Err(protocol_err());
        }
        let stream = {
            let st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.streams.get(&id).cloned()
        };
        let Some(stream) = stream else {
            return Ok(());
        };
        match typ {
            FRAME_DATA => stream.receive(payload)?,
            FRAME_FIN => stream.receive_fin(),
            FRAME_RESET => stream.abort(),
            FRAME_WINDOW => {
                if payload.len() != 4 {
                    return Err(protocol_err());
                }
                let inc = u32::from_be_bytes(payload.try_into().expect("4 bytes")) as usize;
                stream.add_credit(inc);
            }
            FRAME_DGRAM => stream.receive_dgram(payload),
            _ => {}
        }
        Ok(())
    }
}

async fn read_loop<R: AsyncRead + Unpin>(session: Arc<SessionInner>, mut reader: R) {
    let mut header = [0u8; HEADER_SIZE];
    let mut payload = Vec::new();
    loop {
        if let Err(err) = reader.read_exact(&mut header).await {
            session.fail(err);
            return;
        }
        let typ = header[0];
        let id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
        let len = usize::from(u16::from_be_bytes([header[5], header[6]]));
        if len > MAX_PAYLOAD {
            session.fail(protocol_err());
            return;
        }
        payload.resize(len, 0);
        if len > 0
            && let Err(err) = reader.read_exact(&mut payload).await
        {
            session.fail(err);
            return;
        }
        session.last_recv.store(nanotime(), Ordering::Relaxed);
        if let Err(err) = session.handle_frame(typ, id, &payload) {
            session.fail(err);
            return;
        }
    }
}

async fn write_loop<W: AsyncWrite + Unpin>(session: Arc<SessionInner>, mut writer: W) {
    let mut buf = Vec::new();
    loop {
        let mut wake = std::pin::pin!(session.wake_write.notified());
        wake.as_mut().enable();
        let mut done = std::pin::pin!(session.done_notify.notified());
        done.as_mut().enable();
        if session.is_done() {
            let _ = writer.shutdown().await;
            return;
        }
        buf.clear();
        session.batch(&mut buf);
        if buf.is_empty() {
            tokio::select! {
                () = wake => {}
                () = done => {
                    let _ = writer.shutdown().await;
                    return;
                }
            }
            if session.is_done() {
                let _ = writer.shutdown().await;
                return;
            }
            session.probe();
            buf.clear();
            session.batch(&mut buf);
        } else {
            session.probe();
        }
        while !buf.is_empty() {
            if let Err(err) = writer.write_all(&buf).await {
                session.fail(err);
                return;
            }
            if let Err(err) = writer.flush().await {
                session.fail(err);
                return;
            }
            buf.clear();
            session.batch(&mut buf);
        }
        if buf.capacity() > 4 * BATCH_SIZE {
            buf = Vec::new();
        }
    }
}

async fn keepalive_loop(session: Arc<SessionInner>) {
    loop {
        let mut r = [0u8; 8];
        let _ = getrandom::fill(&mut r);
        let jitter_ms = u64::from_le_bytes(r) % (TICK_MIN.as_millis() as u64);
        let delay = TICK_MIN + Duration::from_millis(jitter_ms);
        let done = session.done_notify.notified();
        if session.is_done() {
            return;
        }
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = done => return,
        }
        if session.is_done() {
            return;
        }
        let now = nanotime();
        let recv = session.last_recv.load(Ordering::Relaxed);
        let pinged = session.pinged.load(Ordering::Relaxed);
        if pinged > recv && now - pinged > PONG_TIMEOUT_NS {
            session.fail(silent_err());
            return;
        }
        if session.busy.swap(false, Ordering::Relaxed) || now - recv > SILENT_PING_NS {
            session.ping(now);
        }
        if session.client {
            let end = {
                let mut st = session
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                st.err.is_none() && session.retire_locked(&mut st, now) && st.streams.is_empty()
            };
            if end {
                session.end();
            }
        }
    }
}

/// One multiplexed stream (reliable TCP byte stream or unreliable UDP datagram stream).
pub struct MuxStream {
    inner: Arc<StreamInner>,
    dropped_closed: bool,
}

struct StreamInner {
    session: Arc<SessionInner>,
    id: u32,
    kind: u8,
    addr: Vec<u8>,
    queued: AtomicBool,
    state: Mutex<StreamState>,
}

struct StreamState {
    buf: Vec<u8>,
    off: usize,
    unacked: usize,
    window: usize,
    epoch: Instant,
    credit: usize,
    out: VecDeque<u8>,
    fin_pending: bool,
    rerr: Option<io::ErrorKind>,
    rerr_msg: Option<String>,
    werr: Option<io::ErrorKind>,
    werr_msg: Option<String>,
    fin_sent: bool,
    fin_recv: bool,
    closed: bool,
    dgrams: VecDeque<Vec<u8>>,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

impl StreamInner {
    fn new(session: Arc<SessionInner>, id: u32, kind: u8, addr: Vec<u8>) -> Self {
        Self {
            session,
            id,
            kind,
            addr,
            queued: AtomicBool::new(false),
            state: Mutex::new(StreamState {
                buf: Vec::new(),
                off: 0,
                unacked: 0,
                window: INITIAL_WINDOW,
                epoch: Instant::now(),
                credit: INITIAL_WINDOW,
                out: VecDeque::new(),
                fin_pending: false,
                rerr: None,
                rerr_msg: None,
                werr: None,
                werr_msg: None,
                fin_sent: false,
                fin_recv: false,
                closed: false,
                dgrams: VecDeque::new(),
                read_waker: None,
                write_waker: None,
            }),
        }
    }

    fn take(&self, buf: &mut Vec<u8>) -> bool {
        let mut send_fin = false;
        let mut remove_done = false;
        let more = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let n = st.out.len().min(st.credit).min(MAX_PAYLOAD);
            if n > 0 {
                let (first, second) = st.out.as_slices();
                if first.len() >= n {
                    append_frame(buf, FRAME_DATA, self.id, &first[..n], &[]);
                } else {
                    let rem = n - first.len();
                    append_frame(buf, FRAME_DATA, self.id, first, &second[..rem]);
                }
                st.out.drain(..n);
                st.credit -= n;
                if let Some(waker) = st.write_waker.take() {
                    waker.wake();
                }
            }
            if st.out.is_empty() && st.fin_pending && !st.fin_sent {
                st.fin_pending = false;
                st.fin_sent = true;
                send_fin = true;
                remove_done = st.fin_recv;
                if let Some(waker) = st.write_waker.take() {
                    waker.wake();
                }
            }
            !st.out.is_empty() && st.credit > 0
        };
        if send_fin {
            append_frame(buf, FRAME_FIN, self.id, &[], &[]);
        }
        if remove_done {
            self.session.remove(self.id);
        }
        more
    }

    fn receive(&self, payload: &[u8]) -> io::Result<()> {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.closed {
            return Ok(());
        }
        if st.fin_recv || (st.buf.len() - st.off) + payload.len() > st.window {
            return Err(protocol_err());
        }
        if st.off > 0 && st.buf.len() + payload.len() > st.buf.capacity() {
            let off = st.off;
            let unread = st.buf.len() - off;
            st.buf.copy_within(off.., 0);
            st.buf.truncate(unread);
            st.off = 0;
        }
        st.buf.extend_from_slice(payload);
        if let Some(waker) = st.read_waker.take() {
            waker.wake();
        }
        Ok(())
    }

    fn receive_fin(&self) {
        let done = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.fin_recv = true;
            if st.rerr.is_none() {
                st.rerr = Some(io::ErrorKind::UnexpectedEof);
                st.rerr_msg = None; // signals clean EOF
            }
            if let Some(waker) = st.read_waker.take() {
                waker.wake();
            }
            st.fin_sent
        };
        if done {
            self.session.remove(self.id);
        }
    }

    fn add_credit(self: &Arc<Self>, inc: usize) {
        let pending = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.credit = st.credit.saturating_add(inc);
            if let Some(waker) = st.write_waker.take() {
                waker.wake();
            }
            !st.out.is_empty()
        };
        if pending {
            self.session.schedule(self);
        }
    }

    fn abort(&self) {
        {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.end(io::ErrorKind::ConnectionReset, "mux: stream reset");
        }
        self.session.remove(self.id);
    }

    fn session_failed(&self, err: &io::Error) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.end(err.kind(), &err.to_string());
    }

    fn receive_dgram(&self, payload: &[u8]) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !st.closed && st.dgrams.len() < DGRAM_BACKLOG {
            st.dgrams.push_back(payload.to_vec());
            if let Some(waker) = st.read_waker.take() {
                waker.wake();
            }
        }
    }

    fn close_internal(&self) {
        let (graceful, fin_sent) = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.closed {
                return;
            }
            st.closed = true;
            let graceful = st.fin_recv;
            let fin_sent = st.fin_sent;
            st.end(io::ErrorKind::BrokenPipe, "mux: stream closed");
            st.buf.clear();
            st.dgrams.clear();
            (graceful, fin_sent)
        };
        if !graceful {
            self.session.control(FRAME_RESET, self.id, &[], &[]);
        } else if !fin_sent {
            self.session.control(FRAME_FIN, self.id, &[], &[]);
        }
        self.session.remove(self.id);
    }
}

impl StreamState {
    fn end(&mut self, kind: io::ErrorKind, msg: &str) {
        if self.rerr.is_none() {
            self.rerr = Some(kind);
            self.rerr_msg = Some(msg.to_owned());
        }
        if self.werr.is_none() {
            self.werr = Some(kind);
            self.werr_msg = Some(msg.to_owned());
        }
        self.out.clear();
        self.fin_pending = false;
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
        if let Some(waker) = self.write_waker.take() {
            waker.wake();
        }
    }

    fn consumed(&mut self, n: usize, rtt_ns: i64) -> usize {
        self.unacked += n;
        if self.unacked < self.window / 4 {
            return 0;
        }
        let mut inc = self.unacked;
        self.unacked = 0;
        let now = Instant::now();
        let elapsed_ns = now.duration_since(self.epoch).as_nanos() as i128;
        if self.window < MAX_WINDOW
            && rtt_ns > 0
            && elapsed_ns * (self.window as i128) < (inc as i128) * 2 * (rtt_ns as i128)
        {
            inc += self.window;
            self.window *= 2;
        }
        self.epoch = now;
        inc
    }
}

impl MuxStream {
    pub fn kind(&self) -> u8 {
        self.inner.kind
    }

    pub fn addr(&self) -> &[u8] {
        &self.inner.addr
    }

    pub fn close(&mut self) {
        self.dropped_closed = true;
        self.inner.close_internal();
    }

    /// Reads the next datagram from a `KIND_DATAGRAM` stream.
    pub async fn read_datagram(&self) -> io::Result<Vec<u8>> {
        std::future::poll_fn(|cx| {
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(dgram) = st.dgrams.pop_front() {
                return Poll::Ready(Ok(dgram));
            }
            if let Some(kind) = st.rerr {
                return match &st.rerr_msg {
                    None => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "mux: datagram stream closed",
                    ))),
                    Some(msg) => Poll::Ready(Err(io::Error::new(kind, msg.clone()))),
                };
            }
            st.read_waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// Sends one datagram on a `KIND_DATAGRAM` stream (drops on congestion, like UDP).
    pub fn write_datagram(&self, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mux: datagram too large",
            ));
        }
        {
            let st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(kind) = st.werr {
                let msg = st
                    .werr_msg
                    .clone()
                    .unwrap_or_else(|| "mux: stream closed".to_owned());
                return Err(io::Error::new(kind, msg));
            }
        }
        self.inner.session.datagram(self.inner.id, payload);
        Ok(())
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        if !self.dropped_closed {
            self.inner.close_internal();
        }
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut inc = 0usize;
        let result = {
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.off < st.buf.len() {
                let avail = st.buf.len() - st.off;
                let n = avail.min(output.remaining());
                output.put_slice(&st.buf[st.off..st.off + n]);
                st.off += n;
                if st.off == st.buf.len() {
                    st.off = 0;
                    st.buf.clear();
                    if st.buf.capacity() > INITIAL_WINDOW {
                        st.buf = Vec::new();
                    }
                }
                let rtt = self.inner.session.rtt.load(Ordering::Relaxed);
                inc = st.consumed(n, rtt);
                Poll::Ready(Ok(()))
            } else if let Some(kind) = st.rerr {
                match &st.rerr_msg {
                    None => Poll::Ready(Ok(())), // clean EOF from FIN
                    Some(msg) => Poll::Ready(Err(io::Error::new(kind, msg.clone()))),
                }
            } else {
                st.read_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        };
        if inc > 0 {
            self.inner.session.control(
                FRAME_WINDOW,
                self.inner.id,
                &(inc as u32).to_be_bytes(),
                &[],
            );
        }
        result
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let (written, schedule) = {
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(kind) = st.werr {
                let msg = st
                    .werr_msg
                    .clone()
                    .unwrap_or_else(|| write_closed_err().to_string());
                return Poll::Ready(Err(io::Error::new(kind, msg)));
            }
            let max_buf = st.credit.clamp(MAX_PAYLOAD, INITIAL_WINDOW);
            if st.out.len() >= max_buf {
                st.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let room = max_buf - st.out.len();
            let take = data.len().min(room);
            st.out.extend(&data[..take]);
            (take, st.credit > 0)
        };
        if schedule {
            self.inner.session.schedule(&self.inner);
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.out.is_empty() {
            return Poll::Ready(Ok(()));
        }
        if let Some(kind) = st.werr {
            let msg = st
                .werr_msg
                .clone()
                .unwrap_or_else(|| reset_err().to_string());
            return Poll::Ready(Err(io::Error::new(kind, msg)));
        }
        st.write_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let remove_done = {
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.fin_sent {
                return Poll::Ready(Ok(()));
            }
            if !st.out.is_empty() {
                st.write_waker = Some(cx.waker().clone());
                let schedule = st.credit > 0;
                drop(st);
                if schedule {
                    self.inner.session.schedule(&self.inner);
                }
                return Poll::Pending;
            }
            if st.werr.is_some() {
                return Poll::Ready(Ok(()));
            }
            st.werr = Some(io::ErrorKind::BrokenPipe);
            st.werr_msg = Some(write_closed_err().to_string());
            st.fin_sent = true;
            st.fin_recv
        };
        self.inner
            .session
            .control(FRAME_FIN, self.inner.id, &[], &[]);
        if remove_done {
            self.inner.session.remove(self.inner.id);
        }
        Poll::Ready(Ok(()))
    }
}
