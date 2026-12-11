//! Registry and backing connections for stream and poll HTTPMask sessions.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::{Buf, Bytes};
use futures_util::task::AtomicWaker;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const SESSION_TTL: Duration = Duration::from_secs(120);
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_PULL_TIMEOUT: Duration = Duration::from_secs(10);
const MIN_REAP_INTERVAL: Duration = Duration::from_millis(50);
const DOWNLINK_FRAME_SIZE: usize = 32 * 1024;

/// Live split sessions owned by one HTTPMask listener.
pub struct SplitSessions {
    registry: Arc<Registry>,
}

struct Registry {
    sessions: Mutex<HashMap<Arc<str>, Registered>>,
    ttl: Duration,
    pull_timeout: Duration,
    upload_timeout: Duration,
}

struct Registered {
    session: Arc<Session>,
    last_active: Instant,
    uplink_closed: bool,
    downlink_closed: bool,
    pull: Option<Arc<PullSignal>>,
    pending: Option<Bytes>,
}

struct Session {
    token: Arc<str>,
    pipe: Arc<Pipe>,
    next_upload: AsyncMutex<u64>,
    retired: CancellationToken,
}

#[derive(Default)]
struct PullSignal {
    cancel: CancellationToken,
    released: CancellationToken,
}

/// A reference to one particular session even if its registration is removed.
#[derive(Clone)]
pub struct SplitSession {
    registry: Arc<Registry>,
    session: Arc<Session>,
}

/// The application-facing end of a session's backing connection.
pub struct SplitIo {
    pipe: Arc<Pipe>,
}

/// The only pull allowed to move bytes out of a session at a time.
pub struct PullLease {
    session: SplitSession,
    signal: Arc<PullSignal>,
    pending: Option<Bytes>,
}

#[derive(Debug)]
pub enum UploadError {
    Gone,
    Gap,
    Io(io::Error),
}

#[derive(Debug, PartialEq, Eq)]
pub enum PullRead<'a> {
    Data(&'a [u8]),
    Timeout,
    Eof,
    Cancelled,
}

impl SplitSessions {
    pub fn new(pull_read_timeout: Duration) -> Self {
        let pull_read_timeout = if pull_read_timeout.is_zero() {
            DEFAULT_PULL_TIMEOUT
        } else {
            pull_read_timeout
        };
        Self::with_timeouts(SESSION_TTL, pull_read_timeout, UPLOAD_TIMEOUT)
    }

    fn with_timeouts(ttl: Duration, pull_timeout: Duration, upload_timeout: Duration) -> Self {
        Self {
            registry: Arc::new(Registry {
                sessions: Mutex::default(),
                ttl,
                pull_timeout,
                upload_timeout,
            }),
        }
    }

    pub fn pull_timeout(&self) -> Duration {
        self.registry.pull_timeout
    }

    pub fn create(&self) -> io::Result<(String, SplitIo)> {
        let session = loop {
            let mut random = [0; 16];
            getrandom::fill(&mut random).map_err(io::Error::other)?;
            let token: Arc<str> = Arc::from(URL_SAFE_NO_PAD.encode(random));
            let mut sessions = lock(&self.registry.sessions);
            if let Entry::Vacant(entry) = sessions.entry(Arc::clone(&token)) {
                let session = Arc::new(Session {
                    token,
                    pipe: Arc::default(),
                    next_upload: AsyncMutex::new(1),
                    retired: CancellationToken::new(),
                });
                entry.insert(Registered {
                    session: Arc::clone(&session),
                    last_active: Instant::now(),
                    uplink_closed: false,
                    downlink_closed: false,
                    pull: None,
                    pending: None,
                });
                break session;
            }
        };
        tokio::spawn(reap(
            Arc::downgrade(&self.registry),
            Arc::clone(&session),
            Instant::now() + self.registry.ttl,
        ));
        Ok((
            session.token.to_string(),
            SplitIo {
                pipe: Arc::clone(&session.pipe),
            },
        ))
    }

    pub fn contains(&self, token: &str) -> bool {
        lock(&self.registry.sessions).contains_key(token)
    }

    pub fn get(&self, token: &str) -> Option<SplitSession> {
        let mut sessions = lock(&self.registry.sessions);
        let entry = sessions.get_mut(token)?;
        entry.last_active = Instant::now();
        Some(SplitSession {
            registry: Arc::clone(&self.registry),
            session: Arc::clone(&entry.session),
        })
    }

    pub fn close(&self, token: &str) -> bool {
        let removed = lock(&self.registry.sessions).remove(token);
        if let Some(entry) = removed {
            entry.retire(true);
            return true;
        }
        false
    }

    pub fn finish_upload(&self, token: &str) -> bool {
        self.get(token)
            .is_some_and(|session| session.finish_direction(Direction::Uplink))
    }
}

impl Registered {
    fn retire(self, cancel_pull: bool) {
        self.session.retired.cancel();
        if let Some(pull) = self.pull.filter(|_| cancel_pull) {
            pull.cancel.cancel();
        }
        self.session.pipe.close();
    }
}

impl Drop for Registry {
    fn drop(&mut self) {
        let sessions = self
            .sessions
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        for (_, entry) in sessions.drain() {
            entry.retire(true);
        }
    }
}

async fn reap(registry: Weak<Registry>, session: Arc<Session>, mut deadline: Instant) {
    loop {
        tokio::select! {
            _ = session.retired.cancelled() => return,
            _ = tokio::time::sleep_until(deadline) => {}
        }
        let Some(registry) = registry.upgrade() else {
            return;
        };
        let now = Instant::now();
        let removed = {
            let mut sessions = lock(&registry.sessions);
            let Some(entry) = sessions
                .get(&session.token)
                .filter(|entry| Arc::ptr_eq(&entry.session, &session))
            else {
                return;
            };
            let idle_left = (entry.last_active + registry.ttl).saturating_duration_since(now);
            if entry.pull.is_none() && idle_left.is_zero() {
                sessions.remove(&session.token)
            } else {
                let wait = if entry.pull.is_some() {
                    registry.ttl
                } else {
                    idle_left
                };
                deadline = now + wait.max(MIN_REAP_INTERVAL);
                None
            }
        };
        if let Some(entry) = removed {
            entry.retire(true);
            return;
        }
    }
}

#[derive(Clone, Copy)]
enum Direction {
    Uplink,
    Downlink,
}

impl SplitSession {
    fn entry<'a>(
        &self,
        sessions: &'a mut HashMap<Arc<str>, Registered>,
    ) -> Option<&'a mut Registered> {
        sessions
            .get_mut(&self.session.token)
            .filter(|entry| Arc::ptr_eq(&entry.session, &self.session))
    }

    fn touch(&self) -> bool {
        let mut sessions = lock(&self.registry.sessions);
        let Some(entry) = self.entry(&mut sessions) else {
            return false;
        };
        entry.last_active = Instant::now();
        true
    }

    fn finish_direction(&self, direction: Direction) -> bool {
        let removed = {
            let mut sessions = lock(&self.registry.sessions);
            let Some(entry) = self.entry(&mut sessions) else {
                return false;
            };
            entry.last_active = Instant::now();
            match direction {
                Direction::Uplink => entry.uplink_closed = true,
                Direction::Downlink => entry.downlink_closed = true,
            }
            if entry.uplink_closed && entry.downlink_closed {
                sessions.remove(&self.session.token)
            } else {
                None
            }
        };
        if matches!(direction, Direction::Uplink) {
            self.session.pipe.uplink.finish();
        }
        // The active response can still send its EOF trailer.
        if let Some(entry) = removed {
            entry.retire(false);
        }
        true
    }

    fn retire(&self) {
        let removed = {
            let mut sessions = lock(&self.registry.sessions);
            if self.entry(&mut sessions).is_none() {
                return;
            }
            sessions.remove(&self.session.token)
        };
        if let Some(entry) = removed {
            entry.retire(true);
        }
    }

    /// A complete HTTP upload continues after its response connection is lost.
    pub async fn upload(&self, sequence: u64, payload: Bytes) -> Result<(), UploadError> {
        let session = self.clone();
        tokio::spawn(async move { session.apply_upload(sequence, payload).await })
            .await
            .map_err(|err| UploadError::Io(io::Error::other(err)))?
    }

    async fn apply_upload(&self, sequence: u64, payload: Bytes) -> Result<(), UploadError> {
        let mut next = self.session.next_upload.lock().await;
        if !self.touch() {
            return Err(UploadError::Gone);
        }
        match sequence.cmp(&next) {
            std::cmp::Ordering::Less => return Ok(()),
            std::cmp::Ordering::Greater => return Err(UploadError::Gap),
            std::cmp::Ordering::Equal => {}
        }
        if !payload.is_empty()
            && let Err(err) = self
                .session
                .pipe
                .uplink
                .send(payload, self.registry.upload_timeout)
                .await
        {
            self.retire();
            return Err(UploadError::Io(err));
        }
        *next = next.wrapping_add(1);
        Ok(())
    }

    pub async fn acquire_pull(&self) -> Option<PullLease> {
        loop {
            let previous = {
                let mut sessions = lock(&self.registry.sessions);
                let entry = self.entry(&mut sessions)?;
                entry.last_active = Instant::now();
                match &entry.pull {
                    Some(previous) => Arc::clone(previous),
                    None => {
                        let signal = Arc::new(PullSignal::default());
                        entry.pull = Some(Arc::clone(&signal));
                        return Some(PullLease {
                            session: self.clone(),
                            signal,
                            pending: entry.pending.take(),
                        });
                    }
                }
            };
            previous.cancel.cancel();
            previous.released.cancelled().await;
        }
    }
}

impl PullLease {
    pub fn cancellation(&self) -> &CancellationToken {
        &self.signal.cancel
    }

    /// Keep returned bytes until the entire HTTP frame is written successfully.
    pub async fn next(&mut self) -> PullRead<'_> {
        if self.signal.cancel.is_cancelled() {
            return PullRead::Cancelled;
        }
        if self.pending.is_none() {
            let downlink = &self.session.session.pipe.downlink;
            let read = tokio::time::timeout(self.session.registry.pull_timeout, downlink.recv());
            self.pending = tokio::select! {
                biased;
                _ = self.signal.cancel.cancelled() => return PullRead::Cancelled,
                result = read => match result {
                    Ok(Some(bytes)) => Some(bytes),
                    Ok(None) if self.signal.cancel.is_cancelled() => return PullRead::Cancelled,
                    Ok(None) => return PullRead::Eof,
                    Err(_) => return PullRead::Timeout,
                },
            };
        }
        match self.pending.as_deref() {
            Some(bytes) if self.touch() => PullRead::Data(bytes),
            _ => PullRead::Cancelled,
        }
    }

    pub fn consume_pending(&mut self) {
        self.pending = None;
    }

    pub fn touch(&self) -> bool {
        self.session.touch()
    }

    pub fn finish_downlink(&self) {
        self.session.finish_direction(Direction::Downlink);
    }
}

impl Drop for PullLease {
    fn drop(&mut self) {
        let mut sessions = lock(&self.session.registry.sessions);
        if let Some(entry) = self.session.entry(&mut sessions) {
            entry.pending = self.pending.take();
            entry.pull = None;
        }
        drop(sessions);
        self.signal.released.cancel();
    }
}

#[derive(Default)]
struct Pipe {
    uplink: Uplink,
    downlink: Downlink,
}

impl Pipe {
    fn close(&self) {
        self.uplink.finish();
        self.downlink.close_reader();
    }
}

#[derive(Default)]
struct Uplink {
    state: Mutex<UploadSlot>,
    reader: AtomicWaker,
}

#[derive(Default)]
struct UploadSlot {
    offer: Option<(Bytes, oneshot::Sender<()>)>,
    closed: bool,
}

impl Uplink {
    async fn send(&self, bytes: Bytes, timeout: Duration) -> io::Result<()> {
        let (sent, mut consumed) = oneshot::channel();
        {
            let mut state = lock(&self.state);
            if state.closed {
                return Err(closed_pipe());
            }
            state.offer = Some((bytes, sent));
        }
        self.reader.wake();
        tokio::select! {
            biased;
            result = &mut consumed => result.map_err(|_| closed_pipe()),
            _ = tokio::time::sleep(timeout) => {
                if lock(&self.state).offer.take().is_some() {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "HTTPMask upload timed out"));
                }
                consumed.await.map_err(|_| closed_pipe())
            }
        }
    }

    fn finish(&self) {
        let mut state = lock(&self.state);
        state.closed = true;
        let offer = state.offer.take();
        drop(state);
        drop(offer);
        self.reader.wake();
    }

    fn poll_read(&self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.reader.register(cx.waker());
        let mut state = lock(&self.state);
        if let Some((bytes, _)) = &mut state.offer {
            let count = buf.remaining().min(bytes.len());
            buf.put_slice(&bytes[..count]);
            bytes.advance(count);
            if bytes.is_empty() {
                let completed = state.offer.take();
                drop(state);
                if let Some((_, sent)) = completed {
                    let _ = sent.send(());
                }
            }
            Poll::Ready(Ok(()))
        } else if state.closed || buf.remaining() == 0 {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

#[derive(Default)]
struct Downlink {
    state: Mutex<DownloadSlot>,
    reader: AtomicWaker,
    writer: AtomicWaker,
}

#[derive(Default)]
struct DownloadSlot {
    frame: Option<Bytes>,
    waiting: bool,
    reader_closed: bool,
    writer_closed: bool,
}

impl Downlink {
    async fn recv(&self) -> Option<Bytes> {
        let _read_interest = ReadInterest(self);
        poll_fn(|cx| {
            self.reader.register(cx.waker());
            let mut state = lock(&self.state);
            if let Some(frame) = state.frame.take() {
                drop(state);
                self.writer.wake();
                return Poll::Ready(Some(frame));
            }
            if state.writer_closed || state.reader_closed {
                return Poll::Ready(None);
            }
            state.waiting = true;
            drop(state);
            self.writer.wake();
            Poll::Pending
        })
        .await
    }

    fn poll_write(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.writer.register(cx.waker());
        let mut state = lock(&self.state);
        if state.reader_closed || state.writer_closed {
            return Poll::Ready(Err(closed_pipe()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !state.waiting {
            return Poll::Pending;
        }
        // Reserve one frame for a pull that is already waiting. The frame stays
        // available even if that pull gets replaced before it resumes.
        let count = buf.len().min(DOWNLINK_FRAME_SIZE);
        state.waiting = false;
        state.frame = Some(Bytes::copy_from_slice(&buf[..count]));
        drop(state);
        self.reader.wake();
        Poll::Ready(Ok(count))
    }

    fn poll_flush(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer.register(cx.waker());
        let state = lock(&self.state);
        if state.reader_closed {
            Poll::Ready(Err(closed_pipe()))
        } else if state.frame.is_some() {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn finish(&self) {
        lock(&self.state).writer_closed = true;
        self.reader.wake();
    }

    fn close_reader(&self) {
        let mut state = lock(&self.state);
        state.reader_closed = true;
        state.frame = None;
        drop(state);
        self.writer.wake();
        self.reader.wake();
    }
}

struct ReadInterest<'a>(&'a Downlink);

impl Drop for ReadInterest<'_> {
    fn drop(&mut self) {
        lock(&self.0.state).waiting = false;
        self.0.reader.take();
    }
}

impl AsyncRead for SplitIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.pipe.uplink.poll_read(cx, buf)
    }
}

impl AsyncWrite for SplitIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.pipe.downlink.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.pipe.downlink.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.pipe.downlink.finish();
        Poll::Ready(Ok(()))
    }
}

impl Drop for SplitIo {
    fn drop(&mut self) {
        self.pipe.uplink.finish();
        self.pipe.downlink.finish();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn closed_pipe() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "HTTPMask session pipe closed")
}

#[cfg(test)]
mod tests;
