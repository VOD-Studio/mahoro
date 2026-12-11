use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use ::http::{HeaderValue, Method};
use bytes::Bytes;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf, WriteHalf,
};
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tokio_util::sync::CancellationToken;

use super::split_codec::{PULL_CHUNK_BYTES, SplitMode, upload_url};

mod body;
mod http;
mod origin;
mod redirect;
mod request_written;

pub use self::http::{
    SplitDial, SplitDialed, SplitForwardProxy, SplitHttpRoute, SplitRouteFactory,
};

use self::body::PullBody;
use self::http::{SessionPaths, Transport, check_status, is_transient};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const MIN_BACKOFF: Duration = Duration::from_millis(10);
const MAX_BACKOFF: Duration = Duration::from_millis(250);
const BATCH_INTERVAL: Duration = Duration::from_millis(5);
const PIPE_CAPACITY: usize = 64 * PULL_CHUNK_BYTES;
const PULL_READY: u8 = 1;
const UPLOAD_READY: u8 = 2;

#[derive(Clone)]
pub struct SplitClient(Arc<Transport>);

impl SplitClient {
    pub fn new_routed(
        authority: &str,
        url_authority: &str,
        host: &str,
        tls: bool,
        initial: SplitHttpRoute,
        routes: SplitRouteFactory,
        preconnect: bool,
    ) -> io::Result<Self> {
        Ok(Self(Arc::new(Transport::new_routed(
            authority,
            url_authority,
            host,
            tls,
            initial,
            routes,
            preconnect,
        )?)))
    }

    pub fn new(authority: &str, tls: bool, dial: SplitDial) -> io::Result<Self> {
        Ok(Self(Arc::new(Transport::new(authority, tls, dial)?)))
    }

    /// Prepares sockets for a direct HTTP client reused by multiple sessions.
    pub fn new_reused(authority: &str, tls: bool, dial: SplitDial) -> io::Result<Self> {
        Ok(Self(Arc::new(Transport::new_reused(authority, tls, dial)?)))
    }

    pub fn shares_transport(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub fn clear_idle(&self) {
        self.0.clear_idle();
    }

    /// Sends plaintext HTTP requests through a forward proxy on the dialed carrier.
    pub fn new_forward_proxy(
        authority: &str,
        host: &str,
        authorization: Option<HeaderValue>,
        dial: SplitDial,
    ) -> io::Result<Self> {
        Ok(Self(Arc::new(Transport::new_forward_proxy(
            authority,
            host,
            authorization,
            dial,
        )?)))
    }

    pub async fn connect(
        &self,
        mode: SplitMode,
        path_root: &str,
        early: &[u8],
    ) -> io::Result<SplitConnected> {
        let authorized = self.0.authorize(mode, path_root, early).await?;
        let (stream, ready) = launch(self.0.clone(), mode, authorized.paths);
        Ok(SplitConnected {
            stream,
            ready,
            early: authorized.early,
            peer: authorized.peer,
        })
    }
}

pub struct SplitConnected {
    pub stream: SplitStream,
    pub ready: SplitReady,
    pub early: Vec<u8>,
    pub peer: Option<IpAddr>,
}

pub struct SplitReady(watch::Receiver<u8>);

impl SplitReady {
    /// A mux session is usable after the first pull and upload both succeed.
    pub async fn wait(&mut self) -> io::Result<()> {
        self.0
            .wait_for(|&bits| bits == PULL_READY | UPLOAD_READY)
            .await
            .map(|_| ())
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}

struct Failure {
    kind: io::ErrorKind,
    message: String,
}

impl Failure {
    fn new(error: io::Error) -> Self {
        Self {
            kind: error.kind(),
            message: error.to_string(),
        }
    }

    fn error(&self) -> io::Error {
        io::Error::new(self.kind, self.message.clone())
    }
}

pub struct SplitStream {
    stream: DuplexStream,
    closed: CancellationToken,
    failure: Arc<Mutex<Option<Failure>>>,
    fin: Option<oneshot::Receiver<()>>,
}

impl SplitStream {
    fn check_failure(&self) -> io::Result<()> {
        let failure = self
            .failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        failure.as_ref().map_or(Ok(()), |error| Err(error.error()))
    }
}

impl Drop for SplitStream {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}

impl AsyncRead for SplitStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(cx, buf))?;
        if buf.filled().len() == before {
            self.check_failure()?;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for SplitStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check_failure()?;
        let result = ready!(Pin::new(&mut self.stream).poll_write(cx, buf));
        if result.is_err() {
            self.check_failure()?;
        }
        Poll::Ready(result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_failure()?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.stream).poll_shutdown(cx))?;
        if let Some(fin) = &mut self.fin {
            let _ = ready!(Pin::new(fin).poll(cx));
            self.fin = None;
        }
        Poll::Ready(self.check_failure())
    }
}

struct Session {
    http: Arc<Transport>,
    mode: SplitMode,
    paths: SessionPaths,
    ready: watch::Sender<u8>,
}

fn launch(http: Arc<Transport>, mode: SplitMode, paths: SessionPaths) -> (SplitStream, SplitReady) {
    let (stream, session_io) = tokio::io::duplex(PIPE_CAPACITY);
    let (uplink, downlink) = tokio::io::split(session_io);
    let (fin, wait_fin) = oneshot::channel();
    let (ready, wait_ready) = watch::channel(0);
    let closed = CancellationToken::new();
    let failure = Arc::new(Mutex::new(None));
    let runner = Session {
        http,
        mode,
        paths,
        ready,
    };
    tokio::spawn(runner.run(uplink, downlink, fin, closed.clone(), failure.clone()));
    (
        SplitStream {
            stream,
            closed,
            failure,
            fin: Some(wait_fin),
        },
        SplitReady(wait_ready),
    )
}

impl Session {
    async fn run(
        self,
        mut uplink: ReadHalf<DuplexStream>,
        mut downlink: WriteHalf<DuplexStream>,
        fin: oneshot::Sender<()>,
        closed: CancellationToken,
        failure: Arc<Mutex<Option<Failure>>>,
    ) {
        let mut fin = Some(fin);
        let result = tokio::select! {
            biased;
            () = closed.cancelled() => Ok(()),
            result = async {
                let push = async {
                    self.push(&mut uplink).await?;
                    if let Some(fin) = fin.take() {
                        let _ = fin.send(());
                    }
                    Ok(())
                };
                let pull = async {
                    self.pull(&mut downlink).await?;
                    downlink.shutdown().await
                };
                tokio::try_join!(push, pull).map(|_| ())
            } => result,
        };
        if let Err(error) = result {
            *failure
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Failure::new(error));
        }
        drop(fin);
        drop((uplink, downlink));
        let _ = self.http.control(self.mode, &self.paths.close).await;
    }

    async fn pull(&self, downlink: &mut WriteHalf<DuplexStream>) -> io::Result<()> {
        let mut delay = MIN_BACKOFF;
        loop {
            match self.pull_once(downlink).await {
                Ok(PullResult::Eof) => return Ok(()),
                Ok(result) => {
                    delay = MIN_BACKOFF;
                    if result == PullResult::Idle && self.mode == SplitMode::Stream {
                        sleep(Duration::from_millis(25)).await;
                    }
                }
                Err(error) if is_transient(&error, true) => {
                    self.http.clear_idle();
                    sleep(delay).await;
                    delay = (delay * 2).min(MAX_BACKOFF);
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn pull_once(&self, downlink: &mut WriteHalf<DuplexStream>) -> io::Result<PullResult> {
        let (response, _) = self
            .http
            .request(self.mode, Method::GET, &self.paths.pull, Bytes::new())
            .await?;
        check_status(response.status())?;
        self.ready.send_modify(|state| *state |= PULL_READY);
        let mut body = PullBody::new(response.into_body());
        let mut decoder = self.mode.pull_decoder();
        let mut result = PullResult::Idle;
        while let Some(payload) = decoder.read_next(&mut body).await? {
            downlink.write_all(&payload).await?;
            result = PullResult::Data;
        }
        Ok(if body.stream_eof() {
            PullResult::Eof
        } else {
            result
        })
    }

    async fn push(&self, uplink: &mut ReadHalf<DuplexStream>) -> io::Result<()> {
        let mut upload = Upload::new(self);
        let mut block = vec![0; PULL_CHUNK_BYTES.min(self.mode.max_upload_line_bytes())];
        loop {
            let count = if let Some(deadline) = upload.deadline {
                match timeout_at(deadline, uplink.read(&mut block)).await {
                    Ok(result) => result?,
                    Err(_) => {
                        upload.flush().await?;
                        continue;
                    }
                }
            } else {
                uplink.read(&mut block).await?
            };
            if count == 0 {
                upload.flush().await?;
                return self.http.control(self.mode, &self.paths.fin).await;
            }
            upload.append(&block[..count]).await?;
        }
    }
}

#[derive(PartialEq, Eq)]
enum PullResult {
    Idle,
    Data,
    Eof,
}

struct Upload<'a> {
    session: &'a Session,
    data: Vec<u8>,
    raw_len: usize,
    deadline: Option<Instant>,
    sequence: u64,
}

impl<'a> Upload<'a> {
    fn new(session: &'a Session) -> Self {
        Self {
            session,
            data: Vec::new(),
            raw_len: 0,
            deadline: None,
            sequence: 0,
        }
    }

    async fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mode = self.session.mode;
        let cap = mode.max_batch_bytes();
        if self.raw_len + bytes.len() > cap
            || self.data.len() + mode.encoded_len(bytes.len()) > cap * 2
        {
            self.flush().await?;
        }
        mode.append_upload(&mut self.data, bytes);
        self.raw_len += bytes.len();
        self.deadline
            .get_or_insert_with(|| Instant::now() + BATCH_INTERVAL);
        if self.raw_len >= cap {
            self.flush().await?;
        }
        Ok(())
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.deadline = None;
        if self.data.is_empty() {
            return Ok(());
        }
        self.sequence += 1;
        self.raw_len = 0;
        let path = upload_url(&self.session.paths.upload, self.sequence);
        let payload = Bytes::from(std::mem::take(&mut self.data));
        let mut delay = MIN_BACKOFF;
        loop {
            let result = timeout(REQUEST_TIMEOUT, self.post(&path, payload.clone())).await?;
            match result {
                Ok(()) => break,
                Err(error) if is_transient(&error, true) => {
                    sleep(delay).await;
                    delay = (delay * 2).min(MAX_BACKOFF);
                }
                Err(error) => return Err(error),
            }
        }
        if let Ok(mut buffer) = payload.try_into_mut() {
            buffer.clear();
            self.data = Vec::from(buffer);
        }
        self.session
            .ready
            .send_modify(|state| *state |= UPLOAD_READY);
        Ok(())
    }

    async fn post(&self, path: &str, payload: Bytes) -> io::Result<()> {
        let (response, _) = self
            .session
            .http
            .request(self.session.mode, Method::POST, path, payload)
            .await
            .inspect_err(|_| self.session.http.clear_idle())?;
        let status = response.status();
        let _ = http::read_control_body(response.into_body()).await;
        let result = check_status(status);
        if result
            .as_ref()
            .is_err_and(|error| is_transient(error, false))
        {
            self.session.http.clear_idle();
        }
        result
    }
}
