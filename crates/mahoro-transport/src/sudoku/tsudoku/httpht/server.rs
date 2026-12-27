//! Server-side `httpht` HTTP/1.1 + HTTP/2 handler and virtual stream listener.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

use super::token::{KIND_PULL, KIND_PUSH, Token, derive_key, path_base};
use super::{BACKLOG, IDLE_TIMEOUT, MAX_BUFFER, MAX_PUSH, PULL_MIN, WINDOW};

/// Boxed async fallback HTTP handler for requests that are not valid `httpht` POSTs.
pub type FallbackHttpHandler = Arc<
    dyn Fn(
            Request<Incoming>,
        ) -> Pin<Box<dyn Future<Output = Response<BoxBody<Bytes, io::Error>>> + Send>>
        + Send
        + Sync,
>;

/// Server accepting `httpht`-carried streams from HTTP/1.1 and HTTP/2 requests.
pub struct Server {
    inner: Arc<ServerInner>,
    accept_rx: tokio::sync::Mutex<mpsc::Receiver<(HttphtServerStream, Option<SocketAddr>)>>,
}

struct ServerInner {
    key: [u8; 32],
    fallback: Option<FallbackHttpHandler>,
    conns: Mutex<HashMap<[u8; 16], Arc<ServerConnInner>>>,
    accept_tx: mpsc::Sender<(HttphtServerStream, Option<SocketAddr>)>,
    cancel: CancellationToken,
}

impl Server {
    pub fn new(server_key: &str, fallback: Option<FallbackHttpHandler>) -> Self {
        let (accept_tx, accept_rx) = mpsc::channel(BACKLOG);
        Self {
            inner: Arc::new(ServerInner {
                key: derive_key(server_key),
                fallback,
                conns: Mutex::new(HashMap::new()),
                accept_tx,
                cancel: CancellationToken::new(),
            }),
            accept_rx: tokio::sync::Mutex::new(accept_rx),
        }
    }

    pub fn handle(&self) -> ServerHandle {
        ServerHandle {
            inner: self.inner.clone(),
        }
    }

    /// Accepts the next `httpht` stream carried over HTTP requests.
    pub async fn accept(&self) -> io::Result<(HttphtServerStream, Option<SocketAddr>)> {
        let mut rx = self.accept_rx.lock().await;
        tokio::select! {
            item = rx.recv() => item.ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "httpht server closed")),
            () = self.inner.cancel.cancelled() => Err(io::Error::new(io::ErrorKind::BrokenPipe, "httpht server closed")),
        }
    }

    pub fn close(&self) {
        self.inner.cancel.cancel();
        let conns: Vec<Arc<ServerConnInner>> = self
            .inner
            .conns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain()
            .map(|(_, c)| c)
            .collect();
        for conn in conns {
            conn.close();
        }
    }
}

/// Cloneable handle for serving HTTP connections on an [`Server`].
#[derive(Clone)]
pub struct ServerHandle {
    inner: Arc<ServerInner>,
}

impl ServerHandle {
    /// Serves HTTP/1.1 or HTTP/2 requests on `io` (with replayed initial bytes if needed).
    pub async fn serve_io<IO>(&self, io: IO, remote: Option<SocketAddr>)
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let inner = self.inner.clone();
        let service = service_fn(move |req: Request<Incoming>| {
            let inner = inner.clone();
            async move { Ok::<_, std::convert::Infallible>(inner.handle_request(req, remote).await) }
        });
        let builder = AutoBuilder::new(TokioExecutor::new());
        let conn = builder.serve_connection(TokioIo::new(io), service);
        tokio::select! {
            _ = conn => {}
            () = self.inner.cancel.cancelled() => {}
        }
    }
}

impl ServerInner {
    async fn handle_request(
        self: &Arc<Self>,
        req: Request<Incoming>,
        remote: Option<SocketAddr>,
    ) -> Response<BoxBody<Bytes, io::Error>> {
        let token = if req.method() == Method::POST {
            Token::parse(&self.key, path_base(req.uri().path()))
        } else {
            None
        };
        let Some(t) = token else {
            return match &self.fallback {
                Some(fallback) => fallback(req).await,
                None => not_found(),
            };
        };

        let first = t.seq == 0 || (t.kind == KIND_PUSH && t.seq < WINDOW);
        let Some(conn) = self.get_or_create(t.sid, first, remote) else {
            return not_found();
        };
        conn.touch();
        let _touch_on_drop = TouchGuard(conn.clone());

        if t.kind == KIND_PULL {
            return match conn.pull(t.seq) {
                Some(resp) => resp,
                None => not_found(),
            };
        }

        let body = match read_limited(req.into_body(), MAX_PUSH).await {
            Ok(bytes) => bytes,
            Err(()) => return bad_request(),
        };
        if !conn.push(t.seq, body).await {
            return bad_request();
        }
        Response::builder()
            .status(StatusCode::OK)
            .header(CACHE_CONTROL, "no-store")
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(empty_body())
            .expect("valid response")
    }

    fn get_or_create(
        self: &Arc<Self>,
        sid: [u8; 16],
        first: bool,
        remote: Option<SocketAddr>,
    ) -> Option<Arc<ServerConnInner>> {
        let mut conns = self
            .conns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = conns.get(&sid) {
            return Some(existing.clone());
        }
        if !first {
            return None;
        }
        let conn = Arc::new(ServerConnInner {
            server: self.clone(),
            sid,
            state: Mutex::new(ServerConnState {
                up: VecDeque::new(),
                early: HashMap::new(),
                next: 0,
                down: Vec::new(),
                pulls: 0,
                closed: false,
                last_active: Instant::now(),
                read_waker: None,
                write_waker: None,
            }),
            wake_drained: Notify::new(),
            wake_pullable: Notify::new(),
            cancel: self.cancel.child_token(),
        });
        let stream = HttphtServerStream {
            inner: conn.clone(),
        };
        if self.accept_tx.try_send((stream, remote)).is_err() {
            return None;
        }
        conns.insert(sid, conn.clone());
        tokio::spawn(idle_watchdog(conn.clone()));
        Some(conn)
    }
}

struct TouchGuard(Arc<ServerConnInner>);

impl Drop for TouchGuard {
    fn drop(&mut self) {
        self.0.touch();
    }
}

async fn idle_watchdog(conn: Arc<ServerConnInner>) {
    loop {
        let wait = {
            let st = conn
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.closed {
                return;
            }
            let elapsed = st.last_active.elapsed();
            if elapsed >= IDLE_TIMEOUT {
                drop(st);
                conn.close();
                return;
            }
            IDLE_TIMEOUT - elapsed
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = conn.cancel.cancelled() => return,
        }
    }
}

struct ServerConnInner {
    server: Arc<ServerInner>,
    sid: [u8; 16],
    state: Mutex<ServerConnState>,
    wake_drained: Notify,
    wake_pullable: Notify,
    cancel: CancellationToken,
}

struct ServerConnState {
    up: VecDeque<u8>,
    early: HashMap<u32, Vec<u8>>,
    next: u32,
    down: Vec<u8>,
    pulls: u32,
    closed: bool,
    last_active: Instant,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

impl ServerConnInner {
    fn touch(&self) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.last_active = Instant::now();
    }

    async fn push(&self, seq: u32, bytes: Vec<u8>) -> bool {
        loop {
            let drained = self.wake_drained.notified();
            {
                let mut st = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if st.closed {
                    return false;
                }
                if st.up.len() < MAX_BUFFER {
                    if seq.wrapping_sub(st.next) >= WINDOW {
                        return false;
                    }
                    st.early.insert(seq, bytes);
                    while let Some(chunk) = {
                        let next = st.next;
                        st.early.remove(&next)
                    } {
                        st.up.extend(chunk);
                        st.next = st.next.wrapping_add(1);
                    }
                    if let Some(w) = st.read_waker.take() {
                        w.wake();
                    }
                    return true;
                }
            }
            tokio::select! {
                () = drained => {}
                () = self.cancel.cancelled() => return false,
            }
        }
    }

    fn pull(self: &Arc<Self>, seq: u32) -> Option<Response<BoxBody<Bytes, io::Error>>> {
        {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if seq < st.pulls {
                return None;
            }
            st.pulls = seq + 1;
        }
        self.wake_pullable.notify_waiters();

        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, io::Error>>(8);
        let conn = self.clone();
        tokio::spawn(async move {
            let mut r = [0u8; 8];
            let _ = getrandom::fill(&mut r);
            let jitter_ms = u64::from_le_bytes(r) % (PULL_MIN.as_millis() as u64);
            let end = tokio::time::sleep(PULL_MIN + Duration::from_millis(jitter_ms));
            tokio::pin!(end);

            loop {
                let pullable = conn.wake_pullable.notified();
                let chunk = {
                    let mut st = conn
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if st.pulls != seq + 1 || st.closed {
                        drop(st);
                        conn.wake_pullable.notify_waiters();
                        return;
                    }
                    if !st.down.is_empty() {
                        let out = std::mem::take(&mut st.down);
                        if let Some(w) = st.write_waker.take() {
                            w.wake();
                        }
                        Some(out)
                    } else {
                        None
                    }
                };
                if let Some(bytes) = chunk {
                    conn.touch();
                    if tx.send(Ok(Frame::data(Bytes::from(bytes)))).await.is_err() {
                        conn.close();
                        return;
                    }
                    continue;
                }
                tokio::select! {
                    () = pullable => {}
                    () = &mut end => return,
                    () = conn.cancel.cancelled() => return,
                    () = tx.closed() => return,
                }
            }
        });

        let body = StreamBody::new(ReceiverStream(rx)).boxed();
        Some(
            Response::builder()
                .status(StatusCode::OK)
                .header(CACHE_CONTROL, "no-store")
                .header(CONTENT_TYPE, "application/octet-stream")
                .body(body)
                .expect("valid response"),
        )
    }

    fn close(&self) {
        let should_remove = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.closed {
                false
            } else {
                st.closed = true;
                self.cancel.cancel();
                if let Some(w) = st.read_waker.take() {
                    w.wake();
                }
                if let Some(w) = st.write_waker.take() {
                    w.wake();
                }
                self.wake_drained.notify_waiters();
                self.wake_pullable.notify_waiters();
                true
            }
        };
        if should_remove {
            self.server
                .conns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.sid);
        }
    }
}

struct ReceiverStream<T>(mpsc::Receiver<T>);

impl<T> futures_util::Stream for ReceiverStream<T> {
    type Item = T;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// Server-side stream carried over `httpht` POST push/pull exchanges.
pub struct HttphtServerStream {
    inner: Arc<ServerConnInner>,
}

impl Drop for HttphtServerStream {
    fn drop(&mut self) {
        self.inner.close();
    }
}

impl AsyncRead for HttphtServerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut st = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !st.up.is_empty() {
            let n = st.up.len().min(output.remaining());
            let (first, second) = st.up.as_slices();
            if first.len() >= n {
                output.put_slice(&first[..n]);
            } else {
                output.put_slice(first);
                output.put_slice(&second[..n - first.len()]);
            }
            st.up.drain(..n);
            drop(st);
            self.inner.wake_drained.notify_one();
            return Poll::Ready(Ok(()));
        }
        if st.closed {
            return Poll::Ready(Ok(()));
        }
        st.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for HttphtServerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut st = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "httpht server stream closed",
            )));
        }
        if st.down.len() >= MAX_BUFFER {
            st.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        st.down.extend_from_slice(data);
        drop(st);
        self.inner.wake_pullable.notify_waiters();
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.close();
        Poll::Ready(Ok(()))
    }
}

async fn read_limited(mut body: Incoming, limit: usize) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| ())?;
        if let Some(data) = frame.data_ref() {
            if out.len() + data.len() > limit {
                return Err(());
            }
            out.extend_from_slice(data);
        }
    }
    Ok(out)
}

fn empty_body() -> BoxBody<Bytes, io::Error> {
    Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed()
}

pub(crate) fn not_found() -> Response<BoxBody<Bytes, io::Error>> {
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(
            Full::new(Bytes::from_static(b"404 page not found\n"))
                .map_err(|never| match never {})
                .boxed(),
        )
        .expect("valid 404")
}

fn bad_request() -> Response<BoxBody<Bytes, io::Error>> {
    Response::builder()
        .status(StatusCode::BAD_REQUEST)
        .body(empty_body())
        .expect("valid 400")
}
