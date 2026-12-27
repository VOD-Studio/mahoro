//! Client-side `httpht` dialer over HTTP/1.1, HTTP/2, and HTTP/3.

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use bytes::{Buf, Bytes};
use h3::client::{self as h3_client, SendRequest};
use http::header::CONTENT_TYPE;
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::rt::TokioIo;
use quinn_jls::{Connection, Endpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tower_service::Service;

use crate::http_connection::{HttpConnection, HttpExecutor};
use crate::hysteria2::http3::{Http3Connection, Open};
use crate::sing_mux::MuxStream;
use crate::xhttp::QuicDialed;

use super::token::{KIND_PULL, KIND_PUSH, Token, derive_key};
use super::{MAX_BUFFER, MAX_PUSH, WINDOW};

const PUSHERS: usize = 4;
const MAX_H3_FIELD_SIZE: u64 = 10 << 20;

/// Boxed async dialer returning an HTTP/1.1 or HTTP/2 carrier stream (already TLS-wrapped if HTTPS).
pub type HttpDialFuture =
    Pin<Box<dyn Future<Output = io::Result<(Box<dyn MuxStream>, bool)>> + Send>>;
pub type HttpDialFn = Arc<dyn Fn() -> HttpDialFuture + Send + Sync>;

/// Boxed async dialer returning a QUIC connection for HTTP/3.
pub type H3DialFuture = Pin<Box<dyn Future<Output = io::Result<QuicDialed>> + Send>>;
pub type H3DialFn = Arc<dyn Fn() -> H3DialFuture + Send + Sync>;

/// Opens `httpht` connections through an HTTP/1.1, HTTP/2, or HTTP/3 endpoint/CDN.
pub struct Dialer {
    url_prefix: String,
    key: [u8; 32],
    transport: ClientTransport,
    cancel: CancellationToken,
}

#[derive(Clone)]
enum ClientTransport {
    Http(Box<HyperClient<HttpConnector, Full<Bytes>>>),
    Http3(Arc<H3Transport>),
}

#[derive(Clone)]
struct HttpConnector {
    dial: HttpDialFn,
}

impl Service<Uri> for HttpConnector {
    type Response = TokioIo<HttpConnection<Box<dyn MuxStream>>>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        let dial = self.dial.clone();
        Box::pin(async move {
            let (stream, is_h2) = dial().await?;
            Ok(TokioIo::new(HttpConnection::new(stream, is_h2)))
        })
    }
}

struct H3Transport {
    dial: H3DialFn,
    carrier: AsyncMutex<Option<Arc<H3Carrier>>>,
}

struct H3Carrier {
    sender: Mutex<SendRequest<Open, Bytes>>,
    connection: Connection,
    _endpoint: Endpoint,
    driver: JoinHandle<()>,
}

impl H3Carrier {
    async fn connect(dialed: QuicDialed) -> io::Result<Self> {
        let (mut conn, sender) = h3_client::builder()
            .max_field_section_size(MAX_H3_FIELD_SIZE)
            .send_grease(false)
            .build(Http3Connection::new(dialed.connection.clone()))
            .await
            .map_err(io::Error::other)?;
        let driver = tokio::spawn(async move {
            let _ = conn.wait_idle().await;
        });
        Ok(Self {
            sender: Mutex::new(sender),
            connection: dialed.connection,
            _endpoint: dialed.endpoint,
            driver,
        })
    }

    fn usable(&self) -> bool {
        self.connection.close_reason().is_none() && !self.driver.is_finished()
    }
}

impl H3Transport {
    async fn carrier(&self) -> io::Result<Arc<H3Carrier>> {
        let mut slot = self.carrier.lock().await;
        if let Some(existing) = slot.as_ref().filter(|c| c.usable()) {
            return Ok(existing.clone());
        }
        let dialed = (self.dial)().await?;
        let carrier = Arc::new(H3Carrier::connect(dialed).await?);
        *slot = Some(carrier.clone());
        Ok(carrier)
    }

    async fn close(&self) {
        if let Some(carrier) = self.carrier.lock().await.take() {
            carrier.connection.close(0u32.into(), b"httpht closed");
            carrier.driver.abort();
        }
    }
}

impl Dialer {
    /// Creates an HTTP/1.1 + HTTP/2 `httpht` dialer sharing one pooled Hyper client.
    pub fn new_http(url: &str, server_key: &str, dial: HttpDialFn) -> Self {
        let cancel = CancellationToken::new();
        let client = HyperClient::builder(HttpExecutor(cancel.clone()))
            .pool_max_idle_per_host(2 * PUSHERS + 2)
            .build(HttpConnector { dial });
        Self {
            url_prefix: format!("{}/", url.trim_end_matches('/')),
            key: derive_key(server_key),
            transport: ClientTransport::Http(Box::new(client)),
            cancel,
        }
    }

    /// Creates an HTTP/3 `httpht` dialer sharing one QUIC connection.
    pub fn new_h3(url: &str, server_key: &str, dial: H3DialFn) -> Self {
        Self {
            url_prefix: format!("{}/", url.trim_end_matches('/')),
            key: derive_key(server_key),
            transport: ClientTransport::Http3(Arc::new(H3Transport {
                dial,
                carrier: AsyncMutex::new(None),
            })),
            cancel: CancellationToken::new(),
        }
    }

    /// Returns a new stream immediately; pull/push HTTP requests run in background tasks.
    pub fn dial(&self) -> HttphtClientStream {
        let mut sid = [0u8; 16];
        let _ = getrandom::fill(&mut sid);
        let cancel = self.cancel.child_token();
        let inner = Arc::new(ClientConnInner {
            url_prefix: self.url_prefix.clone(),
            key: self.key,
            transport: self.transport.clone(),
            sid,
            cancel: cancel.clone(),
            state: Mutex::new(ClientConnState {
                rbuf: VecDeque::new(),
                read_waker: None,
                wbuf: VecDeque::new(),
                write_waker: None,
                seq: 0,
                low: 0,
                acks: HashSet::new(),
                err: None,
            }),
            wake_push: Notify::new(),
            wake_read_drain: Notify::new(),
        });

        tokio::spawn(pull_loop(inner.clone()));
        for _ in 0..PUSHERS {
            tokio::spawn(push_loop(inner.clone()));
        }

        HttphtClientStream { inner }
    }

    pub async fn close(&self) {
        self.cancel.cancel();
        if let ClientTransport::Http3(h3) = &self.transport {
            h3.close().await;
        }
    }
}

struct ClientConnInner {
    url_prefix: String,
    key: [u8; 32],
    transport: ClientTransport,
    sid: [u8; 16],
    cancel: CancellationToken,
    state: Mutex<ClientConnState>,
    wake_push: Notify,
    wake_read_drain: Notify,
}

struct ClientConnState {
    rbuf: VecDeque<u8>,
    read_waker: Option<Waker>,
    wbuf: VecDeque<u8>,
    write_waker: Option<Waker>,
    seq: u32,
    low: u32,
    acks: HashSet<u32>,
    err: Option<(io::ErrorKind, String)>,
}

impl ClientConnInner {
    fn fail(&self, err: io::Error) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.err.is_none() {
            st.err = Some((err.kind(), err.to_string()));
            self.cancel.cancel();
            if let Some(w) = st.read_waker.take() {
                w.wake();
            }
            if let Some(w) = st.write_waker.take() {
                w.wake();
            }
            self.wake_push.notify_waiters();
            self.wake_read_drain.notify_waiters();
        }
    }

    fn url_for(&self, kind: u8, seq: u32) -> String {
        let token = Token {
            sid: self.sid,
            kind,
            seq,
        }
        .encode(&self.key);
        format!("{}{}", self.url_prefix, token)
    }

    async fn push_received(&self, chunk: &[u8]) -> io::Result<()> {
        let mut off = 0usize;
        while off < chunk.len() {
            let notified = self.wake_read_drain.notified();
            {
                let mut st = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some((kind, msg)) = &st.err {
                    return Err(io::Error::new(*kind, msg.clone()));
                }
                let room = MAX_BUFFER.saturating_sub(st.rbuf.len());
                if room > 0 {
                    let take = room.min(chunk.len() - off);
                    st.rbuf.extend(&chunk[off..off + take]);
                    off += take;
                    if let Some(w) = st.read_waker.take() {
                        w.wake();
                    }
                    continue;
                }
            }
            tokio::select! {
                () = notified => {}
                () = self.cancel.cancelled() => {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "httpht closed"));
                }
            }
        }
        Ok(())
    }

    fn answered(&self, seq: u32) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.acks.insert(seq);
        loop {
            let low = st.low;
            if !st.acks.remove(&low) {
                break;
            }
            st.low = low.wrapping_add(1);
        }
        self.wake_push.notify_waiters();
    }
}

async fn post_push(inner: &ClientConnInner, seq: u32, body: Bytes) -> io::Result<()> {
    let url = inner.url_for(KIND_PUSH, seq);
    match &inner.transport {
        ClientTransport::Http(client) => {
            let req = Request::builder()
                .method(Method::POST)
                .uri(&url)
                .header(CONTENT_TYPE, "application/octet-stream")
                .body(Full::new(body))
                .map_err(io::Error::other)?;
            let resp = tokio::select! {
                res = client.request(req) => res.map_err(io::Error::other)?,
                () = inner.cancel.cancelled() => {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "httpht closed"));
                }
            };
            if resp.status() != StatusCode::OK {
                return Err(io::Error::other("httpht: unexpected response"));
            }
            drain_hyper_body(resp.into_body()).await;
            Ok(())
        }
        ClientTransport::Http3(h3) => {
            let carrier = h3.carrier().await?;
            let req = Request::builder()
                .method(Method::POST)
                .uri(&url)
                .header(CONTENT_TYPE, "application/octet-stream")
                .body(())
                .map_err(io::Error::other)?;
            let mut sender = carrier
                .sender
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let mut stream = sender.send_request(req).await.map_err(io::Error::other)?;
            if !body.is_empty() {
                stream.send_data(body).await.map_err(io::Error::other)?;
            }
            stream.finish().await.map_err(io::Error::other)?;
            let resp = stream.recv_response().await.map_err(io::Error::other)?;
            if resp.status() != StatusCode::OK {
                return Err(io::Error::other("httpht: unexpected response"));
            }
            while stream
                .recv_data()
                .await
                .map_err(io::Error::other)?
                .is_some()
            {}
            Ok(())
        }
    }
}

async fn drain_hyper_body(mut body: Incoming) {
    while let Some(Ok(_)) = body.frame().await {}
}

async fn pull_loop(inner: Arc<ClientConnInner>) {
    let mut seq = 0u32;
    loop {
        let url = inner.url_for(KIND_PULL, seq);
        let result = match &inner.transport {
            ClientTransport::Http(client) => pull_http(&inner, client, &url).await,
            ClientTransport::Http3(h3) => pull_h3(&inner, h3, &url).await,
        };
        if let Err(err) = result {
            inner.fail(err);
            return;
        }
        seq = seq.wrapping_add(1);
    }
}

async fn pull_http(
    inner: &ClientConnInner,
    client: &HyperClient<HttpConnector, Full<Bytes>>,
    url: &str,
) -> io::Result<()> {
    let req = Request::builder()
        .method(Method::POST)
        .uri(url)
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(Full::new(Bytes::new()))
        .map_err(io::Error::other)?;
    let resp = tokio::select! {
        res = client.request(req) => res.map_err(io::Error::other)?,
        () = inner.cancel.cancelled() => {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "httpht closed"));
        }
    };
    if resp.status() != StatusCode::OK {
        return Err(io::Error::other("httpht: unexpected response"));
    }
    let mut body = resp.into_body();
    loop {
        let frame = tokio::select! {
            next = body.frame() => next,
            () = inner.cancel.cancelled() => {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "httpht closed"));
            }
        };
        let Some(frame) = frame else {
            return Ok(());
        };
        let frame = frame.map_err(io::Error::other)?;
        if let Some(data) = frame.data_ref()
            && !data.is_empty()
        {
            inner.push_received(data).await?;
        }
    }
}

async fn pull_h3(inner: &ClientConnInner, h3: &H3Transport, url: &str) -> io::Result<()> {
    let carrier = h3.carrier().await?;
    let req = Request::builder()
        .method(Method::POST)
        .uri(url)
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(())
        .map_err(io::Error::other)?;
    let mut sender = carrier
        .sender
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let mut stream = tokio::select! {
        res = sender.send_request(req) => res.map_err(io::Error::other)?,
        () = inner.cancel.cancelled() => {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "httpht closed"));
        }
    };
    stream.finish().await.map_err(io::Error::other)?;
    let resp = tokio::select! {
        res = stream.recv_response() => res.map_err(io::Error::other)?,
        () = inner.cancel.cancelled() => {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "httpht closed"));
        }
    };
    if resp.status() != StatusCode::OK {
        return Err(io::Error::other("httpht: unexpected response"));
    }
    loop {
        let next = tokio::select! {
            res = stream.recv_data() => res.map_err(io::Error::other)?,
            () = inner.cancel.cancelled() => {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "httpht closed"));
            }
        };
        let Some(mut buf) = next else {
            return Ok(());
        };
        while buf.has_remaining() {
            let chunk = buf.chunk();
            inner.push_received(chunk).await?;
            let len = chunk.len();
            buf.advance(len);
        }
    }
}

async fn push_loop(inner: Arc<ClientConnInner>) {
    loop {
        let (seq, body) = loop {
            let notified = inner.wake_push.notified();
            {
                let mut st = inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if st.err.is_some() {
                    return;
                }
                if !st.wbuf.is_empty() && st.seq.wrapping_sub(st.low) < WINDOW {
                    let n = st.wbuf.len().min(MAX_PUSH);
                    let mut chunk = Vec::with_capacity(n);
                    for _ in 0..n {
                        if let Some(b) = st.wbuf.pop_front() {
                            chunk.push(b);
                        }
                    }
                    let seq = st.seq;
                    st.seq = st.seq.wrapping_add(1);
                    if let Some(w) = st.write_waker.take() {
                        w.wake();
                    }
                    break (seq, Bytes::from(chunk));
                }
            }
            tokio::select! {
                () = notified => {}
                () = inner.cancel.cancelled() => return,
            }
        };
        if let Err(err) = post_push(&inner, seq, body).await {
            inner.fail(err);
            return;
        }
        inner.answered(seq);
    }
}

/// Client-side stream carried over `httpht` POST push/pull exchanges.
pub struct HttphtClientStream {
    inner: Arc<ClientConnInner>,
}

impl Drop for HttphtClientStream {
    fn drop(&mut self) {
        self.inner
            .fail(io::Error::new(io::ErrorKind::BrokenPipe, "httpht closed"));
    }
}

impl AsyncRead for HttphtClientStream {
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
        if !st.rbuf.is_empty() {
            let n = st.rbuf.len().min(output.remaining());
            let (first, second) = st.rbuf.as_slices();
            if first.len() >= n {
                output.put_slice(&first[..n]);
            } else {
                output.put_slice(first);
                output.put_slice(&second[..n - first.len()]);
            }
            st.rbuf.drain(..n);
            drop(st);
            self.inner.wake_read_drain.notify_one();
            return Poll::Ready(Ok(()));
        }
        if let Some((kind, msg)) = &st.err {
            return Poll::Ready(Err(io::Error::new(*kind, msg.clone())));
        }
        st.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for HttphtClientStream {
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
        if let Some((kind, msg)) = &st.err {
            return Poll::Ready(Err(io::Error::new(*kind, msg.clone())));
        }
        if st.wbuf.len() >= MAX_BUFFER {
            st.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        st.wbuf.extend(data);
        drop(st);
        self.inner.wake_push.notify_one();
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner
            .fail(io::Error::new(io::ErrorKind::BrokenPipe, "httpht closed"));
        Poll::Ready(Ok(()))
    }
}
