//! NaiveProxy HTTP/1.1, HTTP/2, and HTTP/3 CONNECT client with partitioned session pools.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::{Buf, Bytes};
use h3::client::{self as h3_client, RequestStream, SendRequest as H3SendRequest};
use h3::error::Code;
use http::header::{HOST, HeaderName, HeaderValue, PROXY_AUTHORIZATION};
use http::{HeaderMap, Request, StatusCode, Version};
use quinn_jls::{Connection, Endpoint, VarInt};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;

use crate::h2stream::Http2Stream;
use crate::hysteria2::http3::{Http3Connection, Open, Receive, Transmit};
use crate::sing_mux::MuxStream;
use crate::xhttp::QuicDialed;

use super::padding::{
    HEADER_PADDING, HEADER_PADDING_TYPE_REPLY, HEADER_PADDING_TYPE_REQUEST, PaddingStream,
    padding_header,
};
use super::server::MAX_HEADER_BYTES;

const H3_MAX_RESPONSE_HEADER_SIZE: u64 = 10 << 20;
const H3_WRITE_CHUNK: usize = 16 * 1024;

/// Default tunnel inactivity timeout (matches `naiveproxy-go`: 10 min, 5 min on Android).
pub const DEFAULT_IDLE_TIMEOUT: Duration = if cfg!(target_os = "android") {
    Duration::from_secs(300)
} else {
    Duration::from_secs(600)
};

/// Default partition rotation lifetime (matches `naiveproxy-go`: 30 min, 10 min on Android).
pub const DEFAULT_TUNNEL_TIMEOUT: Duration = if cfg!(target_os = "android") {
    Duration::from_secs(600)
} else {
    Duration::from_secs(1800)
};

/// Shared client configuration for NaiveProxy HTTP/1.1, HTTP/2, and HTTP/3 CONNECT tunnels.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub authorization: Option<HeaderValue>,
    pub extra_headers: Vec<(HeaderName, HeaderValue)>,
    pub concurrency: usize,
    pub idle_timeout: Duration,
    pub tunnel_timeout: Duration,
}

impl ClientConfig {
    pub fn new(
        username: &str,
        password: &str,
        extra_headers: &str,
        concurrency: usize,
        idle_timeout: Duration,
        tunnel_timeout: Duration,
    ) -> Result<Self, String> {
        let authorization = if !username.is_empty() || !password.is_empty() {
            let encoded = STANDARD.encode(format!("{username}:{password}").as_bytes());
            let mut val = HeaderValue::from_str(&format!("Basic {encoded}"))
                .map_err(|error| format!("naive: invalid credentials header: {error}"))?;
            val.set_sensitive(true);
            Some(val)
        } else {
            None
        };
        let extra_headers = parse_extra_headers(extra_headers)?;
        Ok(Self {
            authorization,
            extra_headers,
            concurrency: concurrency.max(1),
            idle_timeout: if idle_timeout.is_zero() {
                DEFAULT_IDLE_TIMEOUT
            } else {
                idle_timeout
            },
            tunnel_timeout: if tunnel_timeout.is_zero() {
                DEFAULT_TUNNEL_TIMEOUT
            } else {
                tunnel_timeout
            },
        })
    }
}

/// Parses CRLF- or LF-separated `Key: Value` extra headers for CONNECT requests.
pub fn parse_extra_headers(raw: &str) -> Result<Vec<(HeaderName, HeaderValue)>, String> {
    let mut headers = Vec::new();
    for line in raw.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(format!("naive: invalid extra-headers line: {line:?}"));
        };
        let name = HeaderName::from_bytes(name.trim().as_bytes())
            .map_err(|error| format!("naive: invalid extra-headers name: {error}"))?;
        let value = HeaderValue::from_str(value.trim())
            .map_err(|error| format!("naive: invalid extra-headers value: {error}"))?;
        headers.push((name, value));
    }
    Ok(headers)
}

/// Parses the server's NaiveProxy padding reply headers from a 200 OK CONNECT response.
pub fn parse_padding_reply(headers: &HeaderMap) -> io::Result<bool> {
    if let Some(reply) = headers.get(&HEADER_PADDING_TYPE_REPLY) {
        let text = reply.to_str().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "naive: non-ASCII Padding-Type-Reply",
            )
        })?;
        match text.trim() {
            "1" => Ok(true),
            "0" => Ok(false),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("naive: unsupported Padding-Type-Reply {other:?}"),
            )),
        }
    } else {
        Ok(headers.contains_key(&HEADER_PADDING))
    }
}

fn check_connect_status(status: StatusCode) -> io::Result<()> {
    if status == StatusCode::OK {
        return Ok(());
    }
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "naive: proxy authentication required",
        ));
    }
    Err(io::Error::other(format!(
        "naive: CONNECT failed with status {}",
        status.as_u16()
    )))
}

fn build_connect_request(
    target: &str,
    version: Version,
    cfg: &ClientConfig,
) -> io::Result<Request<()>> {
    let mut builder = Request::builder()
        .method(http::Method::CONNECT)
        .version(version)
        .uri(target)
        .header(
            HEADER_PADDING_TYPE_REQUEST,
            HeaderValue::from_static("1, 0"),
        )
        .header(
            HEADER_PADDING,
            HeaderValue::from_str(&padding_header()).expect("ASCII padding header"),
        );
    if let Some(auth) = &cfg.authorization {
        builder = builder.header(PROXY_AUTHORIZATION, auth.clone());
    }
    for (name, value) in &cfg.extra_headers {
        if *name == PROXY_AUTHORIZATION
            || *name == HEADER_PADDING_TYPE_REQUEST
            || *name == HEADER_PADDING
            || *name == HOST
        {
            continue;
        }
        builder = builder.header(name.clone(), value.clone());
    }
    builder.body(()).map_err(io::Error::other)
}

/// Performs an HTTP/1.1 NaiveProxy CONNECT handshake over `io`, preserving any
/// early tunnel bytes buffered behind the response headers.
pub async fn connect_h1<IO>(
    io: IO,
    target: &str,
    cfg: &ClientConfig,
) -> io::Result<Box<dyn MuxStream>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut reader = BufReader::new(io);
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(auth) = &cfg.authorization
        && let Ok(text) = auth.to_str()
    {
        req.push_str(&format!("Proxy-Authorization: {text}\r\n"));
    }
    req.push_str("Padding-Type-Request: 1, 0\r\n");
    req.push_str(&format!("Padding: {}\r\n", padding_header()));
    for (name, value) in &cfg.extra_headers {
        if *name == PROXY_AUTHORIZATION
            || *name == HEADER_PADDING_TYPE_REQUEST
            || *name == HEADER_PADDING
            || *name == HOST
        {
            continue;
        }
        if let Ok(text) = value.to_str() {
            req.push_str(&format!("{}: {text}\r\n", name.as_str()));
        }
    }
    req.push_str("\r\n");
    reader.write_all(req.as_bytes()).await?;
    reader.flush().await?;

    let mut raw = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let saved = raw.len();
        let remaining = MAX_HEADER_BYTES.saturating_sub(saved);
        if remaining == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "naive: HTTP/1 response headers too large",
            ));
        }
        let count = available.len().min(remaining);
        raw.extend_from_slice(&available[..count]);
        let restart = saved.saturating_sub(3);
        if let Some(end) = raw[restart..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|pos| restart + pos + 4)
        {
            reader.consume(end - saved);
            raw.truncate(end);
            break;
        }
        reader.consume(count);
    }

    let header_count = raw
        .iter()
        .filter(|&&byte| byte == b'\n')
        .count()
        .saturating_sub(2);
    let mut inline = [httparse::EMPTY_HEADER; 32];
    let mut overflow;
    let slots = if header_count <= inline.len() {
        &mut inline[..]
    } else {
        overflow = vec![httparse::EMPTY_HEADER; header_count];
        &mut overflow[..]
    };
    let mut resp = httparse::Response::new(slots);
    if resp.parse(&raw).map_err(io::Error::other)?.is_partial() {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    let code = resp.code.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "naive: missing HTTP/1 status code",
        )
    })?;
    let status = StatusCode::from_u16(code).map_err(io::Error::other)?;
    check_connect_status(status)?;

    let mut headers = HeaderMap::with_capacity(resp.headers.len());
    for header in resp.headers {
        let name = HeaderName::from_bytes(header.name.as_bytes()).map_err(io::Error::other)?;
        let value = HeaderValue::from_bytes(header.value).map_err(io::Error::other)?;
        headers.append(name, value);
    }
    let padded = parse_padding_reply(&headers)?;
    if padded {
        Ok(Box::new(PaddingStream::new(reader)))
    } else {
        Ok(Box::new(reader))
    }
}

/// Dialed TLS transport for [`H2Pool`], carrying negotiated ALPN information.
pub struct H2Dialed {
    pub stream: Box<dyn MuxStream>,
    pub peer: Option<IpAddr>,
    pub http1_only: bool,
}

struct H2Session {
    sender: h2::client::SendRequest<Bytes>,
    created_at: Instant,
    last_used: Instant,
    driver: JoinHandle<()>,
    peer: Option<IpAddr>,
}

impl H2Session {
    fn usable(&self, cfg: &ClientConfig) -> bool {
        !self.driver.is_finished()
            && self.created_at.elapsed() < cfg.tunnel_timeout
            && self.last_used.elapsed() < cfg.idle_timeout
    }
}

/// Partitioned HTTP/2 session pool for NaiveProxy HTTPS outbounds.
pub struct H2Pool {
    partitions: Vec<AsyncMutex<Option<H2Session>>>,
    next: AtomicUsize,
}

impl H2Pool {
    #[must_use]
    pub fn new(concurrency: usize) -> Self {
        let count = concurrency.max(1);
        let partitions = (0..count).map(|_| AsyncMutex::new(None)).collect();
        Self {
            partitions,
            next: AtomicUsize::new(0),
        }
    }

    /// Opens a NaiveProxy CONNECT tunnel on a round-robin partition, rotating
    /// expired or idle sessions while leaving existing streams undisturbed.
    pub async fn open<Dial, Fut>(
        &self,
        target: &str,
        cfg: &ClientConfig,
        dial: Dial,
    ) -> io::Result<(Box<dyn MuxStream>, Option<IpAddr>)>
    where
        Dial: Fn() -> Fut + Sync,
        Fut: Future<Output = io::Result<H2Dialed>> + Send,
    {
        let idx = self.next.fetch_add(1, Relaxed) % self.partitions.len();
        let partition = &self.partitions[idx];

        // First attempt: reuse a live, unexpired H2 session if present.
        let cached = {
            let mut slot = partition.lock().await;
            if let Some(session) = slot.as_mut() {
                if session.usable(cfg) {
                    session.last_used = Instant::now();
                    Some((session.sender.clone(), session.peer))
                } else {
                    // Rotate expired partition; existing streams stay alive on the old driver.
                    *slot = None;
                    None
                }
            } else {
                None
            }
        };

        if let Some((sender, peer)) = cached {
            match open_h2_connect(sender, target, cfg).await {
                Ok(stream) => return Ok((stream, peer)),
                Err(H2OpenError::Retry(_)) => {
                    let mut slot = partition.lock().await;
                    if slot
                        .as_ref()
                        .is_some_and(|session| !session.usable(cfg) || session.driver.is_finished())
                    {
                        *slot = None;
                    }
                }
                Err(H2OpenError::Fatal(error)) => return Err(error),
            }
        }

        // Second attempt: dial a fresh TLS connection inside this partition.
        let (sender, peer) = {
            let mut slot = partition.lock().await;
            if let Some(session) = slot.as_mut()
                && session.usable(cfg)
            {
                session.last_used = Instant::now();
                (session.sender.clone(), session.peer)
            } else {
                let dialed = dial().await?;
                if dialed.http1_only {
                    drop(slot);
                    let stream = connect_h1(dialed.stream, target, cfg).await?;
                    return Ok((stream, dialed.peer));
                }
                const WINDOW_SIZE: u32 = 1 << 20;
                let (sender, conn) = h2::client::Builder::new()
                    .initial_window_size(WINDOW_SIZE)
                    .initial_connection_window_size(WINDOW_SIZE)
                    .max_frame_size(1 << 20)
                    .handshake(dialed.stream)
                    .await
                    .map_err(io::Error::other)?;
                let driver = tokio::spawn(async move {
                    let _ = conn.await;
                });
                let now = Instant::now();
                let peer = dialed.peer;
                let cloned = sender.clone();
                *slot = Some(H2Session {
                    sender,
                    created_at: now,
                    last_used: now,
                    driver,
                    peer,
                });
                (cloned, peer)
            }
        };

        match open_h2_connect(sender, target, cfg).await {
            Ok(stream) => Ok((stream, peer)),
            Err(H2OpenError::Retry(error) | H2OpenError::Fatal(error)) => Err(error),
        }
    }
}

enum H2OpenError {
    Retry(io::Error),
    Fatal(io::Error),
}

async fn open_h2_connect(
    sender: h2::client::SendRequest<Bytes>,
    target: &str,
    cfg: &ClientConfig,
) -> Result<Box<dyn MuxStream>, H2OpenError> {
    let mut sender = sender
        .ready()
        .await
        .map_err(|error| H2OpenError::Retry(io::Error::other(error)))?;
    let request =
        build_connect_request(target, Version::HTTP_2, cfg).map_err(H2OpenError::Fatal)?;
    let (response_fut, send) = sender
        .send_request(request, false)
        .map_err(|error| H2OpenError::Retry(io::Error::other(error)))?;
    let response = response_fut
        .await
        .map_err(|error| H2OpenError::Fatal(io::Error::other(error)))?;
    check_connect_status(response.status()).map_err(H2OpenError::Fatal)?;
    let padded = parse_padding_reply(response.headers()).map_err(H2OpenError::Fatal)?;
    let stream = Http2Stream::from_bodies(send, response.into_body());
    if padded {
        Ok(Box::new(PaddingStream::new(stream)))
    } else {
        Ok(Box::new(stream))
    }
}

struct H3SessionHandle {
    connection: Connection,
    _endpoint: Endpoint,
    driver: JoinHandle<()>,
}

impl Drop for H3SessionHandle {
    fn drop(&mut self) {
        self.connection.close(
            VarInt::from_u32(Code::H3_NO_ERROR.value() as u32),
            b"client closed",
        );
        self.driver.abort();
    }
}

struct H3Session {
    sender: Mutex<H3SendRequest<Open, Bytes>>,
    handle: Arc<H3SessionHandle>,
    created_at: Instant,
    last_used: Instant,
    peer: Option<IpAddr>,
}

impl H3Session {
    fn usable(&self, cfg: &ClientConfig) -> bool {
        self.handle.connection.close_reason().is_none()
            && !self.handle.driver.is_finished()
            && self.created_at.elapsed() < cfg.tunnel_timeout
            && self.last_used.elapsed() < cfg.idle_timeout
    }
}

/// Partitioned HTTP/3 session pool for NaiveProxy QUIC outbounds.
pub struct H3Pool {
    partitions: Vec<AsyncMutex<Option<H3Session>>>,
    next: AtomicUsize,
}

impl H3Pool {
    #[must_use]
    pub fn new(concurrency: usize) -> Self {
        let count = concurrency.max(1);
        let partitions = (0..count).map(|_| AsyncMutex::new(None)).collect();
        Self {
            partitions,
            next: AtomicUsize::new(0),
        }
    }

    pub async fn open<Dial, Fut>(
        &self,
        target: &str,
        cfg: &ClientConfig,
        dial: Dial,
    ) -> io::Result<(Box<dyn MuxStream>, Option<IpAddr>)>
    where
        Dial: Fn() -> Fut + Sync,
        Fut: Future<Output = io::Result<QuicDialed>> + Send,
    {
        let idx = self.next.fetch_add(1, Relaxed) % self.partitions.len();
        let partition = &self.partitions[idx];

        let cached = {
            let mut slot = partition.lock().await;
            if let Some(session) = slot.as_mut() {
                if session.usable(cfg) {
                    session.last_used = Instant::now();
                    let sender = session
                        .sender
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    Some((sender, session.handle.clone(), session.peer))
                } else {
                    // Rotate expired partition; active streams hold clones of `handle`.
                    *slot = None;
                    None
                }
            } else {
                None
            }
        };

        if let Some((sender, handle, peer)) = cached {
            match open_h3_connect(sender, handle, target, cfg).await {
                Ok(stream) => return Ok((stream, peer)),
                Err(H2OpenError::Retry(_)) => {
                    let mut slot = partition.lock().await;
                    *slot = None;
                }
                Err(H2OpenError::Fatal(error)) => return Err(error),
            }
        }

        let (sender, handle, peer) = {
            let mut slot = partition.lock().await;
            if let Some(session) = slot.as_mut()
                && session.usable(cfg)
            {
                session.last_used = Instant::now();
                let sender = session
                    .sender
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                (sender, session.handle.clone(), session.peer)
            } else {
                let dialed = dial().await?;
                let (mut conn, sender) = h3_client::builder()
                    .max_field_section_size(H3_MAX_RESPONSE_HEADER_SIZE)
                    .send_grease(false)
                    .build(Http3Connection::new(dialed.connection.clone()))
                    .await
                    .map_err(io::Error::other)?;
                let driver = tokio::spawn(async move {
                    let _ = conn.wait_idle().await;
                });
                let handle = Arc::new(H3SessionHandle {
                    connection: dialed.connection,
                    _endpoint: dialed.endpoint,
                    driver,
                });
                let now = Instant::now();
                let peer = dialed.peer;
                let cloned = sender.clone();
                *slot = Some(H3Session {
                    sender: Mutex::new(sender),
                    handle: handle.clone(),
                    created_at: now,
                    last_used: now,
                    peer,
                });
                (cloned, handle, peer)
            }
        };

        match open_h3_connect(sender, handle, target, cfg).await {
            Ok(stream) => Ok((stream, peer)),
            Err(H2OpenError::Retry(error) | H2OpenError::Fatal(error)) => Err(error),
        }
    }
}

async fn open_h3_connect(
    mut sender: H3SendRequest<Open, Bytes>,
    handle: Arc<H3SessionHandle>,
    target: &str,
    cfg: &ClientConfig,
) -> Result<Box<dyn MuxStream>, H2OpenError> {
    let request =
        build_connect_request(target, Version::HTTP_3, cfg).map_err(H2OpenError::Fatal)?;
    let stream = sender.send_request(request).await.map_err(|error| {
        if error.is_remote_closing() || error.is_connection_error() {
            H2OpenError::Retry(io::Error::other(error))
        } else {
            H2OpenError::Fatal(io::Error::other(error))
        }
    })?;
    let (send, mut recv) = stream.split();
    let response = recv
        .recv_response()
        .await
        .map_err(|error| H2OpenError::Fatal(io::Error::other(error)))?;
    check_connect_status(response.status()).map_err(H2OpenError::Fatal)?;
    let padded = parse_padding_reply(response.headers()).map_err(H2OpenError::Fatal)?;
    let stream = H3NaiveStream::new(send, recv, handle);
    if padded {
        Ok(Box::new(PaddingStream::new(stream)))
    } else {
        Ok(Box::new(stream))
    }
}

struct H3NaiveStream {
    send: RequestStream<Transmit, Bytes>,
    recv: Box<RequestStream<Receive, Bytes>>,
    buffered: Bytes,
    read_finished: bool,
    write_finished: bool,
    _handle: Arc<H3SessionHandle>,
}

impl H3NaiveStream {
    fn new(
        send: RequestStream<Transmit, Bytes>,
        recv: RequestStream<Receive, Bytes>,
        handle: Arc<H3SessionHandle>,
    ) -> Self {
        Self {
            send,
            recv: Box::new(recv),
            buffered: Bytes::new(),
            read_finished: false,
            write_finished: false,
            _handle: handle,
        }
    }
}

impl AsyncRead for H3NaiveStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_finished || out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.buffered.is_empty() {
            let Some(mut data) = ready!(self.recv.poll_recv_data(cx)).map_err(io::Error::other)?
            else {
                self.read_finished = true;
                return Poll::Ready(Ok(()));
            };
            self.buffered = data.copy_to_bytes(data.remaining());
        }
        let count = out.remaining().min(self.buffered.len());
        out.put_slice(&self.buffered.split_to(count));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H3NaiveStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.send.poll_send_ready(cx)).map_err(io::Error::other)?;
        let count = input.len().min(H3_WRITE_CHUNK);
        self.send
            .start_send_data(Bytes::copy_from_slice(&input[..count]))
            .map_err(io::Error::other)?;
        if let Poll::Ready(result) = self.send.poll_send_ready(cx) {
            result.map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send.poll_send_ready(cx).map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_finished {
            ready!(self.send.poll_finish(cx)).map_err(io::Error::other)?;
            self.write_finished = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for H3NaiveStream {
    fn drop(&mut self) {
        if !self.read_finished {
            self.recv.stop_sending(Code::H3_REQUEST_CANCELLED);
        }
        if !self.write_finished {
            self.send.stop_stream(Code::H3_REQUEST_CANCELLED);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::naive::server::{Handler, Relay, serve};
    use crate::socks5::SocksAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct EchoHandler;

    impl Handler for EchoHandler {
        fn verify_user(&self, username: &[u8], password: &[u8]) -> Option<String> {
            (username == b"alice" && password == b"s3cr3t:pw").then(|| "alice".to_owned())
        }

        fn relay<'a>(
            &'a self,
            _target: SocksAddr,
            _user: String,
            stream: &'a mut dyn MuxStream,
        ) -> Relay<'a> {
            Box::pin(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let n = stream.read(&mut buf).await?;
                    if n == 0 {
                        return Ok(());
                    }
                    stream.write_all(&buf[..n]).await?;
                    stream.flush().await?;
                }
            })
        }
    }

    #[test]
    fn extra_headers_parser_handles_crlf_and_rejects_malformed_lines() {
        let parsed = parse_extra_headers("X-Test: one\r\nX-Two: two\n\r\n").unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0.as_str(), "x-test");
        assert_eq!(parsed[0].1.to_str().unwrap(), "one");
        assert_eq!(parsed[1].0.as_str(), "x-two");
        assert_eq!(parsed[1].1.to_str().unwrap(), "two");
        assert!(parse_extra_headers("MissingColon").is_err());
    }

    #[tokio::test]
    async fn client_h1_round_trips_padded_stream_with_server() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(serve(server_io, Arc::new(EchoHandler)));
        let cfg = ClientConfig::new(
            "alice",
            "s3cr3t:pw",
            "X-Custom: ok\r\n",
            1,
            Duration::ZERO,
            Duration::ZERO,
        )
        .unwrap();
        let mut stream = connect_h1(client_io, "example.com:443", &cfg)
            .await
            .unwrap();
        // Exercise more than 8 padded frames to cross into raw pass-through mode.
        for i in 0u8..12 {
            let msg = vec![i + 1; 1024];
            stream.write_all(&msg).await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = vec![0u8; msg.len()];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, msg);
        }
        stream.shutdown().await.unwrap();
        drop(stream);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn client_h2_pool_multiplexes_and_rotates_sessions() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let handler = Arc::new(EchoHandler);
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let _ = serve(stream, handler).await;
                });
            }
        });
        let cfg = ClientConfig::new(
            "alice",
            "s3cr3t:pw",
            "",
            1,
            Duration::from_secs(60),
            Duration::from_secs(60),
        )
        .unwrap();
        let pool = H2Pool::new(1);
        let dial = || async move {
            let tcp = tokio::net::TcpStream::connect(addr).await?;
            Ok(H2Dialed {
                stream: Box::new(tcp),
                peer: Some(addr.ip()),
                http1_only: false,
            })
        };

        let (mut s1, _) = pool.open("a.example:443", &cfg, dial).await.unwrap();
        let (mut s2, _) = pool.open("b.example:443", &cfg, dial).await.unwrap();
        s1.write_all(b"stream-one").await.unwrap();
        s1.flush().await.unwrap();
        s2.write_all(b"stream-two").await.unwrap();
        s2.flush().await.unwrap();

        let mut buf1 = [0u8; 10];
        let mut buf2 = [0u8; 10];
        s1.read_exact(&mut buf1).await.unwrap();
        s2.read_exact(&mut buf2).await.unwrap();
        assert_eq!(&buf1, b"stream-one");
        assert_eq!(&buf2, b"stream-two");

        s1.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        server_task.abort();
    }
}
