//! RFC 6455 WebSocket byte-stream transport (with V2Ray/mihomo `max-early-data` header support)
//! and HTTPUpgrade (`Upgrade: websocket` raw byte-stream) transport.
//!
//! Ported from `reference/mihomo/transport/vmess/websocket.go` and `transport/v2ray-plugin/`.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use http::header::HeaderName;
use percent_encoding::percent_decode_str;
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::http_path::escape_path;

mod cover_headers;
mod httpupgrade;

pub use cover_headers::random_user_agent;
pub use httpupgrade::{HttpUpgradeStream, connect_httpupgrade, connect_httpupgrade_fast};

const WS_MAGIC_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const OP_CONT: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

/// Configuration for WebSocket and HTTPUpgrade client handshakes.
#[derive(Debug, Clone)]
pub struct WsOptions {
    pub path: String,
    pub host: String,
    pub headers: Vec<(String, String)>,
    /// Maximum first-write bytes to include in the upgrade request.
    pub max_early_data: usize,
    /// Optional V2Ray early-data header name (e.g. `Sec-WebSocket-Protocol`).
    pub early_data_header: Option<String>,
    /// Optional initial payload to carry in early-data header (when enabled).
    pub early_data: Vec<u8>,
    /// Enables writes before the peer replies to an HTTPUpgrade request.
    pub httpupgrade_fast_open: bool,
}

impl Default for WsOptions {
    fn default() -> Self {
        Self {
            path: "/".to_string(),
            host: "localhost".to_string(),
            headers: Vec::new(),
            max_early_data: 0,
            early_data_header: None,
            early_data: Vec::new(),
            httpupgrade_fast_open: false,
        }
    }
}

impl WsOptions {
    /// Applies the default plaintext VLESS cover headers while preserving an explicit user agent.
    pub fn set_random_host(&mut self) {
        self.host = cover_headers::random_host();
        let user_agent = |name: &str| name.eq_ignore_ascii_case("User-Agent");
        if self
            .headers
            .iter()
            .find(|(name, _)| user_agent(name))
            .is_none_or(|(_, value)| value.is_empty())
        {
            self.headers.retain(|(name, _)| !user_agent(name));
            self.headers
                .push(("User-Agent".to_owned(), random_user_agent().to_owned()));
        }
    }

    /// The legacy `ed` query parameter takes precedence over explicit early-data options.
    pub fn apply_early_data_query(&mut self) {
        let (path, query) = split_request_target(&self.path);
        let mut pairs: Vec<_> = form_urlencoded::parse(query.as_bytes()).collect();
        let Some(value) = pairs.iter().find(|(name, _)| name == "ed") else {
            return;
        };
        let Ok(limit) = value.1.parse::<isize>() else {
            return;
        };
        self.max_early_data = usize::try_from(limit).unwrap_or_default();
        self.early_data_header = Some("Sec-WebSocket-Protocol".to_owned());
        pairs.retain(|(name, _)| name != "ed");
        pairs.sort_by(|(left, _), (right, _)| left.cmp(right));
        let query = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish()
            .replace("%7E", "~")
            .replace('*', "%2A");
        self.path = if query.is_empty() {
            path.to_owned()
        } else {
            format!("{path}?{query}")
        };
    }

    fn upgrade_request(&self, key: Option<&str>) -> io::Result<String> {
        let (path, query) = split_request_target(&self.path);
        if query.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid WebSocket query",
            ));
        }
        let (header, suffix) = if self.early_data.is_empty() {
            (None, String::new())
        } else {
            let encoded = URL_SAFE_NO_PAD.encode(&self.early_data);
            if let Some(name) = self
                .early_data_header
                .as_deref()
                .filter(|name| !name.is_empty())
            {
                HeaderName::from_bytes(name.as_bytes())
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
                (Some((name, encoded)), String::new())
            } else {
                (None, encoded)
            }
        };
        let decoded: Vec<_> = percent_decode_str(path).collect();
        let mut target = String::new();
        if !decoded.starts_with(b"/") {
            target.push('/');
        }
        target.extend(escape_path(&decoded));
        target.push_str(&suffix);
        if !query.is_empty() {
            target.push('?');
            target.push_str(query);
        }
        let mut request = format!(
            "GET {target} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
            self.host,
        );
        if let Some(key) = key {
            request.push_str(&format!(
                "Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
            ));
        }
        for (name, value) in &self.headers {
            let automatic = ["host", "connection", "upgrade"]
                .iter()
                .any(|reserved| name.eq_ignore_ascii_case(reserved));
            let framed = key.is_some()
                && (name.eq_ignore_ascii_case("sec-websocket-key")
                    || name.eq_ignore_ascii_case("sec-websocket-version"));
            let replaced = header
                .as_ref()
                .is_some_and(|(early, _)| name.eq_ignore_ascii_case(early));
            if !automatic && !framed && !replaced {
                request.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        if let Some((name, encoded)) = header {
            request.push_str(&format!("{name}: {encoded}\r\n"));
        }
        request.push_str("\r\n");
        Ok(request)
    }
}

fn split_request_target(input: &str) -> (&str, &str) {
    let input = input.split_once('#').map_or(input, |(target, _)| target);
    let (path, query) = input.split_once('?').unwrap_or((input, ""));
    let path = if let Some((_, absolute)) = path
        .split_once("://")
        .filter(|(scheme, _)| !scheme.contains('/'))
    {
        absolute.find('/').map_or("", |index| &absolute[index..])
    } else {
        path
    };
    (path, query)
}

/// Accepts an incoming HTTPUpgrade request on a server stream and replies `101 Switching Protocols`.
pub async fn accept_httpupgrade<IO: AsyncRead + AsyncWrite + Unpin>(mut io: IO) -> io::Result<IO> {
    let head = read_http_header_block(&mut io).await?;
    let has_upgrade = head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("upgrade:"));
    if !has_upgrade {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing Upgrade header in HTTPUpgrade request",
        ));
    }
    io.write_all(
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .await?;
    io.flush().await?;
    Ok(io)
}

/// Performs an RFC 6455 WebSocket client handshake over `io` and returns a framed [`WsStream`].
pub async fn connect_ws<IO: AsyncRead + AsyncWrite + Unpin>(
    mut io: IO,
    opts: &WsOptions,
) -> io::Result<WsStream<IO>> {
    let mut nonce = [0u8; 16];
    rand::rng().fill(&mut nonce);
    let key = BASE64_STD.encode(nonce);
    let expected_accept = compute_ws_accept(&key);

    let req = opts.upgrade_request(Some(&key))?;
    io.write_all(req.as_bytes()).await?;
    io.flush().await?;

    let head = read_http_header_block(&mut io).await?;
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 101 ") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("WebSocket upgrade failed: {status_line}"),
        ));
    }

    let got_accept = head.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.eq_ignore_ascii_case("sec-websocket-accept")
            .then(|| v.trim().to_string())
    });
    if got_accept.as_deref() != Some(expected_accept.as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Sec-WebSocket-Accept mismatch",
        ));
    }

    Ok(WsStream::new(io, true))
}

/// Accepts an RFC 6455 WebSocket upgrade on a server stream and returns a framed [`WsStream`].
pub async fn accept_ws<IO: AsyncRead + AsyncWrite + Unpin>(mut io: IO) -> io::Result<WsStream<IO>> {
    let head = read_http_header_block(&mut io).await?;
    let key = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("sec-websocket-key")
                .then(|| v.trim().to_string())
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing Sec-WebSocket-Key"))?;
    let accept = compute_ws_accept(&key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    io.write_all(resp.as_bytes()).await?;
    io.flush().await?;
    Ok(WsStream::new(io, false))
}

async fn read_http_header_block<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<String> {
    let mut head = HeaderBlock::default();
    std::future::poll_fn(|cx| head.poll_read(r, cx)).await?;
    String::from_utf8(head.0)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP headers"))
}

#[derive(Default)]
struct HeaderBlock(Vec<u8>);

impl HeaderBlock {
    /// Reads only the header bytes so the subsequent stream can use the original reader.
    fn poll_read(
        &mut self,
        stream: &mut (impl AsyncRead + Unpin),
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let mut byte = [0];
        while self.0.len() < 16 * 1024 {
            let mut next = ReadBuf::new(&mut byte);
            ready!(Pin::new(&mut *stream).poll_read(cx, &mut next))?;
            if next.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.0.push(byte[0]);
            if self.0.ends_with(b"\n\r\n") || self.0.ends_with(b"\n\n") {
                return Poll::Ready(Ok(()));
            }
        }
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP upgrade header exceeds 16 KiB",
        )))
    }
}

/// RFC 6455 framed WebSocket stream exposed as a continuous `AsyncRead + AsyncWrite` byte stream.
pub struct WsStream<IO> {
    io: IO,
    is_client: bool,
    read_raw: Vec<u8>,
    frame: FramePayload,
    fragmented: Option<bool>,
    flush_control: bool,
    eof: bool,
    shutdown: ShutdownMode,
    close_sent: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
}

#[derive(PartialEq, Eq)]
enum ShutdownMode {
    Socket,
    CloseFrame,
    Flush,
}

#[derive(Default)]
struct FramePayload {
    remaining: usize,
    mask: Option<[u8; 4]>,
    offset: usize,
}

struct FrameHeader {
    flags: u8,
    opcode: u8,
    length: usize,
    mask: Option<[u8; 4]>,
    size: usize,
}

impl FrameHeader {
    fn parse(bytes: &[u8]) -> io::Result<Option<Self>> {
        let [first, flags, ..] = bytes else {
            return Ok(None);
        };
        let (length, mut size) = match flags & 0x7f {
            126 => {
                let Some(ext) = bytes.get(2..4) else {
                    return Ok(None);
                };
                (u64::from(u16::from_be_bytes(ext.try_into().unwrap())), 4)
            }
            127 => {
                let Some(ext) = bytes.get(2..10) else {
                    return Ok(None);
                };
                (u64::from_be_bytes(ext.try_into().unwrap()), 10)
            }
            n => (u64::from(n), 2),
        };
        if length > i64::MAX as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid WS frame length",
            ));
        }
        let length = usize::try_from(length)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let mask = if flags & 0x80 != 0 {
            let Some(key) = bytes.get(size..size + 4) else {
                return Ok(None);
            };
            size += 4;
            Some(key.try_into().unwrap())
        } else {
            None
        };
        Ok(Some(Self {
            flags: first & 0xf0,
            opcode: first & 0x0f,
            length,
            mask,
            size,
        }))
    }
}

impl<IO> WsStream<IO> {
    /// Wraps an already-upgraded transport in a WebSocket frame codec.
    pub fn new(io: IO, is_client: bool) -> Self {
        Self {
            io,
            is_client,
            read_raw: Vec::with_capacity(4096),
            frame: FramePayload::default(),
            fragmented: None,
            flush_control: false,
            eof: false,
            shutdown: ShutdownMode::Socket,
            close_sent: false,
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }

    /// Sends an RFC 6455 normal close before shutting down the underlying stream.
    pub fn with_close_on_shutdown(mut self) -> Self {
        self.shutdown = ShutdownMode::CloseFrame;
        self
    }

    /// Flushes buffered frames on write shutdown and keeps the WebSocket open for reading.
    pub fn with_flush_only_shutdown(mut self) -> Self {
        self.shutdown = ShutdownMode::Flush;
        self
    }

    /// Enforces RFC 6455 header rules without negotiated extensions.
    pub fn with_strict_frame_headers(mut self) -> Self {
        self.fragmented = Some(false);
        self
    }

    fn validate_frame_header(&mut self, header: &FrameHeader) -> io::Result<()> {
        let Some(fragmented) = &mut self.fragmented else {
            return Ok(());
        };
        let final_frame = header.flags & 0x80 != 0;
        let control = header.opcode & 0x08 != 0;
        if header.flags & 0x70 != 0
            || header.mask.is_some() == self.is_client
            || (control && !final_frame)
            || (!control && (*fragmented != (header.opcode == OP_CONT)))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid WS frame header",
            ));
        }
        if !control {
            *fragmented = !final_frame;
        }
        Ok(())
    }

    fn read_buffered(&mut self, output: &mut ReadBuf<'_>) -> io::Result<()> {
        loop {
            if self.frame.remaining != 0 {
                let length = self
                    .frame
                    .remaining
                    .min(self.read_raw.len())
                    .min(output.remaining());
                let payload = &mut self.read_raw[..length];
                if let Some(mask) = self.frame.mask {
                    for (index, byte) in payload.iter_mut().enumerate() {
                        *byte ^= mask[(self.frame.offset + index) & 3];
                    }
                    self.frame.offset = (self.frame.offset + length) & 3;
                }
                output.put_slice(payload);
                self.read_raw.drain(..length);
                self.frame.remaining -= length;
                return Ok(());
            }
            let Some(header) = FrameHeader::parse(&self.read_raw)? else {
                return Ok(());
            };
            self.validate_frame_header(&header)?;
            if matches!(header.opcode, OP_CONT | OP_TEXT | OP_BINARY) {
                self.read_raw.drain(..header.size);
                self.frame = FramePayload {
                    remaining: header.length,
                    mask: header.mask,
                    offset: 0,
                };
                continue;
            }
            if !matches!(header.opcode, OP_CLOSE | OP_PING | OP_PONG) || header.length > 125 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid WS control frame",
                ));
            }
            let end = header.size + header.length;
            let Some(payload) = self.read_raw.get_mut(header.size..end) else {
                return Ok(());
            };
            if let Some(mask) = header.mask {
                for (index, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[index & 3];
                }
            }
            self.eof = header.opcode == OP_CLOSE;
            let reply = match header.opcode {
                OP_CLOSE if !self.close_sent => {
                    self.close_sent = true;
                    Some(OP_CLOSE)
                }
                OP_PING => Some(OP_PONG),
                _ => None,
            };
            if let Some(reply) = reply {
                encode_ws_frame(reply, self.is_client, payload, &mut self.write_buf);
                self.flush_control = true;
            }
            self.read_raw.drain(..end);

            if self.flush_control || self.eof {
                return Ok(());
            }
        }
    }
}

fn encode_ws_frame(opcode: u8, mask: bool, payload: &[u8], out: &mut Vec<u8>) {
    out.push(0x80 | (opcode & 0x0f));
    let mask_bit = if mask { 0x80u8 } else { 0x00u8 };
    let len = payload.len();
    if len < 126 {
        out.push(mask_bit | (len as u8));
    } else if len <= usize::from(u16::MAX) {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if mask {
        let mut key = [0u8; 4];
        rand::rng().fill(&mut key);
        out.extend_from_slice(&key);
        let start = out.len();
        out.extend_from_slice(payload);
        for (i, byte) in out[start..].iter_mut().enumerate() {
            *byte ^= key[i & 3];
        }
    } else {
        out.extend_from_slice(payload);
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let start = buf.filled().len();
        loop {
            if this.flush_control {
                ready!(Pin::new(&mut *this).poll_flush(cx))?;
                this.flush_control = false;
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            this.read_buffered(buf)?;
            if buf.filled().len() > start {
                return Poll::Ready(Ok(()));
            }
            if this.flush_control || this.eof {
                continue;
            }

            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.io).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.read_raw.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for WsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shutdown == ShutdownMode::CloseFrame && this.close_sent && !buf.is_empty() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if this.write_pos < this.write_buf.len() {
            while this.write_pos < this.write_buf.len() {
                match Pin::new(&mut this.io).poll_write(cx, &this.write_buf[this.write_pos..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "underlying WS stream closed",
                        )));
                    }
                    Poll::Ready(Ok(n)) => this.write_pos += n,
                }
            }
            this.write_buf.clear();
            this.write_pos = 0;
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(32 * 1024);
        encode_ws_frame(
            OP_BINARY,
            this.is_client,
            &buf[..chunk_len],
            &mut this.write_buf,
        );
        this.write_pos = 0;

        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => {
                    // Frame is already buffered in write_buf; report chunk accepted.
                    return Poll::Ready(Ok(chunk_len));
                }
                Poll::Ready(Err(e)) => {
                    this.write_buf.clear();
                    this.write_pos = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying WS stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying WS stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown == ShutdownMode::Flush {
            return Pin::new(this).poll_flush(cx);
        }
        if this.shutdown == ShutdownMode::CloseFrame && !this.close_sent {
            ready!(Pin::new(&mut *this).poll_flush(cx))?;
            encode_ws_frame(
                OP_CLOSE,
                this.is_client,
                &1000u16.to_be_bytes(),
                &mut this.write_buf,
            );
            this.close_sent = true;
        }
        if this.write_pos < this.write_buf.len()
            && let Poll::Pending = Pin::new(&mut *this).poll_flush(cx)?
        {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

/// Computes RFC 6455 `Sec-WebSocket-Accept = base64(SHA-1(key || GUID))` (pure-Rust RFC 3174).
pub fn compute_ws_accept(key: &str) -> String {
    ws_accept(key.as_bytes())
}

/// Computes the accept value with Mihomo's fixed-width nonce field.
pub fn compute_mihomo_ws_accept(key: &[u8]) -> String {
    let mut nonce = [0; 24];
    let count = key.len().min(nonce.len());
    nonce[..count].copy_from_slice(&key[..count]);
    ws_accept(&nonce)
}

fn ws_accept(key: &[u8]) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_MAGIC_GUID.len());
    input.extend_from_slice(key);
    input.extend_from_slice(WS_MAGIC_GUID.as_bytes());
    BASE64_STD.encode(sha1_rfc3174(&input))
}

fn sha1_rfc3174(msg: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;

    let bit_len = (msg.len() as u64).wrapping_mul(8);
    let mut padded = msg.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::{
        WsOptions, WsStream, accept_httpupgrade, accept_ws, compute_ws_accept, connect_httpupgrade,
        connect_ws, encode_ws_frame,
    };

    #[test]
    fn rfc6455_accept_key_vector_matches_spec() {
        // RFC 6455 Section 1.3 official test vector
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn flush_only_shutdown_keeps_the_websocket_carrier_open() {
        let (client, server) = tokio::io::duplex(4096);
        let mut client = WsStream::new(client, true).with_flush_only_shutdown();
        let mut server = WsStream::new(server, false).with_flush_only_shutdown();

        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut request = [0; 7];
        server.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"request");

        client.write_all(b"more").await.unwrap();
        client.flush().await.unwrap();
        let mut more = [0; 4];
        server.read_exact(&mut more).await.unwrap();
        assert_eq!(&more, b"more");

        server.write_all(b"reply").await.unwrap();
        server.shutdown().await.unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
    }

    #[tokio::test]
    async fn strict_headers_enforce_mask_roles_and_fragment_order() {
        for (first, masked, client_role) in [
            (0x82, false, false),
            (0x82, true, true),
            (0xc2, true, false),
            (0x09, true, false),
            (0x80, true, false),
        ] {
            let (mut peer, io) = tokio::io::duplex(64);
            let mut stream = WsStream::new(io, client_role).with_strict_frame_headers();
            let mut frame = Vec::new();
            encode_ws_frame(first & 0x0f, masked, b"a", &mut frame);
            frame[0] = first;
            peer.write_all(&frame).await.unwrap();
            assert_eq!(
                stream.read_u8().await.unwrap_err().kind(),
                std::io::ErrorKind::InvalidData,
            );
        }

        let (mut peer, io) = tokio::io::duplex(64);
        let mut stream = WsStream::new(io, false).with_strict_frame_headers();
        let mut frames = Vec::new();
        encode_ws_frame(2, true, b"a", &mut frames);
        frames[0] = 0x02;
        encode_ws_frame(9, true, b"ping", &mut frames);
        encode_ws_frame(0, true, b"b", &mut frames);
        peer.write_all(&frames).await.unwrap();
        let mut message = [0; 2];
        stream.read_exact(&mut message).await.unwrap();
        assert_eq!(&message, b"ab");
        let mut pong = [0; 6];
        peer.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"\x8a\x04ping");
    }

    #[tokio::test]
    async fn websocket_and_httpupgrade_streams_roundtrip() {
        // 1. WebSocket binary framing roundtrip (multi-KiB payload)
        let (c, s) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(async move {
            let mut ws = accept_ws(s).await.unwrap();
            let mut buf = vec![0u8; 4096];
            ws.read_exact(&mut buf).await.unwrap();
            ws.write_all(&buf).await.unwrap();
            ws.flush().await.unwrap();
        });

        let opts = WsOptions {
            path: "/ws".to_string(),
            host: "example.com".to_string(),
            ..Default::default()
        };
        let mut ws = connect_ws(c, &opts).await.unwrap();
        let payload = vec![0x5Au8; 4096];
        ws.write_all(&payload).await.unwrap();
        ws.flush().await.unwrap();
        let mut echoed = vec![0u8; 4096];
        ws.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        srv.await.unwrap();

        // 2. HTTPUpgrade raw stream roundtrip
        let (c2, s2) = tokio::io::duplex(4096);
        let srv2 = tokio::spawn(async move {
            let mut st = accept_httpupgrade(s2).await.unwrap();
            let mut buf = [0u8; 11];
            st.read_exact(&mut buf).await.unwrap();
            st.write_all(&buf).await.unwrap();
            st.flush().await.unwrap();
        });

        let mut st = connect_httpupgrade(c2, &opts).await.unwrap();
        st.write_all(b"httpupgrade").await.unwrap();
        st.flush().await.unwrap();
        let mut back = [0u8; 11];
        st.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"httpupgrade");
        srv2.await.unwrap();
    }
}
