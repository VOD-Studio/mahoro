//! Record-by-record TLS stream with independent read/write direct-copy handoff.
//!
//! Used by VLESS Vision (`xtls-rprx-vision`) to avoid `unsafe` reflection into TLS buffers:
//! while record gating is active, the reader reads strictly one TLS record (`5 + len` bytes)
//! at a time from the underlying transport, guaranteeing zero unread raw bytes in the TLS
//! deframer when switching either half to direct raw I/O.

use std::future::poll_fn;
use std::io::{self, Read as _, Write as _};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::client::{TlsClient, TlsClientError, TlsClientOptions};
use crate::fingerprint::{self, HelloEncoding};

/// Maximum TLS record payload size accepted by rustls (`MAX_FRAGMENT_LEN + 2048`).
const MAX_TLS_RECORD_PAYLOAD: usize = 16 * 1024 + 2048;

/// 仅在代理响应头尚未收到任何字节时，才把记录层的关闭原因附到 I/O 错误上。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyClose {
    /// 底层流在记录边界结束，未收到 TLS 关闭通知。
    Eof,
    /// 外层 TLS 已确认对端的 close_notify。
    Notify,
}

impl ProxyClose {
    pub fn from_error(error: &io::Error) -> Option<Self> {
        let mut cause: &(dyn std::error::Error + 'static) = error.get_ref()?;
        loop {
            if let Some(close) = cause.downcast_ref::<Self>() {
                return Some(*close);
            }
            // io::Error::source 会跳过它直接包装的错误。
            cause = if let Some(inner) = cause.downcast_ref::<io::Error>() {
                inner.get_ref()?
            } else {
                cause.source()?
            };
        }
    }
}

impl std::fmt::Display for ProxyClose {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Eof => "EOF before VLESS response header",
            Self::Notify => "TLS close_notify before VLESS response header",
        })
    }
}

impl std::error::Error for ProxyClose {}

enum Session {
    Client(rustls::ClientConnection),
    Server(rustls::ServerConnection),
    ShapedClient(rustls_shaped::ClientConnection),
}

impl Session {
    fn is_handshaking(&self) -> bool {
        match self {
            Self::Client(conn) => conn.is_handshaking(),
            Self::Server(conn) => conn.is_handshaking(),
            Self::ShapedClient(conn) => conn.is_handshaking(),
        }
    }

    fn is_tls13(&self) -> bool {
        match self {
            Self::Client(conn) => conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
            Self::Server(conn) => conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
            Self::ShapedClient(conn) => {
                conn.protocol_version() == Some(rustls_shaped::ProtocolVersion::TLSv1_3)
            }
        }
    }

    fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            Self::Client(conn) => conn.alpn_protocol(),
            Self::Server(conn) => conn.alpn_protocol(),
            Self::ShapedClient(conn) => conn.alpn_protocol(),
        }
    }

    fn wants_write(&self) -> bool {
        match self {
            Self::Client(conn) => conn.wants_write(),
            Self::Server(conn) => conn.wants_write(),
            Self::ShapedClient(conn) => conn.wants_write(),
        }
    }

    fn set_buffer_limit(&mut self, limit: Option<usize>) {
        match self {
            Self::Client(conn) => conn.set_buffer_limit(limit),
            Self::Server(conn) => conn.set_buffer_limit(limit),
            Self::ShapedClient(conn) => conn.set_buffer_limit(limit),
        }
    }

    fn read_tls(&mut self, rd: &mut dyn io::Read) -> io::Result<usize> {
        match self {
            Self::Client(conn) => conn.read_tls(rd),
            Self::Server(conn) => conn.read_tls(rd),
            Self::ShapedClient(conn) => conn.read_tls(rd),
        }
    }

    fn write_tls(&mut self, wr: &mut dyn io::Write) -> io::Result<usize> {
        match self {
            Self::Client(conn) => conn.write_tls(wr),
            Self::Server(conn) => conn.write_tls(wr),
            Self::ShapedClient(conn) => conn.write_tls(wr),
        }
    }

    fn process_new_packets(&mut self) -> io::Result<bool> {
        match self {
            Self::Client(conn) => conn
                .process_new_packets()
                .map(|state| state.peer_has_closed())
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err)),
            Self::Server(conn) => conn
                .process_new_packets()
                .map(|state| state.peer_has_closed())
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err)),
            Self::ShapedClient(conn) => conn
                .process_new_packets()
                .map(|state| state.peer_has_closed())
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err)),
        }
    }

    fn read_plaintext(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Client(conn) => conn.reader().read(dst),
            Self::Server(conn) => conn.reader().read(dst),
            Self::ShapedClient(conn) => conn.reader().read(dst),
        }
    }

    fn write_plaintext(&mut self, src: &[u8]) -> io::Result<usize> {
        match self {
            Self::Client(conn) => conn.writer().write(src),
            Self::Server(conn) => conn.writer().write(src),
            Self::ShapedClient(conn) => conn.writer().write(src),
        }
    }

    fn send_close_notify(&mut self) {
        match self {
            Self::Client(conn) => conn.send_close_notify(),
            Self::Server(conn) => conn.send_close_notify(),
            Self::ShapedClient(conn) => conn.send_close_notify(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadMode {
    RecordGated,
    BulkTls,
    Direct,
}

enum RecordReadState {
    Header {
        buf: [u8; 5],
        filled: usize,
    },
    Body {
        buf: Vec<u8>,
        filled: usize,
        total: usize,
    },
    Feeding {
        buf: Vec<u8>,
        pos: usize,
    },
}

/// Async TLS stream whose read and write halves can independently switch to raw direct I/O.
pub struct RecordTlsStream<IO> {
    io: IO,
    session: Session,
    read_mode: ReadMode,
    record_state: RecordReadState,
    read_close: Option<ProxyClose>,
    write_direct: bool,
    write_closed: bool,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> RecordTlsStream<IO> {
    /// Connects a standard rustls client using `options` and completes the handshake
    /// reading one TLS record at a time.
    pub async fn connect_client(
        io: IO,
        options: &TlsClientOptions,
        server_name: &str,
    ) -> Result<Self, TlsClientError> {
        let config = TlsClient::rustls_config(options, options.certificate_name.as_deref())?;
        let sni_host = options
            .server_name
            .as_deref()
            .filter(|name| !name.is_empty())
            .unwrap_or(server_name);
        let sni = ServerName::try_from(sni_host.to_owned())
            .map_err(|_| TlsClientError::InvalidServerName(sni_host.to_owned()))?;
        Self::connect_with_config(io, Arc::new(config), sni).await
    }

    /// Connects a standard rustls client with an explicit [`rustls::ClientConfig`].
    pub async fn connect_with_config(
        io: IO,
        config: Arc<rustls::ClientConfig>,
        server_name: ServerName<'static>,
    ) -> Result<Self, TlsClientError> {
        let conn = rustls::ClientConnection::new(config, server_name)
            .map_err(|err| TlsClientError::Io(io::Error::new(io::ErrorKind::InvalidInput, err)))?;
        Self::handshake(io, Session::Client(conn))
            .await
            .map_err(TlsClientError::Io)
    }

    /// Connects a browser-fingerprinted shaped rustls client and completes the handshake
    /// reading one TLS record at a time.
    pub async fn connect_shaped(
        io: IO,
        options: &TlsClientOptions,
        server_name: &str,
    ) -> Result<Self, TlsClientError> {
        let conn = fingerprint::connection(options, server_name, false, HelloEncoding::Preset)?;
        Self::connect_shaped_connection(io, conn)
            .await
            .map_err(TlsClientError::Io)
    }

    /// Completes a pre-built shaped rustls client handshake reading one TLS record at a time.
    pub async fn connect_shaped_connection(
        io: IO,
        conn: rustls_shaped::ClientConnection,
    ) -> io::Result<Self> {
        Self::handshake(io, Session::ShapedClient(conn)).await
    }

    /// Accepts a rustls server connection and completes the handshake reading one TLS record
    /// at a time.
    pub async fn accept_server(io: IO, config: Arc<rustls::ServerConfig>) -> io::Result<Self> {
        let conn = rustls::ServerConnection::new(config)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        Self::handshake(io, Session::Server(conn)).await
    }

    async fn handshake(io: IO, mut session: Session) -> io::Result<Self> {
        session.set_buffer_limit(Some(128 * 1024));
        let mut stream = Self {
            io,
            session,
            read_mode: ReadMode::RecordGated,
            record_state: RecordReadState::Header {
                buf: [0; 5],
                filled: 0,
            },
            read_close: None,
            write_direct: false,
            write_closed: false,
        };
        let result = poll_fn(|cx| stream.poll_handshake(cx)).await;
        match result {
            Ok(()) => Ok(stream),
            Err(err) => {
                let _ = poll_fn(|cx| stream.poll_flush_tls(cx)).await;
                Err(err)
            }
        }
    }

    /// Returns true if the outer TLS connection negotiated TLS 1.3.
    #[must_use]
    pub fn is_tls13(&self) -> bool {
        self.session.is_tls13()
    }

    /// Returns the negotiated ALPN protocol, if any.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.session.alpn_protocol()
    }

    /// Returns true if the read half has switched to direct raw I/O.
    #[must_use]
    pub fn is_read_direct(&self) -> bool {
        matches!(self.read_mode, ReadMode::Direct)
    }

    /// Returns true if the write half has switched to direct raw I/O.
    #[must_use]
    pub fn is_write_direct(&self) -> bool {
        self.write_direct
    }

    /// Returns a shared reference to the underlying transport.
    #[must_use]
    pub fn get_ref(&self) -> &IO {
        &self.io
    }

    /// 只有逐条读取的客户端才能确认底层 EOF 没有截断 TLS 记录。
    pub fn record_close(&self) -> Option<ProxyClose> {
        if self.read_mode != ReadMode::RecordGated || matches!(self.session, Session::Server(_)) {
            return None;
        }
        self.read_close
    }

    /// Disables 1-record-at-a-time gating when Vision is inactive or finished with `End`.
    pub fn enable_bulk_tls(&mut self) {
        if matches!(self.read_mode, ReadMode::RecordGated)
            && matches!(self.record_state, RecordReadState::Header { filled: 0, .. })
        {
            self.read_mode = ReadMode::BulkTls;
        }
    }

    /// Drains any already-decrypted plaintext buffered inside the TLS session without
    /// reading further bytes from the underlying transport. Returns `Ok(0)` once drained.
    pub fn drain_tls_plaintext(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() || matches!(self.read_mode, ReadMode::Direct) {
            return Ok(0);
        }
        match self.session.read_plaintext(dst) {
            Ok(n) => Ok(n),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(0),
            Err(err) => Err(err),
        }
    }

    /// Switches the read half directly to the underlying raw transport.
    pub fn enable_direct_read(&mut self) {
        self.read_mode = ReadMode::Direct;
    }

    /// Flushes all pending encrypted TLS records and switches the write half directly
    /// to the underlying raw transport.
    pub fn poll_enable_direct_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_direct {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_flush_tls(cx))?;
        self.write_direct = true;
        Poll::Ready(Ok(()))
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            ready!(self.poll_flush_tls(cx))?;
            if !self.session.is_handshaking() {
                return Poll::Ready(Ok(()));
            }
            let eof = ready!(self.poll_feed_one_record(cx))?;
            if eof && self.session.is_handshaking() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during TLS handshake",
                )));
            }
        }
    }

    fn poll_write_tls_once(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        Self::write_tls_once(&mut self.session, &mut self.io, cx)
    }

    fn write_tls_once(
        session: &mut Session,
        io: &mut IO,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<usize>> {
        let mut writer = PollIo { io, cx };
        match session.write_tls(&mut writer) {
            Ok(n) => Poll::Ready(Ok(n)),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            Err(err) => Poll::Ready(Err(err)),
        }
    }

    fn poll_flush_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.session.wants_write() {
            match ready!(self.poll_write_tls_once(cx))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                _ => continue,
            }
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    /// Reads strictly one TLS record from `self.io` and feeds it into `self.session`.
    /// Returns `Ok(true)` if the underlying transport reached EOF at a clean record boundary.
    fn poll_feed_one_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        loop {
            match &mut self.record_state {
                RecordReadState::Header { buf, filled } => {
                    let mut rbuf = ReadBuf::new(&mut buf[*filled..]);
                    ready!(Pin::new(&mut self.io).poll_read(cx, &mut rbuf))?;
                    let n = rbuf.filled().len();
                    if n == 0 {
                        if *filled == 0 {
                            self.read_close = Some(ProxyClose::Eof);
                            let _ = self.session.read_tls(&mut io::empty());
                            let _ = self.session.process_new_packets();
                            return Poll::Ready(Ok(true));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF reading TLS record header",
                        )));
                    }
                    *filled += n;
                    if *filled == 5 {
                        let content_type = buf[0];
                        let major = buf[1];
                        let minor = buf[2];
                        let payload_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                        let valid_header = (20..=23).contains(&content_type)
                            && major == 3
                            && minor <= 4
                            && payload_len <= MAX_TLS_RECORD_PAYLOAD;
                        if !valid_header || payload_len == 0 {
                            self.record_state = RecordReadState::Feeding {
                                buf: buf.to_vec(),
                                pos: 0,
                            };
                        } else {
                            let total = 5 + payload_len;
                            let mut rec = vec![0u8; total];
                            rec[..5].copy_from_slice(buf);
                            self.record_state = RecordReadState::Body {
                                buf: rec,
                                filled: 5,
                                total,
                            };
                        }
                    }
                }
                RecordReadState::Body { buf, filled, total } => {
                    let mut rbuf = ReadBuf::new(&mut buf[*filled..*total]);
                    ready!(Pin::new(&mut self.io).poll_read(cx, &mut rbuf))?;
                    let n = rbuf.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF reading TLS record payload",
                        )));
                    }
                    *filled += n;
                    if *filled == *total {
                        let rec = std::mem::take(buf);
                        self.record_state = RecordReadState::Feeding { buf: rec, pos: 0 };
                    }
                }
                RecordReadState::Feeding { buf, pos } => {
                    while *pos < buf.len() {
                        let mut slice = &buf[*pos..];
                        let n = self.session.read_tls(&mut slice)?;
                        if n == 0 {
                            self.session.process_new_packets()?;
                            if !self.write_direct && self.session.wants_write() {
                                let _ = Self::write_tls_once(&mut self.session, &mut self.io, cx);
                            }
                            let mut retry = &buf[*pos..];
                            let n2 = self.session.read_tls(&mut retry)?;
                            if n2 == 0 {
                                return Poll::Ready(Err(io::Error::other(
                                    "TLS deframer made no progress",
                                )));
                            }
                            *pos += n2;
                        } else {
                            *pos += n;
                        }
                    }
                    self.record_state = RecordReadState::Header {
                        buf: [0; 5],
                        filled: 0,
                    };
                    let processed = self.session.process_new_packets();
                    if !self.write_direct && self.session.wants_write() {
                        let _ = self.poll_write_tls_once(cx);
                    }
                    if processed? {
                        self.read_close = Some(ProxyClose::Notify);
                    }
                    return Poll::Ready(Ok(false));
                }
            }
        }
    }

    fn poll_feed_bulk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut reader = PollIo {
            io: &mut self.io,
            cx,
        };
        let n = match self.session.read_tls(&mut reader) {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
            Err(err) => return Poll::Ready(Err(err)),
        };
        if let Err(err) = self.session.process_new_packets() {
            if !self.write_direct && self.session.wants_write() {
                let _ = self.poll_write_tls_once(cx);
            }
            return Poll::Ready(Err(err));
        }
        if !self.write_direct && self.session.wants_write() {
            let _ = self.poll_write_tls_once(cx);
        }
        if n == 0 {
            self.read_close = Some(ProxyClose::Eof);
            return Poll::Ready(Ok(true));
        }
        Poll::Ready(Ok(false))
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for RecordTlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if matches!(this.read_mode, ReadMode::Direct) {
            return Pin::new(&mut this.io).poll_read(cx, buf);
        }

        loop {
            match this.session.read_plaintext(buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return Poll::Ready(Err(err)),
            }

            if this.read_close == Some(ProxyClose::Eof) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed connection without sending TLS close_notify",
                )));
            }

            let eof = match this.read_mode {
                ReadMode::RecordGated => ready!(this.poll_feed_one_record(cx))?,
                ReadMode::BulkTls => ready!(this.poll_feed_bulk(cx))?,
                ReadMode::Direct => return Pin::new(&mut this.io).poll_read(cx, buf),
            };
            if eof {
                // Re-try `read_plaintext` once in case a buffered close_notify or final bytes
                // were produced right before EOF.
                match this.session.read_plaintext(buf.initialize_unfilled()) {
                    Ok(n) => {
                        buf.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "peer closed connection without sending TLS close_notify",
                        )));
                    }
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RecordTlsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_direct {
            return Pin::new(&mut this.io).poll_write(cx, buf);
        }
        if this.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Flush any queued TLS ciphertext before accepting new plaintext so memory stays bounded.
        while this.session.wants_write() {
            match ready!(this.poll_write_tls_once(cx))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                _ => continue,
            }
        }

        let written = this.session.write_plaintext(buf)?;
        // Best-effort push encrypted TLS records out immediately.
        while this.session.wants_write() {
            match this.poll_write_tls_once(cx) {
                Poll::Ready(Ok(0)) | Poll::Pending => break,
                Poll::Ready(Ok(_)) => continue,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            }
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_direct {
            return Pin::new(&mut this.io).poll_flush(cx);
        }
        this.poll_flush_tls(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Once either direction switched to direct copy, do not inject an outer TLS close_notify.
        if this.write_direct || matches!(this.read_mode, ReadMode::Direct) {
            if !this.write_direct {
                ready!(this.poll_flush_tls(cx))?;
            }
            return Pin::new(&mut this.io).poll_shutdown(cx);
        }
        if !this.write_closed {
            this.session.send_close_notify();
            this.write_closed = true;
        }
        ready!(this.poll_flush_tls(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

struct PollIo<'a, 'b, IO> {
    io: &'a mut IO,
    cx: &'a mut Context<'b>,
}

impl<IO: AsyncRead + Unpin> io::Read for PollIo<'_, '_, IO> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut read_buf = ReadBuf::new(buf);
        match Pin::new(&mut *self.io).poll_read(self.cx, &mut read_buf) {
            Poll::Ready(Ok(())) => Ok(read_buf.filled().len()),
            Poll::Ready(Err(err)) => Err(err),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl<IO: AsyncWrite + Unpin> io::Write for PollIo<'_, '_, IO> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write(self.cx, buf) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write_vectored(self.cx, bufs) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match Pin::new(&mut *self.io).poll_flush(self.cx) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::ca::build_server_config;
    use crate::client::{TlsClient, TlsClientOptions};
    use crate::record_tls::RecordTlsStream;

    fn test_cert_key() -> (Vec<u8>, Vec<u8>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        (
            cert.cert.pem().into_bytes(),
            cert.signing_key.serialize_pem().into_bytes(),
        )
    }

    #[tokio::test]
    async fn independent_direct_switch_leaves_zero_overread_bytes() {
        let (cert_pem, key_pem) = test_cert_key();
        let server_cfg = build_server_config(&cert_pem, &key_pem, vec![]).unwrap();
        let client_opts = TlsClientOptions {
            server_name: Some("localhost".to_owned()),
            custom_ca_pems: vec![String::from_utf8(cert_pem).unwrap()],
            disable_embed_ca: true,
            ..Default::default()
        };

        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut s = RecordTlsStream::accept_server(s_io, server_cfg)
                .await
                .unwrap();
            assert!(s.is_tls13());

            // Read outer-TLS marker then switch read side to direct while still writing outer TLS.
            let mut marker = [0u8; 6];
            s.read_exact(&mut marker).await.unwrap();
            assert_eq!(&marker, b"DIRECT");
            let mut leftover = [0u8; 16];
            assert_eq!(s.drain_tls_plaintext(&mut leftover).unwrap(), 0);
            s.enable_direct_read();

            // Write outer-TLS reply while read side is already direct.
            s.write_all(b"SRV_TLS").await.unwrap();
            std::future::poll_fn(|cx| s.poll_enable_direct_write(cx))
                .await
                .unwrap();

            // Now read raw bytes sent immediately after client's outer TLS record.
            let mut raw_in = vec![0u8; 4096];
            s.read_exact(&mut raw_in).await.unwrap();
            assert_eq!(raw_in, vec![0x5a; 4096]);

            // Echo raw bytes directly without outer TLS.
            s.write_all(&vec![0xa5; 4096]).await.unwrap();
            s.flush().await.unwrap();
            s.shutdown().await.unwrap();
        });

        let mut c = RecordTlsStream::connect_client(c_io, &client_opts, "localhost")
            .await
            .unwrap();
        assert!(c.is_tls13());

        // Write outer TLS marker, immediately switch write to direct, and send raw bytes back-to-back!
        c.write_all(b"DIRECT").await.unwrap();
        std::future::poll_fn(|cx| c.poll_enable_direct_write(cx))
            .await
            .unwrap();
        c.write_all(&vec![0x5a; 4096]).await.unwrap();
        c.flush().await.unwrap();

        // Still read server's outer TLS reply cleanly before switching client read to direct.
        let mut srv_marker = [0u8; 7];
        c.read_exact(&mut srv_marker).await.unwrap();
        assert_eq!(&srv_marker, b"SRV_TLS");
        let mut leftover = [0u8; 16];
        assert_eq!(c.drain_tls_plaintext(&mut leftover).unwrap(), 0);
        c.enable_direct_read();

        let mut raw_out = vec![0u8; 4096];
        c.read_exact(&mut raw_out).await.unwrap();
        assert_eq!(raw_out, vec![0xa5; 4096]);
        c.shutdown().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn tls12_handshake_reports_not_tls13() {
        let (cert_pem, key_pem) = test_cert_key();
        let server_cfg = build_server_config(&cert_pem, &key_pem, vec![]).unwrap();
        let client_opts = TlsClientOptions {
            server_name: Some("localhost".to_owned()),
            custom_ca_pems: vec![String::from_utf8(cert_pem).unwrap()],
            disable_embed_ca: true,
            ..Default::default()
        };
        let tls12_client = TlsClient::new_tls12(&client_opts).unwrap();
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);

        let srv = tokio::spawn(async move {
            let s = RecordTlsStream::accept_server(s_io, Arc::clone(&server_cfg))
                .await
                .unwrap();
            assert!(!s.is_tls13());
        });

        let _c = tls12_client.connect(c_io, "localhost").await.unwrap();
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn shaped_client_direct_switch_works() {
        let (cert_pem, key_pem) = test_cert_key();
        let server_cfg = build_server_config(&cert_pem, &key_pem, vec![]).unwrap();
        let client_opts = TlsClientOptions {
            server_name: Some("localhost".to_owned()),
            custom_ca_pems: vec![String::from_utf8(cert_pem).unwrap()],
            disable_embed_ca: true,
            client_fingerprint: Some("chrome".to_owned()),
            ..Default::default()
        };

        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(async move {
            let mut s = RecordTlsStream::accept_server(s_io, server_cfg)
                .await
                .unwrap();
            assert!(s.is_tls13());
            let mut m = [0u8; 4];
            s.read_exact(&mut m).await.unwrap();
            assert_eq!(&m, b"PING");
            s.enable_direct_read();
            let mut raw = [0u8; 8];
            s.read_exact(&mut raw).await.unwrap();
            assert_eq!(&raw, b"RAWDATA!");
        });

        let mut c = RecordTlsStream::connect_shaped(c_io, &client_opts, "localhost")
            .await
            .unwrap();
        assert!(c.is_tls13());
        c.write_all(b"PING").await.unwrap();
        std::future::poll_fn(|cx| c.poll_enable_direct_write(cx))
            .await
            .unwrap();
        c.write_all(b"RAWDATA!").await.unwrap();
        c.flush().await.unwrap();
        srv.await.unwrap();
    }
}
