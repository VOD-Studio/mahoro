//! VLESS `xtls-rprx-vision` stream, padding codec, TLS inspector, and zero-`unsafe` direct-copy carrier.
//!
//! Ported from `reference/mihomo/transport/vless/vision/{vision.go,conn.go,filter.go,padding.go}`.

mod filter;
mod padding;
#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use mahoro_tls::reality::RealityServerStream;
use mahoro_tls::record_tls::{ProxyClose, RecordTlsStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use uuid::Uuid;

use crate::socks5::SocksAddr;
use crate::vless::{VERSION, VlessAddons, encode_request_header};

use self::filter::{TLS_APPLICATION_DATA_START, TlsFilter};
use self::padding::{
    COMMAND_PADDING_CONTINUE, COMMAND_PADDING_DIRECT, COMMAND_PADDING_END, PADDING_HEADER_LEN,
    SHORT_PADDING_HEADER_LEN, XRAY_BUF_SIZE, append_padded, reshape_buffer,
};

pub const ERR_NOT_TLS13: &str = "XTLS Vision based on TLS 1.3 outer connection";
pub const ERR_UNSUPPORTED_OUTER: &str =
    r#"failed to use vision, maybe "tls" is not enable and "encryption" is empty"#;

/// Outer TLS 1.3 (or VLESS encryption) transport capable of switching read and write
/// independently to raw underlying I/O for VLESS Vision direct copy.
pub trait VisionCarrier: AsyncRead + AsyncWrite + Unpin + Send {
    /// Verifies that the outer transport supports Vision (e.g. completed TLS 1.3 handshake).
    fn check_vision_supported(&self) -> io::Result<()>;

    /// 不能从任意载体的零字节读取推断 TLS 关闭通知。
    fn record_close(&self) -> Option<ProxyClose> {
        None
    }

    /// Drains any decrypted plaintext still buffered inside the outer TLS layer without
    /// reading further bytes from the underlying transport. Returns `Ok(0)` once drained.
    fn drain_tls_plaintext(&mut self, dst: &mut [u8]) -> io::Result<usize>;

    /// Switches the read side directly to raw underlying I/O.
    fn enable_direct_read(&mut self);

    /// Flushes any queued encrypted outer TLS records and switches the write side directly
    /// to raw underlying I/O.
    fn poll_enable_direct_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Disables 1-record-at-a-time gating when Vision is not used or finishes with `End`.
    fn enable_bulk_tls(&mut self) {}
}

impl<T: VisionCarrier + ?Sized> VisionCarrier for Box<T> {
    fn check_vision_supported(&self) -> io::Result<()> {
        (**self).check_vision_supported()
    }

    fn record_close(&self) -> Option<ProxyClose> {
        (**self).record_close()
    }

    fn drain_tls_plaintext(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        (**self).drain_tls_plaintext(dst)
    }

    fn enable_direct_read(&mut self) {
        (**self).enable_direct_read()
    }

    fn poll_enable_direct_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        (**self).poll_enable_direct_write(cx)
    }

    fn enable_bulk_tls(&mut self) {
        (**self).enable_bulk_tls()
    }
}

impl<T: VisionCarrier + ?Sized> VisionCarrier for &mut T {
    fn check_vision_supported(&self) -> io::Result<()> {
        (**self).check_vision_supported()
    }

    fn record_close(&self) -> Option<ProxyClose> {
        (**self).record_close()
    }

    fn drain_tls_plaintext(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        (**self).drain_tls_plaintext(dst)
    }

    fn enable_direct_read(&mut self) {
        (**self).enable_direct_read()
    }

    fn poll_enable_direct_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        (**self).poll_enable_direct_write(cx)
    }

    fn enable_bulk_tls(&mut self) {
        (**self).enable_bulk_tls()
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin + Send> VisionCarrier for RecordTlsStream<IO> {
    fn check_vision_supported(&self) -> io::Result<()> {
        if !self.is_tls13() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, ERR_NOT_TLS13));
        }
        Ok(())
    }

    fn record_close(&self) -> Option<ProxyClose> {
        RecordTlsStream::record_close(self)
    }

    fn drain_tls_plaintext(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        RecordTlsStream::drain_tls_plaintext(self, dst)
    }

    fn enable_direct_read(&mut self) {
        RecordTlsStream::enable_direct_read(self);
    }

    fn poll_enable_direct_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        RecordTlsStream::poll_enable_direct_write(self, cx)
    }

    fn enable_bulk_tls(&mut self) {
        RecordTlsStream::enable_bulk_tls(self);
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin + Send> VisionCarrier for RealityServerStream<IO> {
    fn check_vision_supported(&self) -> io::Result<()> {
        if !self.is_tls13() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, ERR_NOT_TLS13));
        }
        Ok(())
    }

    fn drain_tls_plaintext(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        RealityServerStream::drain_tls_plaintext(self, dst)
    }

    fn enable_direct_read(&mut self) {
        RealityServerStream::enable_direct_read(self);
    }

    fn poll_enable_direct_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        RealityServerStream::poll_enable_direct_write(self, cx)
    }

    fn enable_bulk_tls(&mut self) {
        RealityServerStream::enable_bulk_tls(self);
    }
}

enum ReadPhase {
    /// Client only: strips the 2-byte VLESS server response header + optional addons.
    ResponseHeader {
        buf: [u8; 2],
        filled: usize,
    },
    ResponseAddons {
        remaining: usize,
    },
    /// Vision padding parser active.
    Vision(VisionReadState),
    /// Direct transition: drain remaining outer TLS plaintext before raw reads.
    DrainingTlsForDirect,
    /// Passthrough: either outer TLS (`End`) or direct raw I/O (`Direct`).
    Passthrough,
}

enum VisionReadState {
    Header {
        buf: [u8; PADDING_HEADER_LEN],
        filled: usize,
        need: usize,
    },
    Content {
        remaining: usize,
    },
    Padding {
        remaining: usize,
    },
}

struct PendingChunk {
    data: Vec<u8>,
    pos: usize,
    switch_to_direct_after: bool,
}

/// Async VLESS `xtls-rprx-vision` stream for both client and server endpoints.
pub struct VisionStream<C> {
    carrier: C,
    user_uuid: Uuid,
    filter: TlsFilter,
    first_write_prefix: Option<Vec<u8>>,
    read_phase: ReadPhase,
    read_filter_uuid: bool,
    read_last_command: u8,
    read_pending_padding: usize,
    read_buffered: Vec<u8>,
    read_buffered_pos: usize,
    read_direct: bool,
    write_filter_application_data: bool,
    write_direct: bool,
    write_once_user_uuid: Option<[u8; 16]>,
    pending_chunks: VecDeque<PendingChunk>,
    in_flight_write_len: Option<usize>,
}

impl<C: VisionCarrier> VisionStream<C> {
    /// Wraps a client outer TLS 1.3 carrier in VLESS + Vision framing.
    ///
    /// Piggybacks the VLESS request header before the first Vision-padded block on the
    /// first write and strips the VLESS response header before reading the first Vision block.
    pub fn client(
        carrier: C,
        uuid: Uuid,
        command: u8,
        target: Option<&SocksAddr>,
        addons: &VlessAddons,
    ) -> io::Result<Self> {
        carrier.check_vision_supported()?;
        let header = encode_request_header(uuid, command, target, Some(addons))?;
        Ok(Self {
            carrier,
            user_uuid: uuid,
            filter: TlsFilter::default(),
            first_write_prefix: Some(header),
            read_phase: ReadPhase::ResponseHeader {
                buf: [0; 2],
                filled: 0,
            },
            read_filter_uuid: true,
            read_last_command: COMMAND_PADDING_CONTINUE,
            read_pending_padding: 0,
            read_buffered: Vec::new(),
            read_buffered_pos: 0,
            read_direct: false,
            write_filter_application_data: true,
            write_direct: false,
            write_once_user_uuid: Some(*uuid.as_bytes()),
            pending_chunks: VecDeque::new(),
            in_flight_write_len: None,
        })
    }

    /// Wraps a server outer TLS 1.3 carrier after the VLESS request header has been read.
    ///
    /// Piggybacks the 2-byte VLESS response header `[0x00, 0x00]` before the first
    /// Vision-padded block on the first server write.
    pub fn server(carrier: C, uuid: Uuid) -> io::Result<Self> {
        carrier.check_vision_supported()?;
        Ok(Self {
            carrier,
            user_uuid: uuid,
            filter: TlsFilter::default(),
            first_write_prefix: Some(vec![VERSION, 0]),
            read_phase: ReadPhase::Vision(VisionReadState::Header {
                buf: [0; PADDING_HEADER_LEN],
                filled: 0,
                need: PADDING_HEADER_LEN,
            }),
            read_filter_uuid: true,
            read_last_command: COMMAND_PADDING_CONTINUE,
            read_pending_padding: 0,
            read_buffered: Vec::new(),
            read_buffered_pos: 0,
            read_direct: false,
            write_filter_application_data: true,
            write_direct: false,
            write_once_user_uuid: Some(*uuid.as_bytes()),
            pending_chunks: VecDeque::new(),
            in_flight_write_len: None,
        })
    }

    /// Returns true once the read side has switched to raw direct copy.
    #[must_use]
    pub const fn is_read_direct(&self) -> bool {
        self.read_direct
    }

    /// Returns true once the write side has switched to raw direct copy.
    #[must_use]
    pub const fn is_write_direct(&self) -> bool {
        self.write_direct
    }

    /// Returns a shared reference to the underlying carrier.
    #[must_use]
    pub const fn get_ref(&self) -> &C {
        &self.carrier
    }

    fn poll_drain_pending_writes(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(front) = self.pending_chunks.front_mut() {
            while front.pos < front.data.len() {
                match Pin::new(&mut self.carrier).poll_write(cx, &front.data[front.pos..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "VLESS Vision underlying write closed",
                        )));
                    }
                    Poll::Ready(Ok(n)) => front.pos += n,
                }
            }
            if front.switch_to_direct_after {
                ready!(self.carrier.poll_enable_direct_write(cx))?;
                self.write_direct = true;
            }
            self.pending_chunks.pop_front();
        }
        Poll::Ready(Ok(()))
    }
}

impl<C: VisionCarrier> AsyncRead for VisionStream<C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if this.read_buffered_pos < this.read_buffered.len() {
            let available = &this.read_buffered[this.read_buffered_pos..];
            let take = available.len().min(buf.remaining());
            buf.put_slice(&available[..take]);
            this.read_buffered_pos += take;
            if this.read_buffered_pos == this.read_buffered.len() {
                this.read_buffered.clear();
                this.read_buffered_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        loop {
            match &mut this.read_phase {
                ReadPhase::ResponseHeader { buf: hdr, filled } => {
                    let mut rbuf = ReadBuf::new(&mut hdr[*filled..]);
                    let result = ready!(Pin::new(&mut this.carrier).poll_read(cx, &mut rbuf));
                    let n = rbuf.filled().len();
                    if n == 0 && *filled == 0 {
                        let close = match &result {
                            Ok(()) => Some(ProxyClose::Notify),
                            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                                Some(ProxyClose::Eof)
                            }
                            Err(_) => None,
                        };
                        if let Some(close) = close
                            && this.carrier.record_close() == Some(close)
                        {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                close,
                            )));
                        }
                    }
                    result?;
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF reading VLESS response header",
                        )));
                    }
                    *filled += n;
                    if *filled == 2 {
                        if hdr[0] != VERSION {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected response version",
                            )));
                        }
                        let addons_len = usize::from(hdr[1]);
                        this.read_phase = if addons_len == 0 {
                            ReadPhase::Vision(VisionReadState::Header {
                                buf: [0; PADDING_HEADER_LEN],
                                filled: 0,
                                need: PADDING_HEADER_LEN,
                            })
                        } else {
                            ReadPhase::ResponseAddons {
                                remaining: addons_len,
                            }
                        };
                    }
                }
                ReadPhase::ResponseAddons { remaining } => {
                    let mut discard = [0u8; 256];
                    let to_read = (*remaining).min(discard.len());
                    let mut rbuf = ReadBuf::new(&mut discard[..to_read]);
                    ready!(Pin::new(&mut this.carrier).poll_read(cx, &mut rbuf))?;
                    let n = rbuf.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF skipping VLESS response addons",
                        )));
                    }
                    *remaining -= n;
                    if *remaining == 0 {
                        this.read_phase = ReadPhase::Vision(VisionReadState::Header {
                            buf: [0; PADDING_HEADER_LEN],
                            filled: 0,
                            need: PADDING_HEADER_LEN,
                        });
                    }
                }
                ReadPhase::Vision(VisionReadState::Content { remaining }) => {
                    let read_size = XRAY_BUF_SIZE.max(buf.remaining()).min(*remaining);
                    if buf.remaining() >= read_size {
                        let start = buf.filled().len();
                        let dst = &mut buf.initialize_unfilled()[..read_size];
                        let mut rbuf = ReadBuf::new(dst);
                        ready!(Pin::new(&mut this.carrier).poll_read(cx, &mut rbuf))?;
                        let n = rbuf.filled().len();
                        if n == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        buf.advance(n);
                        this.filter.filter_tls(&buf.filled()[start..start + n]);
                        *remaining -= n;
                        if *remaining == 0 {
                            this.read_phase = ReadPhase::Vision(VisionReadState::Padding {
                                remaining: this.read_pending_padding,
                            });
                        }
                        return Poll::Ready(Ok(()));
                    }

                    // Caller buffer is smaller than `min(8192, remaining)`: read into an
                    // internal buffer so `FilterTLS` sees complete TLS handshake records.
                    let mut tmp = vec![0u8; read_size];
                    let mut rbuf = ReadBuf::new(&mut tmp);
                    ready!(Pin::new(&mut this.carrier).poll_read(cx, &mut rbuf))?;
                    let n = rbuf.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    tmp.truncate(n);
                    this.filter.filter_tls(&tmp);
                    *remaining -= n;
                    if *remaining == 0 {
                        this.read_phase = ReadPhase::Vision(VisionReadState::Padding {
                            remaining: this.read_pending_padding,
                        });
                    }
                    let take = buf.remaining().min(n);
                    buf.put_slice(&tmp[..take]);
                    if take < n {
                        this.read_buffered = tmp;
                        this.read_buffered_pos = take;
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadPhase::Vision(VisionReadState::Padding { remaining }) => {
                    while *remaining > 0 {
                        let mut discard = [0u8; 2048];
                        let to_read = (*remaining).min(discard.len());
                        let mut rbuf = ReadBuf::new(&mut discard[..to_read]);
                        ready!(Pin::new(&mut this.carrier).poll_read(cx, &mut rbuf))?;
                        let n = rbuf.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "EOF reading XTLS Vision padding",
                            )));
                        }
                        *remaining -= n;
                    }
                    match this.read_last_command {
                        COMMAND_PADDING_CONTINUE => {
                            let need = if this.read_filter_uuid {
                                PADDING_HEADER_LEN
                            } else {
                                SHORT_PADDING_HEADER_LEN
                            };
                            this.read_phase = ReadPhase::Vision(VisionReadState::Header {
                                buf: [0; PADDING_HEADER_LEN],
                                filled: 0,
                                need,
                            });
                        }
                        COMMAND_PADDING_END => {
                            this.carrier.enable_bulk_tls();
                            this.read_phase = ReadPhase::Passthrough;
                        }
                        COMMAND_PADDING_DIRECT => {
                            this.read_phase = ReadPhase::DrainingTlsForDirect;
                        }
                        other => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("XTLS Vision read unknown command: {other}"),
                            )));
                        }
                    }
                }
                ReadPhase::Vision(VisionReadState::Header {
                    buf: hdr,
                    filled,
                    need,
                }) => {
                    let mut rbuf = ReadBuf::new(&mut hdr[*filled..*need]);
                    ready!(Pin::new(&mut this.carrier).poll_read(cx, &mut rbuf))?;
                    let n = rbuf.filled().len();
                    if n == 0 {
                        if *filled == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF reading XTLS Vision padding header",
                        )));
                    }
                    *filled += n;
                    if *filled == *need {
                        let slice = if this.read_filter_uuid {
                            this.read_filter_uuid = false;
                            let mut got = [0u8; 16];
                            got.copy_from_slice(&hdr[..16]);
                            if got != *this.user_uuid.as_bytes() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "XTLS Vision server responded unknown UUID: {}",
                                        Uuid::from_bytes(got)
                                    ),
                                )));
                            }
                            &hdr[16..21]
                        } else {
                            &hdr[..5]
                        };
                        this.read_last_command = slice[0];
                        let content_len = usize::from(u16::from_be_bytes([slice[1], slice[2]]));
                        let padding_len = usize::from(u16::from_be_bytes([slice[3], slice[4]]));
                        this.read_pending_padding = padding_len;
                        this.read_phase = if content_len > 0 {
                            ReadPhase::Vision(VisionReadState::Content {
                                remaining: content_len,
                            })
                        } else {
                            ReadPhase::Vision(VisionReadState::Padding {
                                remaining: padding_len,
                            })
                        };
                    }
                }
                ReadPhase::DrainingTlsForDirect => {
                    let n = this
                        .carrier
                        .drain_tls_plaintext(buf.initialize_unfilled())?;
                    if n > 0 {
                        buf.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                    this.carrier.enable_direct_read();
                    this.read_direct = true;
                    this.read_phase = ReadPhase::Passthrough;
                }
                ReadPhase::Passthrough => {
                    return Pin::new(&mut this.carrier).poll_read(cx, buf);
                }
            }
        }
    }
}

impl<C: VisionCarrier> AsyncWrite for VisionStream<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.in_flight_write_len.is_some() {
            ready!(this.poll_drain_pending_writes(cx))?;
            let written = this.in_flight_write_len.take().unwrap_or(0);
            return Poll::Ready(Ok(written));
        }
        if !this.pending_chunks.is_empty() {
            ready!(this.poll_drain_pending_writes(cx))?;
        }

        if this.write_filter_application_data {
            if buf.is_empty() {
                if this.write_once_user_uuid.is_none() {
                    return Poll::Ready(Ok(0));
                }
                let mut out = this.first_write_prefix.take().unwrap_or_default();
                // Long padding hides the VLESS header when client has no initial payload yet.
                append_padded(
                    &mut out,
                    &[],
                    COMMAND_PADDING_CONTINUE,
                    &mut this.write_once_user_uuid,
                    true,
                );
                this.pending_chunks.push_back(PendingChunk {
                    data: out,
                    pos: 0,
                    switch_to_direct_after: false,
                });
                this.in_flight_write_len = Some(0);
                ready!(this.poll_drain_pending_writes(cx))?;
                this.in_flight_write_len = None;
                return Poll::Ready(Ok(0));
            }

            this.filter.filter_tls(buf);
            let chunks = reshape_buffer(buf);
            let mut apply_padding = true;
            for chunk in chunks {
                let mut command = COMMAND_PADDING_CONTINUE;
                let mut switch_to_direct_after = false;
                let mut out = this.first_write_prefix.take().unwrap_or_default();
                if apply_padding {
                    if this.filter.is_tls()
                        && chunk.len() > 6
                        && chunk.starts_with(&TLS_APPLICATION_DATA_START)
                    {
                        if this.filter.enable_xtls() {
                            command = COMMAND_PADDING_DIRECT;
                            switch_to_direct_after = true;
                        } else {
                            command = COMMAND_PADDING_END;
                        }
                        this.write_filter_application_data = false;
                        apply_padding = false;
                    } else if !this.filter.is_tls12_or_above()
                        && this.filter.packets_to_filter() <= 1
                    {
                        command = COMMAND_PADDING_END;
                        this.write_filter_application_data = false;
                        apply_padding = false;
                    }
                    append_padded(
                        &mut out,
                        chunk,
                        command,
                        &mut this.write_once_user_uuid,
                        this.filter.is_tls(),
                    );
                } else {
                    out.extend_from_slice(chunk);
                }
                this.pending_chunks.push_back(PendingChunk {
                    data: out,
                    pos: 0,
                    switch_to_direct_after,
                });
            }

            this.in_flight_write_len = Some(buf.len());
            ready!(this.poll_drain_pending_writes(cx))?;
            this.in_flight_write_len = None;
            return Poll::Ready(Ok(buf.len()));
        }

        Pin::new(&mut this.carrier).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_pending_writes(cx))?;
        Pin::new(&mut this.carrier).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_pending_writes(cx))?;
        Pin::new(&mut this.carrier).poll_shutdown(cx)
    }
}
