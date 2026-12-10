use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::ClientInstance;
use super::kdf::{
    AEAD_TAG_LEN, AeadCipher, MAX_NONCE, XorStream, decode_header, encode_header, new_ctr,
};
use crate::vless::vision::VisionCarrier;

const MAX_RECORD_PLAINTEXT: usize = 8192;

pub(crate) enum StreamTransport<IO> {
    Raw(IO),
    Xor(Box<XorStream<IO>>),
}

impl<IO> StreamTransport<IO> {
    fn set_peer_ctr(&mut self, key: &[u8], iv: &[u8; 16]) {
        if let Self::Xor(xor) = self {
            xor.set_peer_ctr(new_ctr(key, iv));
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for StreamTransport<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Raw(io) => Pin::new(io).poll_read(cx, buf),
            Self::Xor(xor) => Pin::new(xor).poll_read(cx, buf),
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for StreamTransport<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Raw(io) => Pin::new(io).poll_write(cx, buf),
            Self::Xor(xor) => Pin::new(xor).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Raw(io) => Pin::new(io).poll_flush(cx),
            Self::Xor(xor) => Pin::new(xor).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Raw(io) => Pin::new(io).poll_shutdown(cx),
            Self::Xor(xor) => Pin::new(xor).poll_shutdown(cx),
        }
    }
}

enum ReadState {
    NeedServerRandom {
        buf: [u8; 16],
        filled: usize,
    },
    NeedPeerPadding {
        buf: Vec<u8>,
        filled: usize,
    },
    NeedHeader {
        buf: [u8; 5],
        filled: usize,
    },
    NeedPayload {
        header: [u8; 5],
        buf: Vec<u8>,
        filled: usize,
    },
    Direct,
}

/// Encrypted VLESS stream (`CommonConn` equivalent), implementing both `AsyncRead`/`AsyncWrite`
/// and `VisionCarrier` for zero-`unsafe` VLESS Vision direct copy.
pub struct EncryptionStream<IO> {
    inner: StreamTransport<IO>,
    use_aes: bool,
    client: Option<Arc<ClientInstance>>,
    united_key: [u8; 96],
    pre_write: Option<Vec<u8>>,
    aead: AeadCipher,
    peer_aead: Option<AeadCipher>,
    read_state: ReadState,
    plaintext: Vec<u8>,
    plaintext_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_direct: bool,
}

impl<IO> EncryptionStream<IO> {
    pub(crate) fn new_client_0rtt(
        inner: StreamTransport<IO>,
        use_aes: bool,
        client: Arc<ClientInstance>,
        united_key: [u8; 96],
        pre_write: Vec<u8>,
        aead: AeadCipher,
    ) -> Self {
        Self {
            inner,
            use_aes,
            client: Some(client),
            united_key,
            pre_write: Some(pre_write),
            aead,
            peer_aead: None,
            read_state: ReadState::NeedServerRandom {
                buf: [0u8; 16],
                filled: 0,
            },
            plaintext: Vec::new(),
            plaintext_pos: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            write_direct: false,
        }
    }

    pub(crate) fn new_client_1rtt(
        inner: StreamTransport<IO>,
        use_aes: bool,
        united_key: [u8; 96],
        aead: AeadCipher,
        peer_aead: AeadCipher,
        peer_padding_len: usize,
    ) -> Self {
        let read_state = if peer_padding_len > 0 {
            ReadState::NeedPeerPadding {
                buf: vec![0u8; peer_padding_len],
                filled: 0,
            }
        } else {
            ReadState::NeedHeader {
                buf: [0u8; 5],
                filled: 0,
            }
        };
        Self {
            inner,
            use_aes,
            client: None,
            united_key,
            pre_write: None,
            aead,
            peer_aead: Some(peer_aead),
            read_state,
            plaintext: Vec::new(),
            plaintext_pos: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            write_direct: false,
        }
    }

    pub(crate) fn new_server(
        inner: StreamTransport<IO>,
        use_aes: bool,
        united_key: [u8; 96],
        pre_write: Option<Vec<u8>>,
        aead: AeadCipher,
        peer_aead: AeadCipher,
    ) -> Self {
        Self {
            inner,
            use_aes,
            client: None,
            united_key,
            pre_write,
            aead,
            peer_aead: Some(peer_aead),
            read_state: ReadState::NeedHeader {
                buf: [0u8; 5],
                filled: 0,
            },
            plaintext: Vec::new(),
            plaintext_pos: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            write_direct: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn set_nonces_for_test(&mut self, write_nonce: [u8; 12], read_nonce: [u8; 12]) {
        self.aead.nonce = write_nonce;
        if let Some(peer) = self.peer_aead.as_mut() {
            peer.nonce = read_nonce;
        }
    }

    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        IO: AsyncWrite + Unpin,
    {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS encryption underlying write closed",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

fn poll_fill<IO: AsyncRead + Unpin>(
    io: &mut StreamTransport<IO>,
    cx: &mut Context<'_>,
    buf: &mut [u8],
    filled: &mut usize,
    allow_clean_eof: bool,
) -> Poll<io::Result<bool>> {
    while *filled < buf.len() {
        let mut rbuf = ReadBuf::new(&mut buf[*filled..]);
        match Pin::new(&mut *io).poll_read(cx, &mut rbuf) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {
                let n = rbuf.filled().len();
                if n == 0 {
                    if allow_clean_eof && *filled == 0 {
                        return Poll::Ready(Ok(false));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF reading VLESS encrypted stream",
                    )));
                }
                *filled += n;
            }
        }
    }
    Poll::Ready(Ok(true))
}

impl<IO: AsyncRead + Unpin> AsyncRead for EncryptionStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            if this.plaintext_pos < this.plaintext.len() {
                let avail = &this.plaintext[this.plaintext_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.plaintext_pos += n;
                if this.plaintext_pos == this.plaintext.len() {
                    this.plaintext.clear();
                    this.plaintext_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            match &mut this.read_state {
                ReadState::Direct => return Pin::new(&mut this.inner).poll_read(cx, buf),
                ReadState::NeedServerRandom {
                    buf: random,
                    filled,
                } => {
                    ready!(poll_fill(&mut this.inner, cx, random, filled, false))?;
                    let random_copy = *random;
                    this.peer_aead = Some(AeadCipher::new(
                        &random_copy,
                        &this.united_key,
                        this.use_aes,
                    ));
                    this.inner.set_peer_ctr(&this.united_key, &random_copy);
                    this.read_state = ReadState::NeedHeader {
                        buf: [0u8; 5],
                        filled: 0,
                    };
                }
                ReadState::NeedPeerPadding {
                    buf: padding,
                    filled,
                } => {
                    ready!(poll_fill(&mut this.inner, cx, padding, filled, false))?;
                    let peer_aead = this
                        .peer_aead
                        .as_mut()
                        .ok_or_else(|| io::Error::other("missing peer AEAD for padding"))?;
                    peer_aead.open(None, padding, &[])?;
                    this.read_state = ReadState::NeedHeader {
                        buf: [0u8; 5],
                        filled: 0,
                    };
                }
                ReadState::NeedHeader {
                    buf: header,
                    filled,
                } => {
                    if !ready!(poll_fill(&mut this.inner, cx, header, filled, true))? {
                        return Poll::Ready(Ok(()));
                    }
                    let header_copy = *header;
                    let (len, check) = decode_header(&header_copy);
                    if let Err(err_msg) = check {
                        if let Some(client) = this.client.take() {
                            client.invalidate_ticket(&this.united_key);
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "new handshake needed",
                            )));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            err_msg,
                        )));
                    }
                    this.client = None;
                    this.read_state = ReadState::NeedPayload {
                        header: header_copy,
                        buf: vec![0u8; len],
                        filled: 0,
                    };
                }
                ReadState::NeedPayload {
                    header,
                    buf: payload,
                    filled,
                } => {
                    ready!(poll_fill(&mut this.inner, cx, payload, filled, false))?;
                    let peer_aead = this
                        .peer_aead
                        .as_mut()
                        .ok_or_else(|| io::Error::other("missing peer AEAD"))?;
                    let next_aead = if peer_aead.nonce == MAX_NONCE {
                        let mut rekey_ctx = Vec::with_capacity(5 + payload.len());
                        rekey_ctx.extend_from_slice(header);
                        rekey_ctx.extend_from_slice(payload);
                        Some(AeadCipher::new(&rekey_ctx, &this.united_key, this.use_aes))
                    } else {
                        None
                    };
                    let decrypted = peer_aead.open(None, payload, header);
                    if let Some(new_aead) = next_aead {
                        this.peer_aead = Some(new_aead);
                    }
                    let plain = decrypted?;
                    this.read_state = ReadState::NeedHeader {
                        buf: [0u8; 5],
                        filled: 0,
                    };
                    if !plain.is_empty() {
                        let n = plain.len().min(buf.remaining());
                        buf.put_slice(&plain[..n]);
                        if n < plain.len() {
                            this.plaintext = plain;
                            this.plaintext_pos = n;
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for EncryptionStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            ready!(this.poll_drain_write_buf(cx))?;
        }
        if this.write_direct {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        let chunk = &buf[..buf.len().min(MAX_RECORD_PLAINTEXT)];
        let mut header = [0u8; 5];
        encode_header(&mut header, chunk.len() + AEAD_TAG_LEN);
        let at_max = this.aead.nonce == MAX_NONCE;
        let sealed = this.aead.seal(None, chunk, &header)?;

        let pre_len = this.pre_write.as_ref().map_or(0, Vec::len);
        this.write_buf.clear();
        this.write_pos = 0;
        this.write_buf
            .reserve(pre_len + header.len() + sealed.len());
        if let Some(pre) = this.pre_write.take() {
            this.write_buf.extend_from_slice(&pre);
        }
        let record_start = this.write_buf.len();
        this.write_buf.extend_from_slice(&header);
        this.write_buf.extend_from_slice(&sealed);

        if at_max {
            let record = &this.write_buf[record_start..];
            this.aead = AeadCipher::new(record, &this.united_key, this.use_aes);
        }

        // Best-effort write to underlying transport; remaining bytes drain on next poll/flush.
        let _ = this.poll_drain_write_buf(cx)?;
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write_buf(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write_buf(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin + Send> VisionCarrier for EncryptionStream<IO> {
    fn check_vision_supported(&self) -> io::Result<()> {
        Ok(())
    }

    fn drain_tls_plaintext(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let avail = &self.plaintext[self.plaintext_pos..];
        if avail.is_empty() {
            return Ok(0);
        }
        let n = avail.len().min(dst.len());
        dst[..n].copy_from_slice(&avail[..n]);
        self.plaintext_pos += n;
        if self.plaintext_pos == self.plaintext.len() {
            self.plaintext.clear();
            self.plaintext_pos = 0;
        }
        Ok(n)
    }

    fn enable_direct_read(&mut self) {
        self.read_state = ReadState::Direct;
    }

    fn poll_enable_direct_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write_buf(cx))?;
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        self.write_direct = true;
        Poll::Ready(Ok(()))
    }
}
