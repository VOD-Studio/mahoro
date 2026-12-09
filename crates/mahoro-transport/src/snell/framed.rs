//! Buffered I/O for Snell record codecs.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::derive_key;
use crate::shadowsocks::increment_nonce_le;

pub(super) const VERSION: u8 = 4;
pub(super) const SALT_LEN: usize = 16;
pub(super) const TAG_LEN: usize = 16;
pub(super) const HEADER_LEN: usize = 7;
pub(super) const SEALED_HEADER_LEN: usize = HEADER_LEN + TAG_LEN;

pub(super) struct Cipher {
    aead: Aes128Gcm,
    nonce: [u8; 12],
}

impl Cipher {
    pub(super) fn new(psk: &[u8], salt: &[u8]) -> io::Result<Self> {
        let key = derive_key(psk, salt)?;
        let aead = Aes128Gcm::new_from_slice(&key[..16]).expect("AES-128 key length");
        Ok(Self {
            aead,
            nonce: [0; 12],
        })
    }

    pub(super) fn seal(&mut self, msg: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        let result = self.aead.encrypt(&self.nonce.into(), Payload { msg, aad });
        increment_nonce_le(&mut self.nonce);
        result.map_err(|_| io::Error::other("Snell record encryption failed"))
    }

    pub(super) fn open(&mut self, msg: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        let result = self.aead.decrypt(&self.nonce.into(), Payload { msg, aad });
        increment_nonce_le(&mut self.nonce);
        result.map_err(|_| invalid("Snell record authentication failed"))
    }
}

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn make_header(padding: usize, payload: usize) -> [u8; HEADER_LEN] {
    let mut header = [0; HEADER_LEN];
    header[0] = VERSION;
    header[3..5].copy_from_slice(&(padding as u16).to_be_bytes());
    header[5..].copy_from_slice(&(payload as u16).to_be_bytes());
    header
}

pub(super) trait Codec: Unpin {
    fn input_len(&self) -> usize;
    fn expects_body(&self) -> bool;
    fn decode(&mut self, wire: &mut [u8]) -> io::Result<Option<Bytes>>;
    fn encode(&mut self, input: &[u8], datagram: bool, wire: &mut Vec<u8>) -> io::Result<usize>;
}

pub(super) struct Framed<IO, C> {
    io: IO,
    codec: C,
    wire_in: Vec<u8>,
    filled: usize,
    plain: Bytes,
    wire_out: Vec<u8>,
    written: usize,
    datagrams: bool,
}

impl<IO, C: Codec> Framed<IO, C> {
    pub(super) fn new(io: IO, codec: C) -> Self {
        Self {
            io,
            codec,
            wire_in: Vec::new(),
            filled: 0,
            plain: Bytes::new(),
            wire_out: Vec::new(),
            written: 0,
            datagrams: false,
        }
    }

    pub(super) fn frame_datagrams(&mut self) {
        self.datagrams = true;
    }

    pub(super) fn queue_zero_chunk(&mut self) -> io::Result<()> {
        self.codec.encode(&[], false, &mut self.wire_out)?;
        Ok(())
    }
}

impl<IO: AsyncRead + Unpin, C: Codec> AsyncRead for Framed<IO, C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while this.plain.is_empty() {
            this.wire_in.resize(this.codec.input_len(), 0);
            let mut buf = ReadBuf::new(&mut this.wire_in[this.filled..]);
            ready!(Pin::new(&mut this.io).poll_read(cx, &mut buf))?;
            let n = buf.filled().len();
            if n == 0 {
                return Poll::Ready(if this.filled == 0 && !this.codec.expects_body() {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            this.filled += n;
            if this.filled == this.wire_in.len() {
                this.filled = 0;
                if let Some(plain) = this.codec.decode(&mut this.wire_in)? {
                    this.plain = plain;
                }
            }
        }
        let n = this.plain.len().min(output.remaining());
        output.put_slice(&this.plain[..n]);
        this.plain.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin, C: Codec> Framed<IO, C> {
    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.wire_out.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.wire_out[self.written..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += n;
        }
        self.wire_out.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin, C: Codec> AsyncWrite for Framed<IO, C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = this
            .codec
            .encode(data, this.datagrams, &mut this.wire_out)?;
        if let Poll::Ready(result) = this.poll_pending(cx) {
            result?;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}
