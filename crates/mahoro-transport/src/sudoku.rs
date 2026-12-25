//! Sudoku's framed, directional AEAD stream.

use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use mahoro_common::buffer_pool::PooledBuffer;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

pub mod httpmask;
pub mod kip;
pub mod multiplex;
pub mod obfs;
pub mod raw;
pub mod session;
pub mod session_keys;
pub mod tsudoku;
pub mod uot;

const HEADER_LEN: usize = 12;
const TAG_LEN: usize = 16;
const MAX_PLAINTEXT: usize = u16::MAX as usize - HEADER_LEN - TAG_LEN;
const UPDATE_BYTES: u64 = 32 << 20;
const MAX_EPOCH_JUMP: u32 = 8;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
enum Method {
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl Method {
    fn name(self) -> &'static [u8] {
        match self {
            Self::Aes128Gcm => b"aes-128-gcm",
            Self::ChaCha20Poly1305 => b"chacha20-poly1305",
        }
    }
}

enum Cipher {
    Aes(Box<Aes128Gcm>),
    ChaCha(ChaCha20Poly1305),
}

struct DirectionKey {
    method: Method,
    base: Hmac<Sha256>,
    active: Option<(u32, Cipher)>,
}

impl DirectionKey {
    fn new(method: Method, key: &[u8], direction: &str) -> io::Result<Self> {
        if key.len() < 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "invalid {direction} base key: need at least 32 bytes, got {}",
                    key.len()
                ),
            ));
        }
        let mut base = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key)
            .expect("HMAC accepts keys of any length");
        base.update(b"sudoku-record:");
        base.update(method.name());
        Ok(Self {
            method,
            base,
            active: None,
        })
    }

    fn cipher(&mut self, epoch: u32) -> &Cipher {
        if !self
            .active
            .as_ref()
            .is_some_and(|(current, _)| *current == epoch)
        {
            let derived = self
                .base
                .clone()
                .chain_update(epoch.to_be_bytes())
                .finalize()
                .into_bytes();
            let cipher = match self.method {
                Method::Aes128Gcm => Cipher::Aes(Box::new(
                    Aes128Gcm::new_from_slice(&derived[..16]).expect("AES-128 key size"),
                )),
                Method::ChaCha20Poly1305 => Cipher::ChaCha(ChaCha20Poly1305::new(&derived)),
            };
            self.active = Some((epoch, cipher));
        }
        &self.active.as_ref().expect("epoch initialized").1
    }
}

#[derive(Clone, Copy)]
struct Position {
    epoch: u32,
    seq: u64,
}

impl Position {
    fn random() -> io::Result<Self> {
        loop {
            let mut header = [0; HEADER_LEN];
            getrandom::fill(&mut header).map_err(io::Error::other)?;
            let position = Self::from_header(&header);
            if position.epoch != 0
                && position.epoch != u32::MAX
                && position.seq != 0
                && position.seq != u64::MAX
            {
                return Ok(position);
            }
        }
    }

    fn from_header(header: &[u8; HEADER_LEN]) -> Self {
        let (epoch, seq) = header.split_at(4);
        Self {
            epoch: u32::from_be_bytes(epoch.try_into().expect("four-byte epoch")),
            seq: u64::from_be_bytes(seq.try_into().expect("eight-byte sequence")),
        }
    }

    fn header(self) -> [u8; HEADER_LEN] {
        let mut header = [0; HEADER_LEN];
        header[..4].copy_from_slice(&self.epoch.to_be_bytes());
        header[4..].copy_from_slice(&self.seq.to_be_bytes());
        header
    }
}

struct SendRecords {
    key: DirectionKey,
    next: Position,
    bytes_sent: u64,
    updates: u32,
    update_bytes: u64,
}

impl SendRecords {
    fn seal(&mut self, data: &[u8]) -> io::Result<PooledBuffer> {
        let current = self.next;
        let total = self.bytes_sent + data.len() as u64;
        let rotate = total >= self.update_bytes * (u64::from(self.updates) + 1);
        let next = if rotate {
            Position {
                epoch: current.epoch.wrapping_add(1),
                seq: Position::random()?.seq,
            }
        } else {
            Position {
                epoch: current.epoch,
                seq: current.seq.wrapping_add(1),
            }
        };
        let header = current.header();
        let body_len = u16::try_from(HEADER_LEN + data.len() + TAG_LEN)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Sudoku record too large"))?;
        let mut frame = PooledBuffer::new(2 + usize::from(body_len));
        frame[..2].copy_from_slice(&body_len.to_be_bytes());
        frame[2..][..HEADER_LEN].copy_from_slice(&header);
        let (payload, tag) = frame[2 + HEADER_LEN..].split_at_mut(data.len());
        payload.copy_from_slice(data);
        let sealed = match self.key.cipher(current.epoch) {
            Cipher::Aes(cipher) => {
                cipher.encrypt_inout_detached(&header.into(), &header, payload.into())
            }
            Cipher::ChaCha(cipher) => {
                cipher.encrypt_inout_detached(&header.into(), &header, payload.into())
            }
        }
        .map_err(io::Error::other)?;
        tag.copy_from_slice(&sealed);
        self.next = next;
        self.bytes_sent = total;
        self.updates += u32::from(rotate);
        Ok(frame)
    }
}

struct RecvRecords {
    key: DirectionKey,
    next: Option<Position>,
}

impl RecvRecords {
    fn open(&mut self, body: &mut [u8]) -> io::Result<Range<usize>> {
        let (header, encrypted) = body
            .split_first_chunk_mut::<HEADER_LEN>()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "frame too short"))?;
        let position = Position::from_header(header);
        if let Some(next) = self.next {
            validate_position(position, next)?;
        }
        let (payload, tag) = encrypted.split_last_chunk_mut::<TAG_LEN>().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "decryption failed: short tag")
        })?;
        let end = HEADER_LEN + payload.len();
        let nonce = (*header).into();
        let tag = (*tag).into();
        match self.key.cipher(position.epoch) {
            Cipher::Aes(cipher) => {
                cipher.decrypt_inout_detached(&nonce, header, payload.into(), &tag)
            }
            Cipher::ChaCha(cipher) => {
                cipher.decrypt_inout_detached(&nonce, header, payload.into(), &tag)
            }
        }
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "decryption failed: epoch={} seq={}",
                    position.epoch, position.seq
                ),
            )
        })?;
        self.next = Some(Position {
            epoch: position.epoch,
            seq: position.seq.wrapping_add(1),
        });
        Ok(HEADER_LEN..end)
    }
}

fn validate_position(position: Position, next: Position) -> io::Result<()> {
    let message = if position.epoch < next.epoch {
        format!(
            "replayed epoch: got {} want >={}",
            position.epoch, next.epoch
        )
    } else if position.epoch == next.epoch && position.seq != next.seq {
        format!(
            "out of order: epoch={} got={} want={}",
            position.epoch, position.seq, next.seq
        )
    } else if position.epoch - next.epoch > MAX_EPOCH_JUMP {
        format!(
            "epoch jump too large: got={} want<={MAX_EPOCH_JUMP}",
            position.epoch - next.epoch
        )
    } else {
        return Ok(());
    };
    Err(io::Error::new(io::ErrorKind::InvalidData, message))
}

#[derive(Default)]
struct RecordBuffers {
    length: [u8; 2],
    length_read: usize,
    incoming: Option<PooledBuffer>,
    incoming_read: usize,
    plaintext: Range<usize>,
    outgoing: Option<PooledBuffer>,
    outgoing_written: usize,
}

struct Encrypted {
    send: SendRecords,
    recv: RecvRecords,
    buffers: RecordBuffers,
}

impl Encrypted {
    fn new(method: Method, send_key: &[u8], recv_key: &[u8]) -> io::Result<Self> {
        let send = DirectionKey::new(method, send_key, "send")?;
        let recv = DirectionKey::new(method, recv_key, "recv")?;
        Ok(Self {
            send: SendRecords {
                key: send,
                next: Position::random()?,
                bytes_sent: 0,
                updates: 0,
                update_bytes: UPDATE_BYTES,
            },
            recv: RecvRecords {
                key: recv,
                next: None,
            },
            buffers: RecordBuffers::default(),
        })
    }
}

/// The Sudoku record layer. The empty method selects ChaCha20-Poly1305 and `none` passes bytes through.
/// Flush writes before reading a handshake response, since the stream buffers one outgoing record.
pub struct RecordStream<IO> {
    inner: IO,
    encrypted: Option<Box<Encrypted>>,
}

impl<IO> RecordStream<IO> {
    pub fn get_mut(&mut self) -> &mut IO {
        &mut self.inner
    }

    pub fn into_inner(self) -> IO {
        self.inner
    }

    pub fn new(inner: IO, method: &str, send_key: &[u8], recv_key: &[u8]) -> io::Result<Self> {
        let method = match method {
            "none" => {
                return Ok(Self {
                    inner,
                    encrypted: None,
                });
            }
            "" | "chacha20-poly1305" => Method::ChaCha20Poly1305,
            "aes-128-gcm" => Method::Aes128Gcm,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsupported cipher: {method}"),
                ));
            }
        };
        Ok(Self {
            inner,
            encrypted: Some(Box::new(Encrypted::new(method, send_key, recv_key)?)),
        })
    }
}

impl<IO: AsyncWrite + Unpin> RecordStream<IO> {
    /// Installs new directional traffic keys after flushing the previous records.
    pub async fn rekey(&mut self, send_key: &[u8], recv_key: &[u8]) -> io::Result<()> {
        let Some(current) = &self.encrypted else {
            return Ok(());
        };
        if current.buffers.length_read != 0
            || (current.buffers.incoming.is_some() && current.buffers.plaintext.is_empty())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "partial Sudoku record during rekey",
            ));
        }
        let updated = Encrypted::new(current.send.key.method, send_key, recv_key)?;
        self.flush().await?;
        self.encrypted = Some(Box::new(updated));
        Ok(())
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for RecordStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(encrypted) = &mut this.encrypted else {
            return Pin::new(&mut this.inner).poll_read(cx, output);
        };
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let buffers = &mut encrypted.buffers;
        loop {
            if !buffers.plaintext.is_empty() {
                let frame = buffers.incoming.as_ref().expect("decrypted record");
                let n = output.remaining().min(buffers.plaintext.len());
                let start = buffers.plaintext.start;
                output.put_slice(&frame[start..start + n]);
                buffers.plaintext.start += n;
                if buffers.plaintext.is_empty() {
                    buffers.incoming = None;
                }
                return Poll::Ready(Ok(()));
            }
            if buffers.incoming.is_none() {
                if !ready!(poll_fill(
                    &mut this.inner,
                    cx,
                    &mut buffers.length,
                    &mut buffers.length_read,
                    true
                ))? {
                    return Poll::Ready(Ok(()));
                }
                buffers.length_read = 0;
                let len = usize::from(u16::from_be_bytes(buffers.length));
                if len < HEADER_LEN {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "frame too short",
                    )));
                }
                buffers.incoming = Some(PooledBuffer::new(len));
            }
            ready!(poll_fill(
                &mut this.inner,
                cx,
                buffers.incoming.as_mut().expect("record body"),
                &mut buffers.incoming_read,
                false
            ))?;
            buffers.incoming_read = 0;
            let mut frame = buffers.incoming.take().expect("complete record body");
            buffers.plaintext = encrypted.recv.open(&mut frame)?;
            if !buffers.plaintext.is_empty() {
                buffers.incoming = Some(frame);
            }
        }
    }
}

fn poll_fill<IO: AsyncRead + Unpin>(
    inner: &mut IO,
    cx: &mut Context<'_>,
    buf: &mut [u8],
    fill: &mut usize,
    allow_eof: bool,
) -> Poll<io::Result<bool>> {
    while *fill < buf.len() {
        let mut output = ReadBuf::new(&mut buf[*fill..]);
        ready!(Pin::new(&mut *inner).poll_read(cx, &mut output))?;
        let n = output.filled().len();
        if n == 0 {
            return if allow_eof && *fill == 0 {
                Poll::Ready(Ok(false))
            } else {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete Sudoku record",
                )))
            };
        }
        *fill += n;
    }
    Poll::Ready(Ok(true))
}

impl Encrypted {
    fn poll_drain<IO: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut IO,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let buffers = &mut self.buffers;
        let Some(frame) = &buffers.outgoing else {
            return Poll::Ready(Ok(()));
        };
        while buffers.outgoing_written < frame.len() {
            let n =
                ready!(Pin::new(&mut *inner).poll_write(cx, &frame[buffers.outgoing_written..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            buffers.outgoing_written += n;
        }
        buffers.outgoing = None;
        buffers.outgoing_written = 0;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for RecordStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let Some(encrypted) = &mut this.encrypted else {
            return Pin::new(&mut this.inner).poll_write(cx, data);
        };
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(encrypted.poll_drain(&mut this.inner, cx))?;
        let n = data.len().min(MAX_PLAINTEXT);
        encrypted.buffers.outgoing = Some(encrypted.send.seal(&data[..n])?);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(encrypted) = &mut this.encrypted {
            ready!(encrypted.poll_drain(&mut this.inner, cx))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(encrypted) = &mut this.encrypted {
            ready!(encrypted.poll_drain(&mut this.inner, cx))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
