//! Snell v4 records, also used with v5 peers.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, KeyInit};
use bytes::{Buf, Bytes};
use rand::RngExt;
use rand::seq::SliceRandom;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::derive_key;
use crate::shadowsocks::{MAX_CHUNK_SIZE, ZeroChunk, increment_nonce_le};

const VERSION: u8 = 4;
const SALT_LEN: usize = 16;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 7;
const SEALED_HEADER_LEN: usize = HEADER_LEN + TAG_LEN;
const FRAME_SIZE: usize = 1460;
const STREAM_GROWTH: usize = FRAME_SIZE - SEALED_HEADER_LEN - TAG_LEN;
const INITIAL_PADDING: std::ops::Range<usize> = 256..512;

struct Cipher {
    aead: Aes128Gcm,
    nonce: [u8; 12],
}

impl Cipher {
    fn new(psk: &[u8], salt: &[u8]) -> io::Result<Self> {
        let key = derive_key(psk, salt)?;
        let aead = Aes128Gcm::new_from_slice(&key[..16]).expect("AES-128 key length");
        Ok(Self {
            aead,
            nonce: [0; 12],
        })
    }

    fn seal(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        let result = self.aead.encrypt(&self.nonce.into(), payload);
        increment_nonce_le(&mut self.nonce);
        result.map_err(|_| io::Error::other("Snell v4 encryption failed"))
    }

    fn open(&mut self, frame: &[u8]) -> io::Result<Vec<u8>> {
        let result = self.aead.decrypt(&self.nonce.into(), frame);
        increment_nonce_le(&mut self.nonce);
        result.map_err(|_| invalid("Snell v4 authentication failed"))
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

enum ReadFrame {
    Salt,
    Header,
    Payload { padding: usize },
}

struct Reader {
    cipher: Option<Cipher>,
    frame: ReadFrame,
    wire: Vec<u8>,
    filled: usize,
    plain: Bytes,
}

impl Reader {
    fn new() -> Self {
        Self {
            cipher: None,
            frame: ReadFrame::Salt,
            wire: vec![0; SALT_LEN],
            filled: 0,
            plain: Bytes::new(),
        }
    }

    fn consume_frame(&mut self, psk: &[u8]) -> io::Result<()> {
        self.filled = 0;
        match self.frame {
            ReadFrame::Salt => {
                self.cipher = Some(Cipher::new(psk, &self.wire)?);
                self.frame = ReadFrame::Header;
                self.wire.resize(SEALED_HEADER_LEN, 0);
            }
            ReadFrame::Header => {
                let cipher = self
                    .cipher
                    .as_mut()
                    .expect("read cipher initialized by salt");
                let header = cipher.open(&self.wire)?;
                if header.len() != HEADER_LEN || header[0] != VERSION {
                    return Err(invalid("snell v4 invalid frame header"));
                }
                let padding = usize::from(u16::from_be_bytes([header[3], header[4]]));
                let payload = usize::from(u16::from_be_bytes([header[5], header[6]]));
                if payload == 0 {
                    return if padding == 0 {
                        Err(io::Error::new(io::ErrorKind::InvalidData, ZeroChunk))
                    } else {
                        Err(invalid("snell v4 zero chunk with padding"))
                    };
                }
                if payload > MAX_CHUNK_SIZE || padding > MAX_CHUNK_SIZE {
                    return Err(invalid("snell v4 frame too large"));
                }
                self.frame = ReadFrame::Payload { padding };
                self.wire.resize(padding + payload + TAG_LEN, 0);
            }
            ReadFrame::Payload { padding } => {
                let (padding, ciphertext) = self.wire.split_at_mut(padding);
                swap_padding(padding, ciphertext);
                let cipher = self
                    .cipher
                    .as_mut()
                    .expect("read cipher initialized by salt");
                self.plain = cipher.open(ciphertext)?.into();
                self.frame = ReadFrame::Header;
                self.wire.resize(SEALED_HEADER_LEN, 0);
            }
        }
        Ok(())
    }
}

struct Writer {
    cipher: Cipher,
    salt: Option<[u8; SALT_LEN]>,
    initial_padding: usize,
    next_limit: usize,
    last_write: Option<Instant>,
}

impl Writer {
    fn new(psk: &[u8]) -> io::Result<Self> {
        let mut random = rand::rng();
        let salt = random.random::<[u8; SALT_LEN]>();
        Ok(Self {
            cipher: Cipher::new(psk, &salt)?,
            salt: Some(salt),
            initial_padding: random.random_range(INITIAL_PADDING),
            next_limit: 0,
            last_write: None,
        })
    }

    fn stream_limit(&mut self, now: Instant) -> usize {
        let limit = match self.last_write {
            None => STREAM_GROWTH - SALT_LEN - self.initial_padding,
            Some(last) if now.duration_since(last) > Duration::from_secs(30) => STREAM_GROWTH,
            Some(_) => self.next_limit,
        };
        self.last_write = Some(now);
        self.next_limit = (limit + STREAM_GROWTH).min(MAX_CHUNK_SIZE);
        limit
    }

    fn encode(&mut self, payload: &[u8], wire: &mut Vec<u8>) -> io::Result<()> {
        let pad_len = if self.salt.is_some() && !payload.is_empty() {
            self.initial_padding
        } else {
            0
        };
        let mut header = [0; HEADER_LEN];
        header[0] = VERSION;
        header[3..5].copy_from_slice(&(pad_len as u16).to_be_bytes());
        header[5..].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        let sealed_header = self.cipher.seal(&header)?;
        if let Some(salt) = self.salt.take() {
            wire.extend_from_slice(&salt);
        }
        wire.extend_from_slice(&sealed_header);
        if !payload.is_empty() {
            let mut sealed_payload = self.cipher.seal(payload)?;
            if pad_len != 0 {
                let mut padding = make_padding(&sealed_payload, pad_len);
                swap_padding(&mut padding, &mut sealed_payload);
                wire.extend_from_slice(&padding);
            }
            wire.extend_from_slice(&sealed_payload);
        }
        Ok(())
    }
}

fn swap_padding(padding: &mut [u8], ciphertext: &mut [u8]) {
    for (left, right) in padding.iter_mut().zip(ciphertext).step_by(2) {
        std::mem::swap(left, right);
    }
}

fn make_padding(ciphertext: &[u8], len: usize) -> Vec<u8> {
    let mut random = rand::rng();
    let payload_ones: u32 = ciphertext[..ciphertext.len() & !3]
        .iter()
        .map(|byte| byte.count_ones())
        .sum();
    let payload_zeros = 8 * ciphertext.len() - payload_ones as usize;
    let ratio = f64::from(payload_ones) / payload_zeros as f64;
    if ratio > 0.5 && ratio < 1.6 {
        let base = if ratio > 1.0 { 0.4 } else { 1.6 };
        let target_ratio = base + random.random::<f64>() / 10.0;
        let total_bits = 8 * (len + ciphertext.len());
        let ones = (total_bits as f64 * (target_ratio / (target_ratio + 1.0))
            - f64::from(payload_ones)) as isize;
        if (0..=(8 * len) as isize).contains(&ones) {
            let mut bits = vec![0u8; len * 8];
            bits[..ones as usize].fill(1);
            bits.shuffle(&mut random);
            return bits
                .as_chunks::<8>()
                .0
                .iter()
                .map(|byte| {
                    byte.iter()
                        .enumerate()
                        .fold(0, |value, (index, bit)| value | (bit << index))
                })
                .collect();
        }
    }
    let mut padding = vec![0; len];
    random.fill(padding.as_mut_slice());
    padding
}

pub(super) struct V4Stream<IO> {
    io: IO,
    psk: Vec<u8>,
    reader: Reader,
    writer: Option<Writer>,
    wire_out: Vec<u8>,
    written: usize,
    datagrams: bool,
}

impl<IO> V4Stream<IO> {
    pub(super) fn new(io: IO, psk: Vec<u8>) -> Self {
        Self {
            io,
            psk,
            reader: Reader::new(),
            writer: None,
            wire_out: Vec::new(),
            written: 0,
            datagrams: false,
        }
    }

    pub(super) fn frame_datagrams(&mut self) {
        self.datagrams = true;
    }

    pub(super) fn queue_zero_chunk(&mut self) -> io::Result<()> {
        if self.writer.is_none() {
            self.writer = Some(Writer::new(&self.psk)?);
        }
        let writer = self.writer.as_mut().expect("initialized before use");
        writer.encode(&[], &mut self.wire_out)
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for V4Stream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let reader = &mut this.reader;
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while reader.plain.is_empty() {
            let mut buf = ReadBuf::new(&mut reader.wire[reader.filled..]);
            ready!(Pin::new(&mut this.io).poll_read(cx, &mut buf))?;
            let n = buf.filled().len();
            if n == 0 {
                return Poll::Ready(
                    if reader.filled == 0 && !matches!(reader.frame, ReadFrame::Payload { .. }) {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    },
                );
            }
            reader.filled += n;
            if reader.filled == reader.wire.len() {
                reader.consume_frame(&this.psk)?;
            }
        }
        let n = reader.plain.len().min(output.remaining());
        output.put_slice(&reader.plain[..n]);
        reader.plain.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> V4Stream<IO> {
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

impl<IO: AsyncWrite + Unpin> AsyncWrite for V4Stream<IO> {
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
        if this.datagrams && data.len() > MAX_CHUNK_SIZE {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snell v4 frame too large",
            )));
        }
        if this.writer.is_none() {
            this.writer = Some(Writer::new(&this.psk)?);
        }
        let writer = this.writer.as_mut().expect("initialized before use");
        let n = if this.datagrams {
            data.len()
        } else {
            data.len().min(writer.stream_limit(Instant::now()))
        };
        writer.encode(&data[..n], &mut this.wire_out)?;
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

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[test]
    fn initial_padding_and_stream_limits_follow_the_v4_record_layout() {
        let mut writer = Writer::new(b"test").unwrap();
        let now = Instant::now();
        let initial = writer.initial_padding;
        assert!(INITIAL_PADDING.contains(&initial));
        let first_limit = FRAME_SIZE - 55 - initial;
        assert_eq!(writer.stream_limit(now), first_limit);
        assert_eq!(writer.stream_limit(now), first_limit + STREAM_GROWTH);
        assert_eq!(
            writer.stream_limit(now + Duration::from_secs(31)),
            STREAM_GROWTH
        );

        let mut wire = Vec::new();
        writer.encode(b"first", &mut wire).unwrap();
        let mut reader = Cipher::new(b"test", &wire[..SALT_LEN]).unwrap();
        let header_end = SALT_LEN + SEALED_HEADER_LEN;
        let header = reader.open(&wire[SALT_LEN..header_end]).unwrap();
        assert_eq!(header[0], VERSION);
        assert_eq!(u16::from_be_bytes([header[3], header[4]]) as usize, initial);
        assert_eq!(&header[5..], &[0, 5]);
        let (padding, payload) = wire[header_end..].split_at_mut(initial);
        swap_padding(padding, payload);
        assert_eq!(reader.open(payload).unwrap(), b"first");
    }

    #[tokio::test]
    async fn empty_record_leaves_the_next_record_readable_through_short_io() {
        let (wire_tx, wire_rx) = duplex(13);
        let writer = async {
            let mut stream = V4Stream::new(wire_tx, b"test".to_vec());
            stream.write_all(b"first").await.unwrap();
            stream.queue_zero_chunk().unwrap();
            stream.flush().await.unwrap();
            stream.write_all(b"next").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let reader = async {
            let mut stream = V4Stream::new(wire_rx, b"test".to_vec());
            let mut data = [0; 5];
            stream.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"first");
            let marker = stream.read_u8().await.unwrap_err();
            assert!(
                marker
                    .get_ref()
                    .is_some_and(|cause| cause.is::<ZeroChunk>())
            );
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"next");
        };
        tokio::join!(writer, reader);
    }

    #[tokio::test]
    async fn oversized_records_are_rejected_after_authenticating_the_header() {
        let salt = [7; SALT_LEN];
        let mut writer = Cipher::new(b"test", &salt).unwrap();
        let mut wire = salt.to_vec();
        let header = [VERSION, 0, 0, 0, 0, 0x40, 0];
        wire.extend_from_slice(&writer.seal(&header).unwrap());
        let mut stream = V4Stream::new(wire.as_slice(), b"test".to_vec());
        let error = stream.read_u8().await.unwrap_err();
        assert_eq!(error.to_string(), "snell v4 frame too large");
    }
}
