//! ShadowsocksR authentication and stream framing.

mod aes;

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::UNIX_EPOCH;

use adler2::adler32_slice;
use bytes::{Buf, Bytes, BytesMut};
use rand::RngExt;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::shadowsocks::evp_bytes_to_key_md5;
use crate::shadowsocks::shadowstream::{LegacyCipher, LegacyStream};
use crate::socks5::SocksAddr;

use self::aes::{AuthAes128, DigestKind};

const MAX_PAYLOAD: usize = 8100;
const FRAME_LIMIT: usize = 8192;
const WRITE_BATCH: usize = 32 * 1024;

pub enum AuthProtocol {
    Sha1V4,
    Aes128Md5,
    Aes128Sha1,
}

/// Authentication and connection identifiers shared by one SSR outbound.
pub struct SsrAuth {
    key: Vec<u8>,
    aes128: Option<Arc<AuthAes128>>,
    identifiers: Mutex<ConnectionIds>,
}

#[derive(Default)]
struct ConnectionIds {
    client: [u8; 4],
    sequence: u32,
}

impl fmt::Debug for SsrAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsrAuth").finish_non_exhaustive()
    }
}

impl SsrAuth {
    pub fn new(
        protocol: AuthProtocol,
        cipher: Option<&LegacyCipher>,
        password: &[u8],
        param: &[u8],
    ) -> Self {
        let key = match cipher {
            Some(cipher) => cipher.key().to_vec(),
            None => evp_bytes_to_key_md5(password, 16),
        };
        let digest = match protocol {
            AuthProtocol::Sha1V4 => None,
            AuthProtocol::Aes128Md5 => Some(DigestKind::Md5),
            AuthProtocol::Aes128Sha1 => Some(DigestKind::Sha1),
        };
        let aes128 = digest.map(|digest| Arc::new(AuthAes128::new(digest, &key, param)));
        Self {
            key,
            aes128,
            identifiers: Mutex::new(ConnectionIds::default()),
        }
    }

    /// Starts a framed stream over one of the legacy cipher transports.
    pub async fn connect_encrypted<IO: AsyncWrite + Unpin>(
        &self,
        io: IO,
        cipher: &LegacyCipher,
        target: &SocksAddr,
    ) -> io::Result<SsrStream<LegacyStream<IO>>> {
        let mut io = cipher.wrap(io);
        let header = self.header(target, io.prepare_write_iv())?;
        io.write_all(&header).await?;
        io.flush().await?;
        Ok(SsrStream::new(io, self.aes128.clone()))
    }

    /// Starts a framed stream without an outer cipher.
    pub async fn connect_plain<IO: AsyncWrite + Unpin>(
        &self,
        mut io: IO,
        target: &SocksAddr,
    ) -> io::Result<SsrStream<IO>> {
        io.write_all(&self.header(target, &[])?).await?;
        io.flush().await?;
        Ok(SsrStream::new(io, self.aes128.clone()))
    }

    pub fn has_udp_auth(&self) -> bool {
        self.aes128.is_some()
    }

    pub fn append_udp_auth(&self, packet: &mut Vec<u8>) {
        if let Some(auth) = &self.aes128 {
            packet.extend_from_slice(&auth.user_id);
            packet.extend_from_slice(&auth.digest.tag::<4>(&auth.user_key, packet));
        }
    }

    pub fn verify_udp<'a>(&self, packet: &'a [u8]) -> io::Result<&'a [u8]> {
        let Some(auth) = &self.aes128 else {
            return Ok(packet);
        };
        let split = packet.len().checked_sub(4).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "short SSR UDP authentication tag",
            )
        })?;
        let (data, tag) = packet.split_at(split);
        if !bool::from(auth.digest.tag::<4>(&self.key, data).ct_eq(tag)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SSR UDP authentication tag mismatch",
            ));
        }
        Ok(data)
    }

    fn header(&self, target: &SocksAddr, iv: &[u8]) -> io::Result<Vec<u8>> {
        let target = target.to_bytes()?;
        let metadata = self.next_metadata();
        let mut key = Vec::with_capacity(iv.len() + self.key.len());
        key.extend_from_slice(iv);
        key.extend_from_slice(&self.key);
        if let Some(auth) = &self.aes128 {
            return Ok(auth.header(metadata, &target, &key));
        }
        let pad = padding_length(12 + target.len());
        let length = (6 + padding_size(pad) + 12 + target.len() + 10) as u16;
        let length_bytes = length.to_be_bytes();
        let mut frame = Vec::with_capacity(usize::from(length));
        frame.extend_from_slice(&length_bytes);
        let mut crc = crc32fast::Hasher::new();
        crc.update(&length_bytes);
        crc.update(b"auth_sha1_v4");
        crc.update(&self.key);
        frame.extend_from_slice(&crc.finalize().to_le_bytes());
        write_padding(&mut frame, pad, false);
        frame.extend_from_slice(&metadata[..12]);
        frame.extend_from_slice(&target);
        frame.extend_from_slice(&DigestKind::Sha1.tag::<10>(&key, &frame));
        Ok(frame)
    }

    fn next_metadata(&self) -> [u8; 16] {
        let timestamp = match mahoro_common::ntp::now().duration_since(UNIX_EPOCH) {
            Ok(duration) => duration.as_secs() as u32,
            Err(error) => 0u32.wrapping_sub(error.duration().as_secs() as u32),
        };
        let mut metadata = [0; 16];
        metadata[..4].copy_from_slice(&timestamp.to_le_bytes());
        let mut ids = self
            .identifiers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if ids.sequence == 0 || ids.sequence > 0xff00_0000 {
            ids.client = rand::random();
            ids.sequence = rand::random::<u32>() & 0x00ff_ffff;
        }
        ids.sequence += 1;
        metadata[4..8].copy_from_slice(&ids.client);
        metadata[8..12].copy_from_slice(&ids.sequence.to_le_bytes());
        metadata
    }
}

fn padding_length(payload: usize) -> usize {
    match payload {
        0..=400 => rand::rng().random_range(0..512),
        401..=1200 => rand::rng().random_range(0..256),
        _ => 0,
    }
}

fn padding_size(pad: usize) -> usize {
    pad + if pad < 128 { 1 } else { 3 }
}

fn write_padding(frame: &mut Vec<u8>, pad: usize, little_endian: bool) {
    let size = padding_size(pad) as u16;
    if pad < 128 {
        frame.push(size as u8);
    } else {
        frame.push(255);
        frame.extend_from_slice(&encode_size(size, little_endian));
    }
    let start = frame.len();
    frame.resize(start + pad, 0);
    rand::rng().fill(&mut frame[start..]);
}

fn encode_size(size: u16, little_endian: bool) -> [u8; 2] {
    if little_endian {
        size.to_le_bytes()
    } else {
        size.to_be_bytes()
    }
}

fn decode_size(size: [u8; 2], little_endian: bool) -> usize {
    let size = if little_endian {
        u16::from_le_bytes(size)
    } else {
        u16::from_be_bytes(size)
    };
    usize::from(size)
}

fn encode_frame(
    frame: &mut Vec<u8>,
    payload: &[u8],
    write_len: usize,
    auth: Option<&AuthAes128>,
    sequence: u32,
) {
    let start = frame.len();
    let (pad, little_endian) = match auth {
        Some(_) => (aes::padding_length(payload.len(), write_len), true),
        None => (padding_length(payload.len()), false),
    };
    let length = encode_size(
        (4 + padding_size(pad) + payload.len() + 4) as u16,
        little_endian,
    );
    let header_tag = match auth {
        Some(auth) => auth.frame_tag::<2>(sequence, &length),
        None => (crc32fast::hash(&length) as u16).to_le_bytes(),
    };
    frame.extend_from_slice(&length);
    frame.extend_from_slice(&header_tag);
    write_padding(frame, pad, little_endian);
    frame.extend_from_slice(payload);
    let body = &frame[start..];
    let tail = match auth {
        Some(auth) => auth.frame_tag::<4>(sequence, body),
        None => adler32_slice(body).to_le_bytes(),
    };
    frame.extend_from_slice(&tail);
}

fn decode_frame(
    input: &mut BytesMut,
    auth: Option<&AuthAes128>,
    sequence: u32,
) -> io::Result<Option<Bytes>> {
    if input.len() < 5 {
        return Ok(None);
    }
    let invalid = |reason| io::Error::new(io::ErrorKind::InvalidData, reason);
    let header_tag = match auth {
        Some(auth) => auth.frame_tag::<2>(sequence, &input[..2]),
        None => (crc32fast::hash(&input[..2]) as u16).to_le_bytes(),
    };
    if !bool::from(header_tag.ct_eq(&input[2..4])) {
        return Err(invalid("SSR length tag mismatch"));
    }
    let length = decode_size([input[0], input[1]], auth.is_some());
    if !(7..FRAME_LIMIT).contains(&length) {
        return Err(invalid("SSR frame length out of bounds"));
    }
    if input.len() < length {
        return Ok(None);
    }
    let frame = input.split_to(length).freeze();
    let end = length - 4;
    let tail = match auth {
        Some(auth) => auth.frame_tag::<4>(sequence, &frame[..end]),
        None => adler32_slice(&frame[..end]).to_le_bytes(),
    };
    if !bool::from(tail.ct_eq(&frame[end..])) {
        return Err(invalid("SSR data tag mismatch"));
    }
    let padding = match frame[4] {
        255 => decode_size([frame[5], frame[6]], auth.is_some()),
        size => usize::from(size),
    };
    let start = 4 + padding;
    if !(5..=end).contains(&start) {
        return Err(invalid("SSR padding out of bounds"));
    }
    Ok(Some(frame.slice(start..end)))
}

/// Carries framed TCP payload over the selected SSR cipher.
pub struct SsrStream<IO> {
    io: IO,
    auth: Option<Arc<AuthAes128>>,
    read_seq: u32,
    write_seq: u32,
    received: BytesMut,
    decoded: Bytes,
    pending: Vec<u8>,
    written: usize,
}

impl<IO> SsrStream<IO> {
    fn new(io: IO, auth: Option<Arc<AuthAes128>>) -> Self {
        Self {
            io,
            auth,
            read_seq: 1,
            write_seq: 1,
            received: BytesMut::new(),
            decoded: Bytes::new(),
            pending: Vec::new(),
            written: 0,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for SsrStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut buffer = [0; 4096];
        while stream.decoded.is_empty() {
            if let Some(frame) = decode_frame(
                &mut stream.received,
                stream.auth.as_deref(),
                stream.read_seq,
            )? {
                stream.read_seq = stream.read_seq.wrapping_add(1);
                stream.decoded = frame;
                continue;
            }
            let mut input = ReadBuf::new(&mut buffer);
            ready!(Pin::new(&mut stream.io).poll_read(cx, &mut input))?;
            if input.filled().is_empty() {
                return Poll::Ready(if stream.received.is_empty() {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            stream.received.extend_from_slice(input.filled());
        }
        let len = output.remaining().min(stream.decoded.len());
        output.put_slice(&stream.decoded[..len]);
        stream.decoded.advance(len);
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> SsrStream<IO> {
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.pending.len() {
            let sent =
                ready!(Pin::new(&mut self.io).poll_write(cx, &self.pending[self.written..]))?;
            if sent == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += sent;
        }
        self.pending.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for SsrStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        ready!(stream.poll_send(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = data.len().min(WRITE_BATCH);
        for chunk in data[..count].chunks(MAX_PAYLOAD) {
            encode_frame(
                &mut stream.pending,
                chunk,
                data.len(),
                stream.auth.as_deref(),
                stream.write_seq,
            );
            stream.write_seq = stream.write_seq.wrapping_add(1);
        }
        if let Poll::Ready(sent) = stream.poll_send(cx) {
            sent?;
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.poll_send(cx))?;
        Pin::new(&mut stream.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.poll_send(cx))?;
        Pin::new(&mut stream.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn round_trip_spans_frames_on_a_backpressured_stream() {
        let payload: Vec<u8> = (0..2 * MAX_PAYLOAD + 17).map(|index| index as u8).collect();
        let (left, right) = tokio::io::duplex(31);
        let mut client = SsrStream::new(left, None);
        let mut server = SsrStream::new(right, None);
        let send = async {
            client.write_all(&payload).await.unwrap();
            client.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            client.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload);
        };
        let echo = async {
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            server.write_all(&request).await.unwrap();
            server.shutdown().await.unwrap();
        };
        tokio::join!(send, echo);
    }
}
