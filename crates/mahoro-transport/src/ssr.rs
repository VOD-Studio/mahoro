//! ShadowsocksR auth_sha1_v4 stream framing.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, ready};
use std::time::UNIX_EPOCH;

use adler2::adler32_slice;
use bytes::{Buf, Bytes, BytesMut};
use hmac::{Hmac, KeyInit, Mac};
use rand::RngExt;
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::shadowsocks::evp_bytes_to_key_md5;
use crate::shadowsocks::shadowstream::{LegacyCipher, LegacyStream};
use crate::socks5::SocksAddr;

const MAX_PAYLOAD: usize = 8100;
const FRAME_LIMIT: usize = 8192;

/// Authentication and connection identifiers shared by one SSR outbound.
pub struct AuthSha1V4 {
    key: Vec<u8>,
    identifiers: Mutex<ConnectionIds>,
}

#[derive(Default)]
struct ConnectionIds {
    client: [u8; 4],
    sequence: u32,
}

impl fmt::Debug for AuthSha1V4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthSha1V4").finish_non_exhaustive()
    }
}

impl AuthSha1V4 {
    pub fn new(cipher: Option<&LegacyCipher>, password: &[u8]) -> Self {
        let key = match cipher {
            Some(cipher) => cipher.key().to_vec(),
            None => evp_bytes_to_key_md5(password, 16),
        };
        Self {
            key,
            identifiers: Mutex::new(ConnectionIds::default()),
        }
    }

    /// Starts a framed stream over one of the legacy cipher transports.
    pub async fn connect_encrypted<IO: AsyncWrite + Unpin>(
        &self,
        io: IO,
        cipher: &LegacyCipher,
        target: &SocksAddr,
    ) -> io::Result<AuthSha1V4Stream<LegacyStream<IO>>> {
        let mut io = cipher.wrap(io);
        let header = self.header(target, io.prepare_write_iv())?;
        io.write_all(&header).await?;
        io.flush().await?;
        Ok(AuthSha1V4Stream::new(io))
    }

    /// Starts a framed stream without an outer cipher.
    pub async fn connect_plain<IO: AsyncWrite + Unpin>(
        &self,
        mut io: IO,
        target: &SocksAddr,
    ) -> io::Result<AuthSha1V4Stream<IO>> {
        io.write_all(&self.header(target, &[])?).await?;
        io.flush().await?;
        Ok(AuthSha1V4Stream::new(io))
    }

    fn header(&self, target: &SocksAddr, iv: &[u8]) -> io::Result<Vec<u8>> {
        let target = target.to_bytes()?;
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
        write_padding(&mut frame, pad);
        let timestamp = match mahoro_common::ntp::now().duration_since(UNIX_EPOCH) {
            Ok(duration) => duration.as_secs() as u32,
            Err(error) => 0u32.wrapping_sub(error.duration().as_secs() as u32),
        };
        frame.extend_from_slice(&timestamp.to_le_bytes());
        {
            let mut ids = self
                .identifiers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if ids.sequence == 0 || ids.sequence > 0xff00_0000 {
                ids.client = rand::random();
                ids.sequence = rand::random::<u32>() & 0x00ff_ffff;
            }
            ids.sequence += 1;
            frame.extend_from_slice(&ids.client);
            frame.extend_from_slice(&ids.sequence.to_le_bytes());
        }
        frame.extend_from_slice(&target);
        let mut key = Vec::with_capacity(iv.len() + self.key.len());
        key.extend_from_slice(iv);
        key.extend_from_slice(&self.key);
        let mut mac = Hmac::<Sha1>::new_from_slice(&key).expect("HMAC supports any key length");
        mac.update(&frame);
        frame.extend_from_slice(&mac.finalize().into_bytes()[..10]);
        Ok(frame)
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

fn write_padding(frame: &mut Vec<u8>, pad: usize) {
    let size = padding_size(pad);
    if pad < 128 {
        frame.push(size as u8);
    } else {
        frame.push(255);
        frame.extend_from_slice(&(size as u16).to_be_bytes());
    }
    let start = frame.len();
    frame.resize(start + pad, 0);
    rand::rng().fill(&mut frame[start..]);
}

fn encode_frame(frame: &mut Vec<u8>, payload: &[u8]) {
    debug_assert!(frame.is_empty());
    let pad = padding_length(payload.len());
    let length = ((4 + padding_size(pad) + payload.len() + 4) as u16).to_be_bytes();
    frame.extend_from_slice(&length);
    frame.extend_from_slice(&(crc32fast::hash(&length) as u16).to_le_bytes());
    write_padding(frame, pad);
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&adler32_slice(frame).to_le_bytes());
}

fn decode_frame(input: &mut BytesMut) -> io::Result<Option<Bytes>> {
    if input.len() < 5 {
        return Ok(None);
    }
    let invalid = |reason| io::Error::new(io::ErrorKind::InvalidData, reason);
    if crc32fast::hash(&input[..2]) as u16 != u16::from_le_bytes([input[2], input[3]]) {
        return Err(invalid("auth_sha1_v4 length checksum mismatch"));
    }
    let length = usize::from(u16::from_be_bytes([input[0], input[1]]));
    if !(7..FRAME_LIMIT).contains(&length) {
        return Err(invalid("auth_sha1_v4 frame length out of bounds"));
    }
    if input.len() < length {
        return Ok(None);
    }
    let frame = input.split_to(length).freeze();
    let end = length - 4;
    if adler32_slice(&frame[..end]).to_le_bytes() != frame[end..] {
        return Err(invalid("auth_sha1_v4 data checksum mismatch"));
    }
    let padding = match frame[4] {
        255 => usize::from(u16::from_be_bytes([frame[5], frame[6]])),
        size => usize::from(size),
    };
    let start = 4 + padding;
    if !(5..=end).contains(&start) {
        return Err(invalid("auth_sha1_v4 padding out of bounds"));
    }
    Ok(Some(frame.slice(start..end)))
}

/// Carries framed TCP payload over the selected SSR cipher.
pub struct AuthSha1V4Stream<IO> {
    io: IO,
    received: BytesMut,
    decoded: Bytes,
    pending: Vec<u8>,
    written: usize,
}

impl<IO> AuthSha1V4Stream<IO> {
    fn new(io: IO) -> Self {
        Self {
            io,
            received: BytesMut::new(),
            decoded: Bytes::new(),
            pending: Vec::new(),
            written: 0,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for AuthSha1V4Stream<IO> {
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
            if let Some(frame) = decode_frame(&mut stream.received)? {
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

impl<IO: AsyncWrite + Unpin> AuthSha1V4Stream<IO> {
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

impl<IO: AsyncWrite + Unpin> AsyncWrite for AuthSha1V4Stream<IO> {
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
        let count = data.len().min(MAX_PAYLOAD);
        encode_frame(&mut stream.pending, &data[..count]);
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
        let mut client = AuthSha1V4Stream::new(left);
        let mut server = AuthSha1V4Stream::new(right);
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
