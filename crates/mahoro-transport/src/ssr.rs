//! ShadowsocksR authentication and stream framing.

mod aes;
mod chain;
mod exchange;
pub mod http_obfs;
pub mod random_head;
pub mod tls_ticket;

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
use self::chain::AuthChain;

const MAX_PAYLOAD: usize = 8100;
const FRAME_LIMIT: usize = 8192;
const WRITE_BATCH: usize = 32 * 1024;

pub enum AuthProtocol {
    Sha1V4,
    Aes128Md5,
    Aes128Sha1,
    ChainA,
    ChainB,
}

/// Authentication and connection identifiers shared by one SSR outbound.
pub struct SsrAuth {
    key: Vec<u8>,
    auth: Authentication,
    identifiers: Mutex<ConnectionIds>,
}

enum Authentication {
    Sha1V4,
    Aes128(Arc<AuthAes128>),
    Chain(Arc<AuthChain>),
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
        Self::with_obfs_overhead(protocol, cipher, password, param, 0)
    }

    pub fn with_obfs_overhead(
        protocol: AuthProtocol,
        cipher: Option<&LegacyCipher>,
        password: &[u8],
        param: &[u8],
        obfs_overhead: u16,
    ) -> Self {
        let key = master_key(cipher, password);
        let auth = match protocol {
            AuthProtocol::Sha1V4 => Authentication::Sha1V4,
            AuthProtocol::Aes128Md5 => Authentication::Aes128(Arc::new(AuthAes128::new(
                DigestKind::Md5,
                &key,
                param,
                obfs_overhead,
            ))),
            AuthProtocol::Aes128Sha1 => Authentication::Aes128(Arc::new(AuthAes128::new(
                DigestKind::Sha1,
                &key,
                param,
                obfs_overhead,
            ))),
            AuthProtocol::ChainA | AuthProtocol::ChainB => {
                Authentication::Chain(Arc::new(AuthChain::new(
                    matches!(protocol, AuthProtocol::ChainB),
                    &key,
                    param,
                    obfs_overhead,
                )))
            }
        };
        Self {
            key,
            auth,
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
        let iv = io.prepare_write_iv();
        let mut key = Vec::with_capacity(iv.len() + self.key.len());
        key.extend_from_slice(iv);
        key.extend_from_slice(&self.key);
        self.connect(io, target, &key).await
    }

    /// Starts a framed stream without an outer cipher.
    pub async fn connect_plain<IO: AsyncWrite + Unpin>(
        &self,
        io: IO,
        target: &SocksAddr,
    ) -> io::Result<SsrStream<IO>> {
        self.connect(io, target, &self.key).await
    }

    async fn connect<IO: AsyncWrite + Unpin>(
        &self,
        mut io: IO,
        target: &SocksAddr,
        key: &[u8],
    ) -> io::Result<SsrStream<IO>> {
        let target = target.to_bytes()?;
        let metadata = self.next_metadata();
        let (header, auth, write_seq) = match &self.auth {
            Authentication::Sha1V4 => (
                self.sha1_header(metadata, &target, key),
                StreamAuth::Sha1V4,
                1,
            ),
            Authentication::Aes128(auth) => (
                auth.header(metadata, &target, key),
                StreamAuth::Aes128(auth.clone()),
                1,
            ),
            Authentication::Chain(auth) => {
                let (header, stream) = auth.start(metadata, &target, key);
                (header, StreamAuth::Chain(Box::new(stream)), 2)
            }
        };
        io.write_all(&header).await?;
        io.flush().await?;
        Ok(SsrStream::new(io, auth, write_seq))
    }

    pub fn has_udp_auth(&self) -> bool {
        !matches!(self.auth, Authentication::Sha1V4)
    }

    pub fn encode_udp(&self, packet: &mut Vec<u8>) {
        match &self.auth {
            Authentication::Sha1V4 => {}
            Authentication::Aes128(auth) => {
                packet.extend_from_slice(&auth.user_id);
                packet.extend_from_slice(&auth.digest.tag::<4>(&auth.user_key, packet));
            }
            Authentication::Chain(auth) => auth.encode_packet(&self.key, packet),
        }
    }

    pub fn decode_udp<'a>(&self, packet: &'a mut [u8]) -> io::Result<&'a [u8]> {
        let auth = match &self.auth {
            Authentication::Sha1V4 => return Ok(packet),
            Authentication::Aes128(auth) => auth,
            Authentication::Chain(auth) => return auth.decode_packet(&self.key, packet),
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

    fn sha1_header(&self, metadata: [u8; 16], target: &[u8], key: &[u8]) -> Vec<u8> {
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
        frame.extend_from_slice(target);
        frame.extend_from_slice(&DigestKind::Sha1.tag::<10>(key, &frame));
        frame
    }

    fn next_metadata(&self) -> [u8; 16] {
        let mut metadata = [0; 16];
        metadata[..4].copy_from_slice(&timestamp().to_le_bytes());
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

fn master_key(cipher: Option<&LegacyCipher>, password: &[u8]) -> Vec<u8> {
    match cipher {
        Some(cipher) => cipher.key().to_vec(),
        None => evp_bytes_to_key_md5(password, 16),
    }
}

fn timestamp() -> u32 {
    match mahoro_common::ntp::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs() as u32,
        Err(error) => 0u32.wrapping_sub(error.duration().as_secs() as u32),
    }
}

fn append_random(out: &mut Vec<u8>, count: usize) {
    let start = out.len();
    out.resize(start + count, 0);
    rand::rng().fill(&mut out[start..]);
}

fn user_param(param: &[u8]) -> Option<([u8; 4], &[u8])> {
    let mut fields = param.splitn(3, |&byte| byte == b':');
    let id = fields.next()?;
    if !id.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let id = std::str::from_utf8(id).ok()?.parse::<u32>().ok()?;
    Some((id.to_le_bytes(), fields.next()?))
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
    append_random(frame, pad);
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
        Some(auth) => (auth.padding_length(payload.len(), write_len), true),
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
    auth: StreamAuth,
    read_seq: u32,
    write_seq: u32,
    received: BytesMut,
    decoded: Bytes,
    pending: Vec<u8>,
    written: usize,
}

enum StreamAuth {
    Sha1V4,
    Aes128(Arc<AuthAes128>),
    Chain(Box<chain::Stream>),
}

impl<IO> SsrStream<IO> {
    fn new(io: IO, auth: StreamAuth, write_seq: u32) -> Self {
        Self {
            io,
            auth,
            read_seq: 1,
            write_seq,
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
            let frame = match &mut stream.auth {
                StreamAuth::Sha1V4 => decode_frame(&mut stream.received, None, stream.read_seq),
                StreamAuth::Aes128(auth) => {
                    decode_frame(&mut stream.received, Some(auth), stream.read_seq)
                }
                StreamAuth::Chain(auth) => auth.decode(&mut stream.received, stream.read_seq),
            }?;
            if let Some(frame) = frame {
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
        let max_payload = if matches!(stream.auth, StreamAuth::Chain(_)) {
            chain::MAX_PAYLOAD
        } else {
            MAX_PAYLOAD
        };
        for chunk in data[..count].chunks(max_payload) {
            match &mut stream.auth {
                StreamAuth::Sha1V4 => {
                    encode_frame(
                        &mut stream.pending,
                        chunk,
                        data.len(),
                        None,
                        stream.write_seq,
                    );
                }
                StreamAuth::Aes128(auth) => encode_frame(
                    &mut stream.pending,
                    chunk,
                    data.len(),
                    Some(auth),
                    stream.write_seq,
                ),
                StreamAuth::Chain(auth) => {
                    auth.encode(&mut stream.pending, chunk, stream.write_seq)
                }
            }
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
        let mut client = SsrStream::new(left, StreamAuth::Sha1V4, 1);
        let mut server = SsrStream::new(right, StreamAuth::Sha1V4, 1);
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
