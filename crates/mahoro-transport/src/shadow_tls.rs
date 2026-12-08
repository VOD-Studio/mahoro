//! ShadowTLS handshakes and application record framing.

mod v2;
mod v3;

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const HEADER_LEN: usize = 5;
const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION: u8 = 23;
const MAX_FRAME_BODY: usize = 16_384;

pub use v2::{V2ClientHandshake, V2Stream, read_client_hello, relay_v2};
pub use v3::{
    V3ClientHandshake, V3Stream, authenticate_client_hello, finalize_client_hello, relay_v3,
};

fn new_mac(password: &[u8]) -> Hmac<Sha1> {
    Hmac::new_from_slice(password).expect("HMAC supports any key length")
}

fn digest_tag<const N: usize>(mac: &Hmac<Sha1>) -> [u8; N] {
    mac.clone().finalize().into_bytes()[..N].try_into().unwrap()
}

fn take_vector<'a>(input: &mut &'a [u8], length_bytes: usize) -> Option<&'a [u8]> {
    let (size, body) = input.split_at_checked(length_bytes)?;
    let length = size.iter().fold(0, |n, byte| (n << 8) | usize::from(*byte));
    let (value, rest) = body.split_at_checked(length)?;
    *input = rest;
    Some(value)
}

#[derive(Default)]
struct RecordWriter {
    buffer: Vec<u8>,
    written: usize,
}

impl RecordWriter {
    fn queue(&mut self, kind: u8, prefix: &[u8], body: &[u8]) {
        debug_assert!(self.buffer.is_empty());
        let length = (prefix.len() + body.len()) as u16;
        self.buffer.extend_from_slice(&[kind, 3, 3]);
        self.buffer.extend_from_slice(&length.to_be_bytes());
        self.buffer.extend_from_slice(prefix);
        self.buffer.extend_from_slice(body);
    }

    fn poll_drain(
        &mut self,
        io: &mut (impl AsyncWrite + Unpin),
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.written < self.buffer.len() {
            let count = ready!(Pin::new(&mut *io).poll_write(cx, &self.buffer[self.written..]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += count;
        }
        self.buffer.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }
}

async fn read_record(src: &mut (impl AsyncRead + Unpin), record: &mut Vec<u8>) -> io::Result<()> {
    record.resize(HEADER_LEN, 0);
    src.read_exact(record).await?;
    let body_len = usize::from(u16::from_be_bytes([record[3], record[4]]));
    record.resize(HEADER_LEN + body_len, 0);
    src.read_exact(&mut record[HEADER_LEN..]).await?;
    Ok(())
}

/// Relay one TLS 1.2 handshake, leaving both streams at the first byte after
/// their Finished flight. The caller drops the upstream and keeps the client stream.
pub async fn relay_v1(
    client: &mut (impl AsyncRead + AsyncWrite + Unpin),
    upstream: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> io::Result<()> {
    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    tokio::try_join!(
        relay_finished(client_read, upstream_write),
        relay_finished(upstream_read, client_write),
    )?;
    Ok(())
}

async fn relay_finished(
    mut src: impl AsyncRead + Unpin,
    mut dst: impl AsyncWrite + Unpin,
) -> io::Result<()> {
    let mut saw_change_cipher_spec = false;
    let mut record = Vec::new();
    loop {
        read_record(&mut src, &mut record).await?;
        dst.write_all(&record).await?;
        dst.flush().await?;
        match record[0] {
            HANDSHAKE if !saw_change_cipher_spec => {}
            CHANGE_CIPHER_SPEC if !saw_change_cipher_spec => saw_change_cipher_spec = true,
            HANDSHAKE | CHANGE_CIPHER_SPEC => return Ok(()),
            kind => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("shadow-tls: unexpected TLS record type: {kind}"),
                ));
            }
        }
    }
}

/// Bounds a TLS client's reads to the peer's Finished flight before handing
/// the raw carrier back to the caller.
pub struct V1ClientStream<IO> {
    io: IO,
    record: HandshakeRecord,
    saw_change_cipher_spec: bool,
    finished: bool,
}

impl<IO> V1ClientStream<IO> {
    pub fn new(io: IO) -> Self {
        Self {
            io,
            record: HandshakeRecord::default(),
            saw_change_cipher_spec: false,
            finished: false,
        }
    }

    pub fn into_inner(self) -> IO {
        self.io
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for V1ClientStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(Ok(()));
        }
        if let Some(kind) = ready!(this.record.poll_read(&mut this.io, cx, output))? {
            this.finished = this.saw_change_cipher_spec;
            this.saw_change_cipher_spec |= kind == CHANGE_CIPHER_SPEC;
        }
        Poll::Ready(Ok(()))
    }
}

/// Supplies at most the remainder of one record to the TLS parser on each read.
#[derive(Default)]
struct HandshakeRecord {
    header: [u8; HEADER_LEN],
    header_read: usize,
    remaining: usize,
}

impl HandshakeRecord {
    fn poll_read(
        &mut self,
        io: &mut (impl AsyncRead + Unpin),
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<Option<u8>>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(None));
        }
        if self.header_read < HEADER_LEN {
            let start = self.header_read;
            let end = (HEADER_LEN - start).min(output.remaining()) + start;
            let mut header = ReadBuf::new(&mut self.header[start..end]);
            ready!(Pin::new(io).poll_read(cx, &mut header))?;
            self.header_read += header.filled().len();
            output.put_slice(header.filled());
            if self.header_read == HEADER_LEN {
                self.remaining = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
            }
        } else {
            let limit = self.remaining.min(output.remaining());
            let mut body = ReadBuf::new(output.initialize_unfilled_to(limit));
            ready!(Pin::new(io).poll_read(cx, &mut body))?;
            let count = body.filled().len();
            self.remaining -= count;
            output.advance(count);
        }
        if self.header_read == HEADER_LEN && self.remaining == 0 {
            self.header_read = 0;
            return Poll::Ready(Ok(Some(self.header[0])));
        }
        Poll::Ready(Ok(None))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for V1ClientStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn v1_client_leaves_pipelined_bytes_on_raw_carrier() {
        let handshake = [
            HANDSHAKE,
            3,
            3,
            0,
            1,
            0x02,
            CHANGE_CIPHER_SPEC,
            3,
            3,
            0,
            1,
            0x01,
            HANDSHAKE,
            3,
            3,
            0,
            2,
            0xaa,
            0xbb,
        ];
        let input = [&handshake[..], b"inner bytes"].concat();
        let mut client = V1ClientStream::new(input.as_slice());
        let mut captured = Vec::new();
        client.read_to_end(&mut captured).await.unwrap();
        assert_eq!(captured, handshake);
        assert_eq!(client.into_inner(), b"inner bytes");
    }
}
