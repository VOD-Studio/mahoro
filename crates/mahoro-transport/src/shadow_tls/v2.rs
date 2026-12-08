use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;
use tokio::io::{self as tokio_io, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use super::{HANDSHAKE, HEADER_LEN, read_record};

const APPLICATION: u8 = 23;
const MAX_FRAME_BODY: usize = 16_384;
const TAG_LEN: usize = 8;
const FALLBACK_RECORDS: usize = 3;

fn digest_tag(mac: &Hmac<Sha1>) -> [u8; TAG_LEN] {
    mac.clone().finalize().into_bytes()[..TAG_LEN]
        .try_into()
        .unwrap()
}

struct Transcript {
    mac: Hmac<Sha1>,
    latest: Option<[u8; TAG_LEN]>,
    previous: Option<[u8; TAG_LEN]>,
}

impl Transcript {
    fn new(password: &[u8]) -> Self {
        Self {
            mac: Hmac::new_from_slice(password).expect("HMAC supports any key length"),
            latest: None,
            previous: None,
        }
    }

    fn written(&mut self, data: &[u8]) {
        self.mac.update(data);
        self.previous = self.latest.replace(digest_tag(&self.mac));
    }

    fn accepts(&self, data: &[u8]) -> bool {
        let Some(tag) = data.get(..TAG_LEN) else {
            return false;
        };
        let latest = self.latest.is_some_and(|latest| latest.ct_eq(tag).into());
        let previous = self
            .previous
            .is_some_and(|previous| previous.ct_eq(tag).into());
        latest | previous
    }
}

/// Reads the first record with any SNI that can select a handshake destination.
pub async fn read_client_hello<'a>(
    client: &mut (impl AsyncRead + Unpin),
    record: &'a mut Vec<u8>,
) -> io::Result<Option<&'a str>> {
    read_record(client, record).await?;
    Ok(server_name(record))
}

fn server_name(record: &[u8]) -> Option<&str> {
    if record.first() != Some(&HANDSHAKE) || record.get(HEADER_LEN) != Some(&1) {
        return None;
    }
    let mut handshake = record.get(HEADER_LEN + 1..)?;
    let mut fields = take_vector(&mut handshake, 3)?.get(34..)?;
    take_vector(&mut fields, 1)?; // Session ID.
    take_vector(&mut fields, 2)?; // Cipher suites.
    take_vector(&mut fields, 1)?; // Compression methods.
    let mut extensions = take_vector(&mut fields, 2)?;
    while let Some((&kind, rest)) = extensions.split_first_chunk::<2>() {
        extensions = rest;
        let mut extension = take_vector(&mut extensions, 2)?;
        if kind != [0, 0] {
            continue;
        }
        let mut names = take_vector(&mut extension, 2)?;
        while let Some((&kind, rest)) = names.split_first() {
            names = rest;
            let name = take_vector(&mut names, 2)?;
            if kind == 0 && !name.is_empty() {
                return std::str::from_utf8(name).ok();
            }
        }
        return None;
    }
    None
}

fn take_vector<'a>(input: &mut &'a [u8], length_bytes: usize) -> Option<&'a [u8]> {
    let (size, body) = input.split_at_checked(length_bytes)?;
    let length = size.iter().fold(0, |n, byte| (n << 8) | usize::from(*byte));
    let (value, rest) = body.split_at_checked(length)?;
    *input = rest;
    Some(value)
}

/// Relays the handshake until an authenticated request or transparent fallback.
/// Returns the first inner bytes after an authenticated handoff.
pub async fn relay_v2(
    client: &mut (impl AsyncRead + AsyncWrite + Unpin),
    upstream: impl AsyncRead + AsyncWrite + Unpin,
    mut record: Vec<u8>,
    password: &[u8],
) -> io::Result<Option<Vec<u8>>> {
    let (mut client_read, mut client_write) = tokio_io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio_io::split(upstream);
    let transcript = Mutex::new(Transcript::new(password));
    let stop = CancellationToken::new();
    let fallback = CancellationToken::new();

    let client_to_upstream = async {
        upstream_write.write_all(&record).await?;
        let mut missed = 0;
        loop {
            read_record(&mut client_read, &mut record).await?;
            if record[0] == APPLICATION {
                let body = &record[HEADER_LEN..];
                let state = transcript.lock().await;
                if state.accepts(body) {
                    stop.cancel();
                    return Ok(Some(body[TAG_LEN..].to_vec()));
                }
                missed += 1;
            }
            upstream_write.write_all(&record).await?;
            if missed == FALLBACK_RECORDS {
                fallback.cancel();
                tokio_io::copy(&mut client_read, &mut upstream_write).await?;
                // Closing the write side of mihomo's named-listener pipe closes
                // the entire upstream. End the return relay before dropping it.
                stop.cancel();
                return Ok(None);
            }
        }
    };

    let upstream_to_client = async {
        let sent = async {
            let mut buffer = vec![0; 32 * 1024];
            loop {
                let size = tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    result = upstream_read.read(&mut buffer) => result?,
                };
                if size == 0 {
                    break;
                }
                let mut state = transcript.lock().await;
                if stop.is_cancelled() {
                    break;
                }
                client_write.write_all(&buffer[..size]).await?;
                if !fallback.is_cancelled() {
                    state.written(&buffer[..size]);
                }
            }
            Ok::<(), io::Error>(())
        }
        .await;
        tokio::select! {
            _ = stop.cancelled() => {}
            _ = fallback.cancelled() => {}
        }
        if fallback.is_cancelled() {
            client_write.shutdown().await?;
            sent?;
        }
        Ok::<(), io::Error>(())
    };

    let (initial, ()) = tokio::try_join!(client_to_upstream, upstream_to_client)?;
    Ok(initial)
}

/// ShadowTLS v2 data records after the handshake.
pub struct V2Stream<IO> {
    io: IO,
    initial: Bytes,
    header: [u8; HEADER_LEN],
    header_read: usize,
    remaining: usize,
    pending_write: Vec<u8>,
    written: usize,
}

impl<IO> V2Stream<IO> {
    pub fn new(io: IO, initial: Vec<u8>) -> Self {
        Self {
            io,
            initial: Bytes::from(initial),
            header: [0; HEADER_LEN],
            header_read: 0,
            remaining: 0,
            pending_write: Vec::new(),
            written: 0,
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for V2Stream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Poll::Ready(result) = this.poll_pending_write(cx) {
            result?;
        }
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !this.initial.is_empty() {
            let count = this.initial.len().min(output.remaining());
            output.put_slice(&this.initial.split_to(count));
            return Poll::Ready(Ok(()));
        }
        while this.remaining == 0 {
            while this.header_read < HEADER_LEN {
                let mut header = ReadBuf::new(&mut this.header[this.header_read..]);
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut header))?;
                if header.filled().is_empty() {
                    if this.header_read == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.header_read += header.filled().len();
            }
            this.header_read = 0;
            if this.header[0] != APPLICATION {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("shadow-tls: unexpected TLS record type: {}", this.header[0]),
                )));
            }
            this.remaining = usize::from(u16::from_be_bytes([this.header[3], this.header[4]]));
        }
        let limit = this.remaining.min(output.remaining());
        let mut body = ReadBuf::new(output.initialize_unfilled_to(limit));
        ready!(Pin::new(&mut this.io).poll_read(cx, &mut body))?;
        let count = body.filled().len();
        if count == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        this.remaining -= count;
        output.advance(count);
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> V2Stream<IO> {
    fn poll_pending_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.pending_write.len() {
            let count =
                ready!(Pin::new(&mut self.io).poll_write(cx, &self.pending_write[self.written..]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += count;
        }
        self.pending_write.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for V2Stream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_pending_write(cx))?;
        let count = input.len().min(MAX_FRAME_BODY);
        this.pending_write.extend_from_slice(&[APPLICATION, 3, 3]);
        this.pending_write
            .extend_from_slice(&(count as u16).to_be_bytes());
        this.pending_write.extend_from_slice(&input[..count]);
        if let Poll::Ready(result) = this.poll_pending_write(cx) {
            result?;
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_pending_write(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_pending_write(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}
