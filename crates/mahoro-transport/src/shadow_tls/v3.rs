use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use hmac::{Hmac, Mac};
use rand::RngExt;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::io::{self as tokio_io, AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::{
    ALERT, APPLICATION, HANDSHAKE, HEADER_LEN, MAX_FRAME_BODY, RecordWriter, digest_tag, new_mac,
    read_record, take_vector,
};

const TAG_LEN: usize = 4;
const TAGGED_HEADER: usize = HEADER_LEN + TAG_LEN;
const HELLO_RANDOM_OFFSET: usize = HEADER_LEN + 4 + 2;
const RANDOM_LEN: usize = 32;
const SESSION_LEN: usize = 32;
const SESSION_LEN_OFFSET: usize = HELLO_RANDOM_OFFSET + RANDOM_LEN;

/// Authenticates the already serialized handshake message before it is included in TLS's transcript.
pub fn finalize_client_hello(hello: &mut [u8], password: &[u8]) -> io::Result<()> {
    let length_at = SESSION_LEN_OFFSET - HEADER_LEN;
    let session_end = length_at + 1 + SESSION_LEN;
    if hello.len() < session_end || usize::from(hello[length_at]) != SESSION_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid ShadowTLS v3 ClientHello session ID",
        ));
    }
    let tag_at = session_end - TAG_LEN;
    hello[tag_at..session_end].fill(0);
    let tag = digest_tag::<TAG_LEN>(&new_mac(password).chain_update(&*hello));
    hello[tag_at..session_end].copy_from_slice(&tag);
    Ok(())
}

/// Finds the configured user whose password authenticates the ClientHello session ID.
pub fn authenticate_client_hello<'a, User>(
    record: &[u8],
    users: impl IntoIterator<Item = (User, &'a str)>,
) -> Option<User> {
    let id_end = SESSION_LEN_OFFSET + 1 + SESSION_LEN;
    if record.len() < id_end
        || record[0] != HANDSHAKE
        || record[HEADER_LEN] != 1
        || usize::from(record[SESSION_LEN_OFFSET]) != SESSION_LEN
    {
        return None;
    }
    let tag_start = id_end - TAG_LEN;
    users.into_iter().find_map(|(user, password)| {
        let mut mac = new_mac(password.as_bytes());
        mac.update(&record[HEADER_LEN..tag_start]);
        mac.update(&[0; TAG_LEN]);
        mac.update(&record[id_end..]);
        mac.verify_truncated_left(&record[tag_start..id_end])
            .ok()
            .map(|()| user)
    })
}

fn server_random(record: &[u8]) -> Option<[u8; RANDOM_LEN]> {
    if record.first() != Some(&HANDSHAKE) || record.get(HEADER_LEN) != Some(&2) {
        return None;
    }
    record
        .get(HELLO_RANDOM_OFFSET..SESSION_LEN_OFFSET)?
        .try_into()
        .ok()
}

fn selects_tls13(record: &[u8]) -> Option<bool> {
    let mut body = record.get(SESSION_LEN_OFFSET..)?;
    take_vector(&mut body, 1)?; // Session ID.
    body = body.get(3..)?; // Cipher suite and compression method.
    let mut extensions = take_vector(&mut body, 2)?;
    while let Some((&kind, rest)) = extensions.split_first_chunk::<2>() {
        extensions = rest;
        let value = take_vector(&mut extensions, 2)?;
        if kind == [0, 43] {
            return Some(value == [3, 4]);
        }
    }
    Some(false)
}

fn seeded_mac(password: &[u8], random: &[u8], purpose: &[u8]) -> Hmac<Sha1> {
    new_mac(password).chain_update(random).chain_update(purpose)
}

fn xor_key(password: &[u8], random: &[u8; RANDOM_LEN]) -> [u8; RANDOM_LEN] {
    Sha256::new()
        .chain_update(password)
        .chain_update(random)
        .finalize()
        .into()
}

fn xor_payload(body: &mut [u8], key: &[u8; RANDOM_LEN]) {
    for (byte, mask) in body.iter_mut().zip(key.iter().cycle()) {
        *byte ^= mask;
    }
}

/// Decodes authenticated server handshake records for the TLS client.
pub struct V3ClientHandshake<IO> {
    io: IO,
    password: Vec<u8>,
    reader: RecordReader,
    delivered: usize,
    random: Option<[u8; RANDOM_LEN]>,
    key: [u8; RANDOM_LEN],
    handshake_mac: Option<Hmac<Sha1>>,
    authorized: bool,
}

impl<IO> V3ClientHandshake<IO> {
    pub fn new(io: IO, password: &[u8]) -> Self {
        Self {
            io,
            password: password.to_vec(),
            reader: RecordReader::default(),
            delivered: 0,
            random: None,
            key: [0; RANDOM_LEN],
            handshake_mac: None,
            authorized: false,
        }
    }

    pub fn into_stream(self) -> io::Result<V3Stream<IO>> {
        let random = self.random.filter(|_| self.authorized).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "ShadowTLS v3 server authentication failed",
            )
        })?;
        let incoming = seeded_mac(&self.password, &random, b"S");
        let outgoing = seeded_mac(&self.password, &random, b"C");
        let mut stream = V3Stream::new(self.io, Vec::new(), incoming, outgoing);
        stream.handshake_ignore = self.handshake_mac;
        Ok(stream)
    }

    fn decode_handshake_record(&mut self) -> io::Result<()> {
        let buffer = &mut self.reader.buffer;
        match buffer[0] {
            HANDSHAKE if self.random.is_none() => {
                if let Some(random) = server_random(buffer) {
                    self.handshake_mac = Some(seeded_mac(&self.password, &random, b""));
                    self.random = Some(random);
                    self.key = xor_key(&self.password, &random);
                    self.authorized = selects_tls13(buffer) != Some(true);
                }
            }
            APPLICATION => {
                self.authorized = false;
                if let Some(mac) = &mut self.handshake_mac
                    && buffer.len() > TAGGED_HEADER
                {
                    let (header, body) = buffer.split_at_mut(TAGGED_HEADER);
                    mac.update(&*body);
                    if mac
                        .clone()
                        .verify_truncated_left(&header[HEADER_LEN..])
                        .is_err()
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ShadowTLS v3 handshake MAC mismatch",
                        ));
                    }
                    xor_payload(body, &self.key);
                    header[3..HEADER_LEN].copy_from_slice(&(body.len() as u16).to_be_bytes());
                    buffer.copy_within(TAGGED_HEADER.., HEADER_LEN);
                    buffer.truncate(buffer.len() - TAG_LEN);
                    self.authorized = true;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for V3ClientHandshake<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.delivered == 0 {
            ready!(this.reader.poll_record(&mut this.io, cx))?;
            this.decode_handshake_record()?;
        }
        let buffer = &this.reader.buffer;
        let start = this.delivered;
        let end = (buffer.len() - start).min(output.remaining()) + start;
        output.put_slice(&buffer[start..end]);
        this.delivered = if end == buffer.len() { 0 } else { end };
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for V3ClientHandshake<IO> {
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

/// Runs the accepted v3 handshake. An unauthenticated connection continues as
/// ordinary TLS, as does an authenticated connection whose upstream cannot provide
/// the required ServerHello. An authenticated handoff returns the inner stream.
pub async fn relay_v3<IO: AsyncRead + AsyncWrite + Unpin>(
    mut client: IO,
    mut upstream: impl AsyncRead + AsyncWrite + Unpin,
    mut hello: Vec<u8>,
    password: Option<&str>,
    strict: bool,
    listener_shutdown: Option<watch::Receiver<()>>,
) -> io::Result<Option<V3Stream<IO>>> {
    let Some(password) = password else {
        relay_fallback(&mut client, &mut upstream, &hello, listener_shutdown).await?;
        return Ok(None);
    };
    upstream.write_all(&hello).await?;
    read_record(&mut upstream, &mut hello).await?;
    client.write_all(&hello).await?;
    let Some(random) =
        server_random(&hello).filter(|_| !strict || selects_tls13(&hello) == Some(true))
    else {
        relay_fallback(&mut client, &mut upstream, &[], listener_shutdown).await?;
        return Ok(None);
    };

    let password = password.as_bytes();
    let (initial, incoming) =
        relay_authenticated(&mut client, &mut upstream, hello, password, random).await?;
    let outgoing = seeded_mac(password, &random, b"S");
    Ok(Some(V3Stream::new(client, initial, incoming, outgoing)))
}

async fn relay_fallback(
    client: &mut (impl AsyncRead + AsyncWrite + Unpin),
    upstream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    prefix: &[u8],
    listener_shutdown: Option<watch::Receiver<()>>,
) -> io::Result<()> {
    let forwarding = async {
        upstream.write_all(prefix).await?;
        tokio_io::copy_bidirectional(client, upstream).await?;
        Ok(())
    };
    if let Some(mut shutdown) = listener_shutdown {
        tokio::select! {
            biased;
            _ = shutdown.changed() => Ok(()),
            result = forwarding => result,
        }
    } else {
        forwarding.await
    }
}

async fn relay_authenticated(
    client: &mut (impl AsyncRead + AsyncWrite + Unpin),
    upstream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    mut frame: Vec<u8>,
    password: &[u8],
    random: [u8; RANDOM_LEN],
) -> io::Result<(Vec<u8>, Hmac<Sha1>)> {
    let (mut from_client, mut to_client) = tokio_io::split(client);
    let (mut from_upstream, mut to_upstream) = tokio_io::split(upstream);
    let done = CancellationToken::new();

    let client_to_upstream = async {
        let verify_seed = seeded_mac(password, &random, b"C");
        loop {
            read_record(&mut from_client, &mut frame).await?;
            if frame.len() > TAGGED_HEADER && frame[0] == APPLICATION {
                let body = &frame[TAGGED_HEADER..];
                let tag = &frame[HEADER_LEN..TAGGED_HEADER];
                let mut verify = verify_seed.clone().chain_update(body);
                if verify.clone().verify_truncated_left(tag).is_ok() {
                    verify.update(tag);
                    done.cancel();
                    return Ok((body.to_vec(), verify));
                }
            }
            to_upstream.write_all(&frame).await?;
        }
    };

    let upstream_to_client = async {
        let key = xor_key(password, &random);
        let mut mac = seeded_mac(password, &random, b"");
        let mut record = Vec::new();
        loop {
            tokio::select! {
                biased;
                _ = done.cancelled() => return Ok::<(), io::Error>(()),
                result = read_record(&mut from_upstream, &mut record) => result?,
            }
            if record[0] != APPLICATION {
                to_client.write_all(&record).await?;
                continue;
            }
            let (header, body) = record.split_at_mut(HEADER_LEN);
            let length = u16::try_from(body.len() + TAG_LEN).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversized ShadowTLS server record",
                )
            })?;
            xor_payload(body, &key);
            mac.update(&*body);
            let tag = digest_tag::<TAG_LEN>(&mac);
            header[3..].copy_from_slice(&length.to_be_bytes());
            to_client.write_all(header).await?;
            to_client.write_all(&tag).await?;
            to_client.write_all(body).await?;
        }
    };
    let (handoff, ()) = tokio::try_join!(biased; client_to_upstream, upstream_to_client)?;
    Ok(handoff)
}

#[derive(Default)]
struct RecordReader {
    buffer: Vec<u8>,
    filled: usize,
}

impl RecordReader {
    fn poll_record(
        &mut self,
        io: &mut (impl AsyncRead + Unpin),
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.filled == 0 {
            self.buffer.resize(HEADER_LEN, 0);
        }
        while self.filled < self.buffer.len() {
            let mut input = ReadBuf::new(&mut self.buffer[self.filled..]);
            ready!(Pin::new(&mut *io).poll_read(cx, &mut input))?;
            let count = input.filled().len();
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.filled += count;
            if self.filled == HEADER_LEN {
                let length = usize::from(u16::from_be_bytes([self.buffer[3], self.buffer[4]]));
                self.buffer.resize(HEADER_LEN + length, 0);
            }
        }
        self.filled = 0;
        Poll::Ready(Ok(()))
    }
}

/// Authenticated ShadowTLS v3 application records after the handshake.
pub struct V3Stream<IO> {
    io: IO,
    initial: Bytes,
    reader: RecordReader,
    payload_read: usize,
    writer: RecordWriter,
    incoming: Hmac<Sha1>,
    outgoing: Hmac<Sha1>,
    handshake_ignore: Option<Hmac<Sha1>>,
    read_error: Option<io::Error>,
    alert_queued: bool,
    read_closed: bool,
}

impl<IO> V3Stream<IO> {
    fn new(io: IO, initial: Vec<u8>, incoming: Hmac<Sha1>, outgoing: Hmac<Sha1>) -> Self {
        Self {
            io,
            initial: Bytes::from(initial),
            reader: RecordReader::default(),
            payload_read: 0,
            writer: RecordWriter::default(),
            incoming,
            outgoing,
            handshake_ignore: None,
            read_error: None,
            alert_queued: false,
            read_closed: false,
        }
    }

    fn authenticate_record(&mut self) -> io::Result<()> {
        let record = &self.reader.buffer;
        let [APPLICATION, 3, 3, ..] = record[..HEADER_LEN] else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected ShadowTLS v3 record",
            ));
        };
        let body = record.get(TAGGED_HEADER..).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "short ShadowTLS v3 application record",
            )
        })?;
        let tag = &record[HEADER_LEN..TAGGED_HEADER];
        if let Some(handshake) = &mut self.handshake_ignore {
            handshake.update(body);
            if handshake.clone().verify_truncated_left(tag).is_ok() {
                return Ok(());
            }
            self.handshake_ignore = None;
        }
        self.incoming.update(body);
        if self.incoming.clone().verify_truncated_left(tag).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ShadowTLS v3 application MAC mismatch",
            ));
        }
        self.incoming.update(tag);
        if !body.is_empty() {
            self.payload_read = TAGGED_HEADER;
        }
        Ok(())
    }
}

impl<IO: AsyncWrite + Unpin> V3Stream<IO> {
    fn poll_report_error(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.alert_queued && ready!(self.writer.poll_drain(&mut self.io, cx)).is_ok() {
            let mut payload = [0; 26];
            rand::rng().fill(&mut payload);
            self.writer.queue(ALERT, &[], &payload);
            self.alert_queued = true;
        }
        if self.alert_queued {
            let _ = ready!(self.writer.poll_drain(&mut self.io, cx));
        }
        self.read_closed = true;
        Poll::Ready(Err(self.read_error.take().expect("pending read error")))
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for V3Stream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 || this.read_closed {
            return Poll::Ready(Ok(()));
        }
        if this.read_error.is_some() {
            return this.poll_report_error(cx);
        }
        if let Poll::Ready(result) = this.writer.poll_drain(&mut this.io, cx) {
            result?;
        }
        if !this.initial.is_empty() {
            let count = this.initial.len().min(output.remaining());
            output.put_slice(&this.initial.split_to(count));
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.payload_read != 0 {
                let start = this.payload_read;
                let end = (this.reader.buffer.len() - start).min(output.remaining()) + start;
                output.put_slice(&this.reader.buffer[start..end]);
                this.payload_read = if end == this.reader.buffer.len() {
                    0
                } else {
                    end
                };
                return Poll::Ready(Ok(()));
            }

            let read = ready!(this.reader.poll_record(&mut this.io, cx));
            if read.is_ok() && this.reader.buffer[0] == ALERT {
                this.read_closed = true;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "ShadowTLS v3 remote alert",
                )));
            }
            if let Err(error) = read.and_then(|()| this.authenticate_record()) {
                if error.kind() == io::ErrorKind::TimedOut {
                    return Poll::Ready(Err(error));
                }
                this.read_error = Some(error);
                return this.poll_report_error(cx);
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for V3Stream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.read_closed || this.read_error.is_some() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(this.writer.poll_drain(&mut this.io, cx))?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = input.len().min(MAX_FRAME_BODY);
        this.outgoing.update(&input[..count]);
        let tag = digest_tag::<TAG_LEN>(&this.outgoing);
        this.outgoing.update(&tag);
        this.writer.queue(APPLICATION, &tag, &input[..count]);
        if let Poll::Ready(result) = this.writer.poll_drain(&mut this.io, cx) {
            result?;
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.writer.poll_drain(&mut this.io, cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.writer.poll_drain(&mut this.io, cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{Future, poll_fn};
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn v3_preserves_partial_authenticated_record_when_read_is_cancelled() {
        let (client, mut peer) = tokio_io::duplex(128);
        let incoming = seeded_mac(b"password", &[0; RANDOM_LEN], b"C");
        let mut stream = V3Stream::new(client, Vec::new(), incoming.clone(), new_mac(b"password"));
        let payload = b"authenticated data";
        let tag = digest_tag::<TAG_LEN>(&incoming.chain_update(payload));
        let mut record = RecordWriter::default();
        record.queue(APPLICATION, &tag, payload);
        let mut output = [0; 64];

        let mut sent = 0;
        for end in [3, TAGGED_HEADER + 2] {
            peer.write_all(&record.buffer[sent..end]).await.unwrap();
            sent = end;
            let mut read = std::pin::pin!(stream.read(&mut output));
            poll_fn(|cx| {
                assert!(read.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        peer.write_all(&record.buffer[sent..]).await.unwrap();
        let count = stream.read(&mut output).await.unwrap();
        assert_eq!(&output[..count], payload);
    }
}
