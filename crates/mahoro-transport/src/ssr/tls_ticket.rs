//! Authenticated TLS-shaped records for ShadowsocksR TCP.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes, BytesMut};
use mahoro_crypto::legacy_digest::DigestKind;
use rand::RngExt;
use rand::seq::IndexedRandom;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::shadowsocks::shadowstream::LegacyCipher;

use super::exchange::{self, Reply, ReplyStream, send_all};
use super::tools::append_random;
use super::{master_key, timestamp};

pub const OVERHEAD: u16 = 5;
const HEADER_LEN: usize = OVERHEAD as usize;
const WRITE_BATCH: usize = 16 * 1024;
const APPLICATION: &[u8] = &[0x17, 3, 3];
const FINISHED: &[u8] = &[0x14, 3, 3, 0, 1, 1, 0x16, 3, 3, 0, 32];
const CIPHERS: &[u8] = &[
    0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0x14, 0xcc, 0x13, 0xc0, 0x0a, 0xc0, 0x14,
    0xc0, 0x09, 0xc0, 0x13, 0x00, 0x9c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0x0a,
];
const TRAILING_EXTENSIONS: &[u8] = &[
    // Signature algorithms.
    0x00, 0x0d, 0x00, 0x16, 0x00, 0x14, 0x06, 0x01, 0x06, 0x03, 0x05, 0x01, 0x05, 0x03, 0x04, 0x01,
    0x04, 0x03, 0x03, 0x01, 0x03, 0x03, 0x02, 0x01, 0x02, 0x03,
    // Status request, SCT, Channel ID, EC point formats, supported groups.
    0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00, 0x75, 0x50, 0x00,
    0x00, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00,
    0x18,
];

pub struct TlsTicket {
    mac_key: Vec<u8>,
    hosts: Vec<Vec<u8>>,
    iv_len: usize,
}

impl fmt::Debug for TlsTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsTicket").finish_non_exhaustive()
    }
}

impl TlsTicket {
    pub fn new(server: &str, param: &[u8], cipher: Option<&LegacyCipher>, password: &[u8]) -> Self {
        let mut mac_key = master_key(cipher, password);
        // One client ID per outbound, shared by every connection.
        append_random(&mut mac_key, 32);
        let mut host = if param.is_empty() {
            server.as_bytes()
        } else {
            param
        };
        if host.last().is_some_and(u8::is_ascii_digit) {
            host = b"";
        }
        Self {
            mac_key,
            hosts: host
                .split(|&byte| byte == b',')
                .map(<[u8]>::to_vec)
                .collect(),
            iv_len: cipher.map_or(0, LegacyCipher::iv_len),
        }
    }

    pub async fn connect<IO: AsyncWrite + Unpin>(
        self: &Arc<Self>,
        io: IO,
    ) -> io::Result<TlsTicketStream<IO>> {
        let hello = self.client_hello()?;
        let io = exchange::connect(io, &hello, Reply::TlsTicket(self.clone())).await?;
        Ok(TlsTicketStream {
            io,
            received: BytesMut::new(),
            payload: Bytes::new(),
            outgoing: BytesMut::new(),
            initial_iv: self.iv_len,
        })
    }

    fn tag(&self, data: &[u8]) -> [u8; 10] {
        DigestKind::Sha1.tag(&self.mac_key, data)
    }

    fn client_hello(&self) -> io::Result<Vec<u8>> {
        let mut random = rand::rng();
        let host = self.hosts.choose(&mut random).expect("at least one host");
        let ticket_len = 16 * random.random_range(8..=24);

        let mut extensions = vec![0xff, 0x01, 0, 1, 0, 0, 0];
        append_length(&mut extensions, host.len() + 5)?;
        append_length(&mut extensions, host.len() + 3)?;
        extensions.push(0);
        append_length(&mut extensions, host.len())?;
        extensions.extend_from_slice(host);
        extensions.extend_from_slice(&[0, 0x17, 0, 0, 0, 0x23]);
        append_length(&mut extensions, ticket_len)?;
        append_random(&mut extensions, ticket_len);
        extensions.extend_from_slice(TRAILING_EXTENSIONS);

        let mut hello = vec![3, 3];
        hello.extend_from_slice(&timestamp().to_be_bytes());
        append_random(&mut hello, 18);
        hello.extend_from_slice(&self.tag(&hello[2..]));
        hello.push(32);
        hello.extend_from_slice(&self.mac_key[self.mac_key.len() - 32..]);
        append_length(&mut hello, CIPHERS.len())?;
        hello.extend_from_slice(CIPHERS);
        hello.extend_from_slice(&[1, 0]);
        append_length(&mut hello, extensions.len())?;
        hello.extend_from_slice(&extensions);

        let mut record = vec![0x16, 3, 1];
        append_length(&mut record, hello.len() + 4)?;
        record.extend_from_slice(&[1, 0]);
        append_length(&mut record, hello.len())?;
        record.extend_from_slice(&hello);
        Ok(record)
    }

    pub(super) fn finish(&self, reply: &[u8]) -> io::Result<Bytes> {
        // The peer's reply is authenticated as a single read in the reference.
        if reply.len() < 76 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "tls1.2_ticket_auth too short data",
            ));
        }
        let end = reply.len() - 10;
        if !bool::from(
            self.tag(&reply[11..33]).ct_eq(&reply[33..43])
                & self.tag(&reply[..end]).ct_eq(&reply[end..]),
        ) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tls1.2_ticket_auth hmac verifying failed",
            ));
        }
        let mut finish = Vec::from(FINISHED);
        append_random(&mut finish, 22);
        finish.extend_from_slice(&self.tag(&finish));
        Ok(finish.into())
    }
}

fn append_length(out: &mut Vec<u8>, length: usize) -> io::Result<()> {
    let length = u16::try_from(length).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "ShadowsocksR TLS ClientHello is too long",
        )
    })?;
    out.extend_from_slice(&length.to_be_bytes());
    Ok(())
}

fn pack_data(out: &mut BytesMut, payload: &[u8]) {
    out.extend_from_slice(APPLICATION);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

pub struct TlsTicketStream<IO> {
    io: ReplyStream<IO>,
    received: BytesMut,
    payload: Bytes,
    outgoing: BytesMut,
    initial_iv: usize,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsTicketStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let stream = self.get_mut();
        let mut buffer = [0; 4096];
        while stream.payload.is_empty() {
            if let Some(header) = stream.received.first_chunk::<HEADER_LEN>() {
                if !header.starts_with(APPLICATION) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "tls1.2_ticket_auth incorrect magic number",
                    )));
                }
                let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
                if stream.received.len() >= HEADER_LEN + length {
                    stream.received.advance(HEADER_LEN);
                    stream.payload = stream.received.split_to(length).freeze();
                    continue;
                }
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
        let count = output.remaining().min(stream.payload.len());
        output.put_slice(&stream.payload[..count]);
        stream.payload.advance(count);
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsTicketStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        let mut io = Pin::new(&mut stream.io);
        ready!(send_all(io.as_mut(), cx, &mut stream.outgoing))?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = input.len().min(WRITE_BATCH);
        let iv_bytes = count.min(stream.initial_iv);
        if iv_bytes != 0 {
            // Go's legacy cipher writes the IV separately, even for origin.
            pack_data(&mut stream.outgoing, &input[..iv_bytes]);
            stream.initial_iv -= iv_bytes;
        }
        let mut payload = &input[iv_bytes..count];
        if !io.awaiting_reply() {
            let mut random = rand::rng();
            while payload.len() > 2048 {
                let length = payload.len().min(random.random_range(100..4196));
                let (frame, tail) = payload.split_at(length);
                pack_data(&mut stream.outgoing, frame);
                payload = tail;
            }
        }
        if !payload.is_empty() {
            pack_data(&mut stream.outgoing, payload);
        }
        if let Poll::Ready(result) = send_all(io, cx, &mut stream.outgoing) {
            result?;
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        let mut io = Pin::new(&mut stream.io);
        ready!(send_all(io.as_mut(), cx, &mut stream.outgoing))?;
        io.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        let mut io = Pin::new(&mut stream.io);
        ready!(send_all(io.as_mut(), cx, &mut stream.outgoing))?;
        io.poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_reply_must_authenticate_both_its_random_and_the_full_flight() {
        let auth = TlsTicket::new("localhost", b"", None, b"fixture");
        let mut reply = [0; 96];
        let tag = auth.tag(&reply[11..33]);
        reply[33..43].copy_from_slice(&tag);
        let (body, flight_tag) = reply.split_at_mut(86);
        flight_tag.copy_from_slice(&auth.tag(body));
        assert_eq!(auth.finish(&reply).unwrap().len(), 43);
        reply[95] ^= 1;
        assert!(auth.finish(&reply).is_err());
        reply[33] ^= 1;
        let (body, flight_tag) = reply.split_at_mut(86);
        flight_tag.copy_from_slice(&auth.tag(body));
        assert!(auth.finish(&reply).is_err());
    }
}
