//! Addressed UDP datagrams carried by an authenticated TCP session.

use std::io;

use tokio::io::{self as async_io, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{ConnectTarget, decode_address, encode_address};
use crate::{append_packet, decode_packet};

const UDP_HEADER: &[u8] = &[0, 0, 0];

pub struct DatagramReader<R> {
    reader: R,
    buffer: Vec<u8>,
    max_packet: usize,
}

pub struct DatagramWriter<W> {
    writer: W,
    packet: Vec<u8>,
    frame: Vec<u8>,
}

/// Keeps incoming and outgoing datagrams independent for a UDP association.
pub fn split<IO: AsyncRead + AsyncWrite>(
    stream: IO,
) -> (
    DatagramReader<async_io::ReadHalf<IO>>,
    DatagramWriter<async_io::WriteHalf<IO>>,
) {
    let (reader, writer) = async_io::split(stream);
    (
        DatagramReader {
            reader,
            buffer: Vec::new(),
            max_packet: usize::from(u16::MAX),
        },
        DatagramWriter {
            writer,
            packet: Vec::new(),
            frame: Vec::new(),
        },
    )
}

impl<R: AsyncRead + Unpin> DatagramReader<R> {
    /// Limits the framed packet including the SOCKS address and reserved bytes.
    pub fn with_max_packet_len(mut self, limit: usize) -> Self {
        self.max_packet = limit;
        self
    }

    /// Returns a complete datagram or `None` at the end of the session.
    /// An interrupted wait retains bytes already read from the stream.
    pub async fn receive(&mut self) -> io::Result<Option<(ConnectTarget, Vec<u8>)>> {
        loop {
            if let Some(frame) = decode_packet(&self.buffer)? {
                if frame.packet.len() > self.max_packet {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Mieru UDP packet exceeds the receive limit",
                    ));
                }
                let address = frame
                    .packet
                    .strip_prefix(UDP_HEADER)
                    .ok_or_else(invalid_datagram)?;
                let (target, used) = decode_address(address)?.ok_or_else(invalid_datagram)?;
                let payload = address[used..].to_vec();
                let consumed = self.buffer.len() - frame.remaining.len();
                self.buffer.drain(..consumed);
                return Ok(Some((target, payload)));
            }
            if self.reader.read_buf(&mut self.buffer).await? == 0 {
                return if self.buffer.is_empty() {
                    Ok(None)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "incomplete Mieru UDP datagram",
                    ))
                };
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> DatagramWriter<W> {
    /// Sends the destination for uploads or the source for replies. If a send
    /// is cancelled during writing, close the association before sending again.
    pub async fn send(&mut self, address: &ConnectTarget, payload: &[u8]) -> io::Result<()> {
        self.packet.clear();
        self.packet.extend_from_slice(UDP_HEADER);
        encode_address(&mut self.packet, address)?;
        if payload.len() > usize::from(u16::MAX) - self.packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Mieru UDP datagram exceeds 65535 bytes including its address",
            ));
        }
        self.packet.extend_from_slice(payload);
        self.frame.clear();
        append_packet(&mut self.frame, &self.packet)?;
        self.writer.write_all(&self.frame).await
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.writer.shutdown().await
    }
}

fn invalid_datagram() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Mieru UDP datagram")
}

#[cfg(test)]
mod tests {
    use std::future::ready;

    use super::*;

    #[tokio::test]
    async fn retains_a_partial_datagram_across_a_cancelled_wait() {
        let (mut peer, app) = async_io::duplex(256);
        let (mut reader, _) = split(app);
        let domain = ConnectTarget::Domain {
            name: "localhost".into(),
            port: 5300,
        };
        let ipv6 = ConnectTarget::Socket("[::1]:5301".parse().unwrap());
        let mut frames = Vec::new();
        for (target, payload) in [(&domain, b"payload".as_slice()), (&ipv6, b"")] {
            let mut packet = UDP_HEADER.to_vec();
            encode_address(&mut packet, target).unwrap();
            packet.extend_from_slice(payload);
            append_packet(&mut frames, &packet).unwrap();
        }
        peer.write_all(&frames[..8]).await.unwrap();
        tokio::select! {
            biased;
            _ = reader.receive() => panic!("datagram became ready before its final bytes"),
            _ = ready(()) => {}
        }
        peer.write_all(&frames[8..]).await.unwrap();
        peer.shutdown().await.unwrap();
        assert_eq!(
            reader.receive().await.unwrap(),
            Some((domain, b"payload".to_vec()))
        );
        assert_eq!(reader.receive().await.unwrap(), Some((ipv6, Vec::new())));
        assert_eq!(reader.receive().await.unwrap(), None);
    }
}
