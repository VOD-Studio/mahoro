//! Sudoku's address-length and payload-length framing for UDP over TCP.

use std::io;
use std::net::{SocketAddr, SocketAddrV4};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use super::session::{decode_address, encode_address};
use crate::packet_stream::{PacketFrame, PacketReader};
use crate::socks5::SocksAddr;

const HEADER_LEN: usize = 4;
const MAX_SOCKS_ADDRESS: usize = 1 + 1 + 255 + 2;

fn encode_datagram(address: &SocksAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
    let payload_len = u16::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("payload too large: {}", payload.len()),
        )
    })?;
    let mut frame = Vec::with_capacity(HEADER_LEN + MAX_SOCKS_ADDRESS + payload.len());
    frame.extend_from_slice(&[0; HEADER_LEN]);
    encode_address(address, &mut frame)?;
    let address_len = (frame.len() - HEADER_LEN) as u16;
    frame[..2].copy_from_slice(&address_len.to_be_bytes());
    frame[2..4].copy_from_slice(&payload_len.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

pub async fn write_datagram(
    writer: &mut (impl AsyncWrite + Unpin),
    address: &SocksAddr,
    payload: &[u8],
) -> io::Result<()> {
    writer
        .write_all(&encode_datagram(address, payload)?)
        .await?;
    writer.flush().await
}

struct Datagram<'a> {
    address: SocksAddr,
    payload: &'a [u8],
    frame_len: usize,
}

fn parse_datagram(buffer: &[u8]) -> io::Result<Option<Datagram<'_>>> {
    let Some(header) = buffer.first_chunk::<HEADER_LEN>() else {
        return Ok(None);
    };
    let addr_len = usize::from(u16::from_be_bytes([header[0], header[1]]));
    let payload_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if addr_len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid address length: 0",
        ));
    }
    let address_end = HEADER_LEN + addr_len;
    let Some(address_bytes) = buffer.get(HEADER_LEN..address_end) else {
        return Ok(None);
    };
    let address =
        decode_address(&address_bytes[..addr_len.min(MAX_SOCKS_ADDRESS)]).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "decode address: invalid address",
            )
        })?;
    let frame_len = address_end + payload_len;
    let Some(payload) = buffer.get(address_end..frame_len) else {
        return Ok(None);
    };
    Ok(Some(Datagram {
        address,
        payload,
        frame_len,
    }))
}

fn decode_packet<A>(
    buffer: &[u8],
    capacity: usize,
    source: impl FnOnce(SocksAddr) -> Option<A>,
) -> io::Result<Option<PacketFrame<'_, A>>> {
    let Some(Datagram {
        address,
        payload,
        frame_len,
    }) = parse_datagram(buffer)?
    else {
        return Ok(None);
    };
    if payload.len() > capacity {
        return Ok(Some(PacketFrame::Discard(
            frame_len,
            io::Error::new(io::ErrorKind::InvalidInput, "short buffer"),
        )));
    }
    let frame = match source(address) {
        Some(source) => PacketFrame::Datagram {
            source,
            payload,
            frame_len,
        },
        None => PacketFrame::Skip(frame_len),
    };
    Ok(Some(frame))
}

pub struct Reader<IO>(PacketReader<IO>);

impl<IO: AsyncRead + Unpin> Reader<IO> {
    pub fn new(io: IO) -> Self {
        Self(PacketReader::new(io))
    }

    /// Receives a datagram on the server, where destinations may contain a DNS name.
    pub async fn recv(&mut self, output: &mut [u8]) -> io::Result<(usize, SocksAddr)> {
        let capacity = output.len();
        self.0
            .receive(output, |buffer| decode_packet(buffer, capacity, Some))
            .await
    }

    /// Receives a datagram on the client, where the reported source must be an IP.
    pub async fn recv_from(&mut self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let capacity = output.len();
        self.0
            .receive(output, |buffer| {
                decode_packet(buffer, capacity, packet_socket_addr)
            })
            .await
    }
}

fn packet_socket_addr(address: SocksAddr) -> Option<SocketAddr> {
    let address = match address {
        SocksAddr::Domain(host, port) => {
            SocksAddr::parse_host_port(&host, port).to_socket_addr()?
        }
        address => address.to_socket_addr()?,
    };
    Some(match address {
        SocketAddr::V6(addr) => match addr.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::V4(SocketAddrV4::new(ip, addr.port())),
            None => address,
        },
        SocketAddr::V4(_) => address,
    })
}

struct PendingWriter<IO> {
    io: IO,
    frame: Option<Bytes>,
}

impl<IO: AsyncWrite + Unpin> PendingWriter<IO> {
    async fn drain(&mut self) -> io::Result<()> {
        let Some(frame) = &mut self.frame else {
            return Ok(());
        };
        while frame.has_remaining() {
            let n = self.io.write(frame).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            frame.advance(n);
        }
        self.io.flush().await?;
        self.frame = None;
        Ok(())
    }
}

/// The UDP packet interface for an established Sudoku UoT session.
pub struct Client<IO> {
    reader: Mutex<Reader<ReadHalf<IO>>>,
    writer: Mutex<PendingWriter<WriteHalf<IO>>>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> Client<IO> {
    pub fn new(stream: IO) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(Reader::new(reader)),
            writer: Mutex::new(PendingWriter {
                io: writer,
                frame: None,
            }),
        }
    }

    pub async fn send_to(&self, payload: &[u8], address: SocketAddr) -> io::Result<usize> {
        let frame = encode_datagram(&SocksAddr::from_socket_addr(address), payload)?;
        let mut writer = self.writer.lock().await;
        writer.drain().await?;
        writer.frame = Some(frame.into());
        writer.drain().await?;
        Ok(payload.len())
    }

    pub async fn recv_from(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.reader.lock().await.recv_from(output).await
    }
}

#[cfg(test)]
mod tests;
