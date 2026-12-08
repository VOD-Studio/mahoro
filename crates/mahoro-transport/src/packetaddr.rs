//! V2Fly packetaddr datagrams on a length-prefixed stream.

use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::packet_stream::{PacketFrame, PacketReader};
use crate::socks5::SocksAddr;

pub const MAGIC_ADDRESS: &str = "sp.packet-addr.v2fly.arpa";

pub struct PacketAddr<IO> {
    reader: Mutex<PacketReader<ReadHalf<IO>>>,
    writer: Mutex<WriteHalf<IO>>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> PacketAddr<IO> {
    pub fn new(stream: IO) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(PacketReader::new(reader)),
            writer: Mutex::new(writer),
        }
    }

    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        let frame = encode_frame(target, payload)?;
        let mut writer = self.writer.lock().await;
        writer.write_all(&frame).await?;
        writer.flush().await?;
        Ok(frame.len() - 2)
    }

    pub async fn recv_from(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.reader.lock().await.receive(output, decode).await
    }
}

pub(crate) fn encode_frame(target: SocketAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
    let addr_len = if target.is_ipv4() { 7 } else { 19 };
    let size = u16::try_from(addr_len + payload.len()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "packetaddr datagram too large")
    })?;
    let mut frame = Vec::with_capacity(2 + usize::from(size));
    frame.extend_from_slice(&size.to_be_bytes());
    encode_address(target, &mut frame)?;
    frame.extend_from_slice(payload);
    Ok(frame)
}

pub(crate) fn encode_address(target: SocketAddr, out: &mut Vec<u8>) -> io::Result<()> {
    let offset = out.len();
    SocksAddr::from_socket_addr(target).encode(out)?;
    out[offset] = if target.is_ipv4() { 1 } else { 2 };
    Ok(())
}

fn decode(buffer: &[u8]) -> io::Result<Option<PacketFrame<'_>>> {
    let Some(size) = buffer.first_chunk::<2>() else {
        return Ok(None);
    };
    let frame_len = 2 + usize::from(u16::from_be_bytes(*size));
    let Some(packet) = buffer.get(2..frame_len) else {
        return Ok(None);
    };
    let (source, payload) = decode_packet(packet)?;
    Ok(Some(PacketFrame::Datagram {
        source,
        payload,
        frame_len,
    }))
}

pub(crate) fn decode_packet(packet: &[u8]) -> io::Result<(SocketAddr, &[u8])> {
    let (addr_len, atyp) = match packet.first() {
        Some(1) => (7, 1),
        Some(2) => (19, 4),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid packetaddr source address",
            ));
        }
    };
    let header = packet.get(..addr_len).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "short packetaddr source address",
        )
    })?;
    let mut address = [0; 19];
    address[..addr_len].copy_from_slice(header);
    address[0] = atyp;
    let (source, _) = SocksAddr::decode_slice(&address[..addr_len])?;
    let source = source.to_socket_addr().expect("packetaddr IP source");
    Ok((
        SocketAddr::new(source.ip().to_canonical(), source.port()),
        &packet[addr_len..],
    ))
}
