//! Datagram framing inside the TrustTunnel UDP CONNECT stream.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::BufMut;
use mahoro_common::buffer_pool::UDP_RECEIVE_BUFFER_SIZE;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::h2stream::Http2Stream;
use crate::packet_stream::{PacketFrame, PacketReader};

const APP_NAME: &[u8] = b"mihomo";
const LENGTH_SIZE: usize = size_of::<u32>();
const IP_SIZE: usize = 16;
const ENDPOINT_SIZE: usize = IP_SIZE + size_of::<u16>();
const ENDPOINTS_SIZE: usize = 2 * ENDPOINT_SIZE;

pub struct Datagrams {
    reader: Mutex<PacketReader<ReadHalf<Http2Stream>>>,
    writer: Mutex<WriteHalf<Http2Stream>>,
}

impl Datagrams {
    pub(super) fn new(stream: Http2Stream) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(PacketReader::new(reader)),
            writer: Mutex::new(writer),
        }
    }

    pub async fn send_to(&self, payload: &[u8], destination: SocketAddr) -> io::Result<usize> {
        let frame_size = payload
            .len()
            .checked_add(LENGTH_SIZE + ENDPOINTS_SIZE + 1 + APP_NAME.len())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TrustTunnel datagram too large",
                )
            })?;
        let contents_size = u32::try_from(frame_size - LENGTH_SIZE).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TrustTunnel datagram too large",
            )
        })?;
        let mut frame = Vec::with_capacity(frame_size);
        frame.put_u32(contents_size);
        frame.extend_from_slice(&[0; ENDPOINT_SIZE]);
        frame.extend_from_slice(&encode_ip(destination.ip()));
        frame.put_u16(destination.port());
        frame.put_u8(APP_NAME.len() as u8);
        frame.extend_from_slice(APP_NAME);
        frame.extend_from_slice(payload);
        self.writer.lock().await.write_all(&frame).await?;
        Ok(payload.len())
    }

    pub async fn recv_from(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let limit = output.len().min(UDP_RECEIVE_BUFFER_SIZE);
        self.reader
            .lock()
            .await
            .receive(output, |buffer| decode_reply(buffer, limit))
            .await
    }
}

fn encode_ip(ip: IpAddr) -> [u8; IP_SIZE] {
    match ip {
        IpAddr::V6(address) => address.octets(),
        IpAddr::V4(address) => {
            let mut padded = [0; IP_SIZE];
            padded[12..].copy_from_slice(&address.octets());
            padded
        }
    }
}

fn decode_ip(padded: [u8; IP_SIZE]) -> IpAddr {
    let ipv6 = Ipv6Addr::from(padded);
    if padded[..12] == [0; 12] && ipv6 != Ipv6Addr::LOCALHOST {
        return Ipv4Addr::new(padded[12], padded[13], padded[14], padded[15]).into();
    }
    IpAddr::V6(ipv6).to_canonical()
}

fn decode_reply(buffer: &[u8], limit: usize) -> io::Result<Option<PacketFrame<'_>>> {
    const HEADER_SIZE: usize = LENGTH_SIZE + ENDPOINTS_SIZE;
    let Some(header) = buffer.get(..HEADER_SIZE) else {
        return Ok(None);
    };
    let length =
        u32::from_be_bytes(header[..LENGTH_SIZE].try_into().expect("length field")) as usize;
    let payload_len = length.checked_sub(ENDPOINTS_SIZE).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid udp length: {length}"),
        )
    })?;
    if payload_len > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TrustTunnel datagram exceeds read buffer",
        ));
    }
    let frame_len = HEADER_SIZE + payload_len;
    let Some(payload) = buffer.get(HEADER_SIZE..frame_len) else {
        return Ok(None);
    };

    let endpoint = &header[LENGTH_SIZE..LENGTH_SIZE + ENDPOINT_SIZE];
    let address = decode_ip(
        endpoint[..IP_SIZE]
            .try_into()
            .expect("source address field"),
    );
    let port = u16::from_be_bytes(endpoint[IP_SIZE..].try_into().expect("source port field"));
    Ok(Some(PacketFrame::Datagram {
        source: SocketAddr::new(address, port),
        payload,
        frame_len,
    }))
}
