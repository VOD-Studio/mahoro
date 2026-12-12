//! Datagram framing inside the TrustTunnel UDP CONNECT stream.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::BufMut;
use mahoro_common::buffer_pool::UDP_RECEIVE_BUFFER_SIZE;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::h2stream::Http2Stream;
use crate::packet_stream::{PacketFrame, PacketReader};

const APP_NAME: &[u8] = b"mihomo";
const LENGTH_SIZE: usize = size_of::<u32>();
const IP_SIZE: usize = 16;
const ENDPOINT_SIZE: usize = IP_SIZE + size_of::<u16>();
const ENDPOINTS_SIZE: usize = 2 * ENDPOINT_SIZE;

pub struct Datagrams<S = Http2Stream> {
    reader: Mutex<PacketReader<ReadHalf<S>>>,
    writer: Mutex<WriteHalf<S>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Datagrams<S> {
    pub(super) fn new(stream: S) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(PacketReader::new(reader)),
            writer: Mutex::new(writer),
        }
    }

    pub async fn send_to(&self, payload: &[u8], destination: SocketAddr) -> io::Result<usize> {
        let mut frame = start_frame(payload, ENDPOINTS_SIZE + 1 + APP_NAME.len())?;
        frame.extend_from_slice(&[0; ENDPOINT_SIZE]);
        put_endpoint(&mut frame, destination);
        frame.put_u8(APP_NAME.len() as u8);
        frame.extend_from_slice(APP_NAME);
        frame.extend_from_slice(payload);
        let mut writer = self.writer.lock().await;
        writer.write_all(&frame).await?;
        writer.flush().await?;
        Ok(payload.len())
    }

    pub async fn recv_from(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let limit = output.len().min(UDP_RECEIVE_BUFFER_SIZE);
        self.reader
            .lock()
            .await
            .receive(output, |buffer| {
                decode_packet(buffer, limit, Direction::Reply)
            })
            .await
    }
}

pub struct InboundPackets<R> {
    reader: PacketReader<R>,
    first: bool,
}

impl<R: AsyncRead + Unpin> InboundPackets<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader: PacketReader::new(reader),
            first: true,
        }
    }

    pub async fn receive(&mut self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let limit = output.len().min(UDP_RECEIVE_BUFFER_SIZE);
        let packet = self
            .reader
            .receive(output, |buffer| {
                decode_packet(buffer, limit, Direction::Request)
            })
            .await?;
        // The reference's cached first packet is EOF when it has no payload.
        if std::mem::take(&mut self.first) && packet.0 == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        Ok(packet)
    }
}

pub async fn write_packet_reply(
    writer: &mut (impl AsyncWrite + Unpin),
    source: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    let mut frame = start_frame(payload, ENDPOINTS_SIZE)?;
    put_endpoint(&mut frame, source);
    frame.extend_from_slice(&[0; ENDPOINT_SIZE]);
    frame.extend_from_slice(payload);
    writer.write_all(&frame).await?;
    writer.flush().await
}

fn start_frame(payload: &[u8], overhead: usize) -> io::Result<Vec<u8>> {
    let length = payload
        .len()
        .checked_add(overhead)
        .and_then(|length| u32::try_from(length).ok())
        .filter(|&length| (length as usize).checked_add(LENGTH_SIZE).is_some())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TrustTunnel datagram too large",
            )
        })?;
    let mut frame = Vec::with_capacity(LENGTH_SIZE + length as usize);
    frame.put_u32(length);
    Ok(frame)
}

fn put_endpoint(frame: &mut Vec<u8>, endpoint: SocketAddr) {
    frame.extend_from_slice(&encode_ip(endpoint.ip()));
    frame.put_u16(endpoint.port());
}

pub(super) fn encode_ip(ip: IpAddr) -> [u8; IP_SIZE] {
    match ip {
        IpAddr::V6(address) => address.octets(),
        IpAddr::V4(address) => {
            let mut padded = [0; IP_SIZE];
            padded[12..].copy_from_slice(&address.octets());
            padded
        }
    }
}

pub(super) fn decode_ip(padded: [u8; IP_SIZE]) -> IpAddr {
    let ipv6 = Ipv6Addr::from(padded);
    if padded[..12] == [0; 12] && ipv6 != Ipv6Addr::LOCALHOST {
        return Ipv4Addr::new(padded[12], padded[13], padded[14], padded[15]).into();
    }
    IpAddr::V6(ipv6)
}

enum Direction {
    Request,
    Reply,
}

fn decode_packet(
    buffer: &[u8],
    limit: usize,
    direction: Direction,
) -> io::Result<Option<PacketFrame<'_>>> {
    const HEADER_SIZE: usize = LENGTH_SIZE + ENDPOINTS_SIZE;
    let Some(header) = buffer.get(..HEADER_SIZE) else {
        return Ok(None);
    };
    let length =
        u32::from_be_bytes(header[..LENGTH_SIZE].try_into().expect("length field")) as usize;
    let invalid_length = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid udp length: {length}"),
        )
    };
    let (endpoint_start, contents_header) = match direction {
        Direction::Request => {
            if length <= ENDPOINTS_SIZE {
                return Err(invalid_length());
            }
            let Some(app_name_length) = buffer.get(HEADER_SIZE) else {
                return Ok(None);
            };
            (
                LENGTH_SIZE + ENDPOINT_SIZE,
                ENDPOINTS_SIZE + 1 + usize::from(*app_name_length),
            )
        }
        Direction::Reply => (LENGTH_SIZE, ENDPOINTS_SIZE),
    };
    let payload_len = length
        .checked_sub(contents_header)
        .ok_or_else(invalid_length)?;
    if payload_len > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TrustTunnel datagram exceeds read buffer",
        ));
    }
    let frame_len = LENGTH_SIZE + length;
    let Some(payload) = buffer.get(LENGTH_SIZE + contents_header..frame_len) else {
        return Ok(None);
    };

    let endpoint = &header[endpoint_start..endpoint_start + ENDPOINT_SIZE];
    let address = decode_ip(
        endpoint[..IP_SIZE]
            .try_into()
            .expect("source address field"),
    )
    .to_canonical();
    let port = u16::from_be_bytes(endpoint[IP_SIZE..].try_into().expect("source port field"));
    Ok(Some(PacketFrame::Datagram {
        source: SocketAddr::new(address, port),
        payload,
        frame_len,
    }))
}
