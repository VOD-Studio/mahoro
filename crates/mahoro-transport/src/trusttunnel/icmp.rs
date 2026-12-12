//! Ping request and reply framing inside a TrustTunnel CONNECT stream.

use std::io;
use std::net::IpAddr;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::packet_stream::{PacketFrame, PacketReader};

use super::datagrams::{decode_ip, encode_ip};

const REQUEST_SIZE: usize = 23;
const REPLY_SIZE: usize = 22;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PingRequest {
    pub id: u16,
    pub destination: IpAddr,
    pub sequence: u16,
    pub ttl: u8,
    pub size: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PingReply {
    pub id: u16,
    pub source: IpAddr,
    pub icmp_type: u8,
    pub code: u8,
    pub sequence: u16,
}

pub struct IcmpStream<S> {
    reader: Mutex<PacketReader<ReadHalf<S>>>,
    writer: Mutex<WriteHalf<S>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> IcmpStream<S> {
    pub fn new(stream: S) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(PacketReader::new(reader)),
            writer: Mutex::new(writer),
        }
    }

    pub async fn write_ping(&self, request: PingRequest) -> io::Result<()> {
        let mut frame = [0; REQUEST_SIZE];
        frame[..2].copy_from_slice(&request.id.to_be_bytes());
        frame[2..18].copy_from_slice(&encode_ip(request.destination));
        frame[18..20].copy_from_slice(&request.sequence.to_be_bytes());
        frame[20] = request.ttl;
        frame[21..].copy_from_slice(&request.size.to_be_bytes());
        self.send(&frame).await
    }

    pub async fn read_ping(&self) -> io::Result<PingReply> {
        self.receive::<REPLY_SIZE, _>(|frame| PingReply {
            id: u16::from_be_bytes([frame[0], frame[1]]),
            source: decode_ip(frame[2..18].try_into().expect("source address field")),
            icmp_type: frame[18],
            code: frame[19],
            sequence: u16::from_be_bytes([frame[20], frame[21]]),
        })
        .await
    }

    pub async fn read_ping_request(&self) -> io::Result<PingRequest> {
        self.receive::<REQUEST_SIZE, _>(|frame| PingRequest {
            id: u16::from_be_bytes([frame[0], frame[1]]),
            destination: decode_ip(frame[2..18].try_into().expect("destination address field")),
            sequence: u16::from_be_bytes([frame[18], frame[19]]),
            ttl: frame[20],
            size: u16::from_be_bytes([frame[21], frame[22]]),
        })
        .await
    }

    pub async fn write_ping_reply(&self, reply: PingReply) -> io::Result<()> {
        let mut frame = [0; REPLY_SIZE];
        frame[..2].copy_from_slice(&reply.id.to_be_bytes());
        frame[2..18].copy_from_slice(&encode_ip(reply.source));
        frame[18] = reply.icmp_type;
        frame[19] = reply.code;
        frame[20..].copy_from_slice(&reply.sequence.to_be_bytes());
        self.send(&frame).await
    }

    async fn receive<const SIZE: usize, T>(
        &self,
        decode: impl Fn(&[u8; SIZE]) -> T,
    ) -> io::Result<T> {
        self.reader
            .lock()
            .await
            .receive(&mut [], |buffer| {
                Ok(buffer
                    .first_chunk::<SIZE>()
                    .map(|frame| PacketFrame::Datagram {
                        source: decode(frame),
                        payload: &[],
                        frame_len: SIZE,
                    }))
            })
            .await
            .map(|(_, frame)| frame)
    }

    async fn send(&self, frame: &[u8]) -> io::Result<()> {
        let mut writer = self.writer.lock().await;
        writer.write_all(frame).await?;
        writer.flush().await
    }
}
