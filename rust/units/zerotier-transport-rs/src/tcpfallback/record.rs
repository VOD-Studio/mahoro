// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::MAX_PACKET_SIZE;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Record {
    Hello,
    /// Inbound packets may omit their endpoint. A leaf ignores these records.
    Packet {
        remote: Option<SocketAddr>,
        packet: Bytes,
    },
}

pub const fn hello_record() -> [u8; 9] {
    // Version 1.16.2 in zerotier-go/node.go.
    [0x17, 0x03, 0x03, 0, 4, 1, 16, 0, 2]
}

pub fn encode_packet(remote: SocketAddr, packet: &[u8]) -> io::Result<Vec<u8>> {
    let endpoint_error = || {
        io::Error::new(
            ErrorKind::InvalidInput,
            "ZeroTier TCP fallback supports IPv4 endpoints only",
        )
    };
    let SocketAddr::V4(remote) = remote else {
        return Err(endpoint_error());
    };
    if remote.port() == 0 {
        return Err(endpoint_error());
    }
    let length = u16::try_from(packet.len() + 7).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "ZeroTier TCP fallback packet is too large",
        )
    })?;
    let mut record = Vec::with_capacity(12 + packet.len());
    record.extend_from_slice(&[0x17, 0x03, 0x03]);
    record.extend_from_slice(&length.to_be_bytes());
    record.push(4);
    record.extend_from_slice(&remote.ip().octets());
    record.extend_from_slice(&remote.port().to_be_bytes());
    record.extend_from_slice(packet);
    Ok(record)
}

pub async fn write_record<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    mut record: &[u8],
) -> io::Result<()> {
    while !record.is_empty() {
        let n = writer.write(record).await?;
        if n == 0 {
            return Err(io::Error::new(ErrorKind::WriteZero, "short write"));
        }
        record = &record[n..];
    }
    Ok(())
}

async fn read_full<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    block: &mut [u8],
) -> io::Result<()> {
    let mut read = 0;
    while read < block.len() {
        let n = reader.read(&mut block[read..]).await?;
        if n == 0 {
            let message = if read == 0 { "EOF" } else { "unexpected EOF" };
            return Err(io::Error::new(ErrorKind::UnexpectedEof, message));
        }
        read += n;
    }
    Ok(())
}

pub async fn read_record<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> io::Result<Record> {
    let mut header = [0; 5];
    read_full(reader, &mut header).await?;
    // Upstream uses only the length field of the TLS-shaped header.
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let invalid = |message| io::Error::new(ErrorKind::InvalidData, message);
    if len == 4 {
        read_full(reader, &mut [0; 4]).await?;
        return Ok(Record::Hello);
    }
    if len == 0 || len > MAX_PACKET_SIZE + 19 {
        return Err(invalid("invalid ZeroTier TCP fallback record length"));
    }
    let mut payload = vec![0; len];
    read_full(reader, &mut payload).await?;
    let (ip, offset) = match payload.as_slice() {
        [0, ..] => {
            return Ok(Record::Packet {
                remote: None,
                packet: Bytes::from(payload).slice(1..),
            });
        }
        [4, ..] => {
            let bytes = payload
                .get(1..5)
                .and_then(|v| <[u8; 4]>::try_from(v).ok())
                .filter(|_| len >= 7)
                .ok_or_else(|| invalid("short IPv4 ZeroTier TCP fallback record"))?;
            (IpAddr::V4(Ipv4Addr::from(bytes)), 5)
        }
        [6, ..] => {
            let bytes = payload
                .get(1..17)
                .and_then(|v| <[u8; 16]>::try_from(v).ok())
                .filter(|_| len >= 19)
                .ok_or_else(|| invalid("short IPv6 ZeroTier TCP fallback record"))?;
            (IpAddr::V6(Ipv6Addr::from(bytes)), 17)
        }
        _ => return Err(invalid("invalid ZeroTier TCP fallback address type")),
    };
    let port = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
    if port == 0 || len == offset + 2 {
        return Err(invalid("invalid ZeroTier TCP fallback endpoint or packet"));
    }
    Ok(Record::Packet {
        remote: Some(SocketAddr::new(ip, port)),
        packet: Bytes::from(payload).slice(offset + 2..),
    })
}
