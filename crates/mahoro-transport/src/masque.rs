//! MASQUE transports.

mod h3;
mod h3_ip;

pub use self::h3::{H3Client, H3Tunnel, quic_endpoint_config};
pub use self::h3_ip::{H3IpControl, H3IpDatagrams, connect_h3_ip};

use std::io;

use h2::ext::ConnectAuthority;
use http::{Method, Request, StatusCode, Uri, Version};
use quinn_jls::VarInt;
use quinn_proto_jls::coding::Codec;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::h2stream::{Http2Stream, connect_request};

const DATAGRAM: VarInt = VarInt::from_u32(0);
const MAX_IP_PACKET: u64 = u16::MAX as u64 + 40;

pub async fn connect_h2(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    authority: &str,
) -> io::Result<Http2Stream> {
    let request = Request::builder()
        .method(Method::CONNECT)
        .version(Version::HTTP_2)
        .header("user-agent", "")
        .header("cf-connect-proto", "cf-connect-ip")
        .header("pq-enabled", "false");
    let request = match authority.parse::<Uri>() {
        Ok(uri) => request.uri(uri),
        Err(error) => request.extension(
            ConnectAuthority::unbracketed_ipv6(authority).ok_or_else(|| io::Error::other(error))?,
        ),
    };
    let request = request.body(()).map_err(io::Error::other)?;
    let (status, stream) = connect_request(io, request).await?;
    if !status.is_success() {
        return Err(io::Error::other(format!(
            "failed to dial connect-ip over HTTP/2: connect-ip: server responded with {}",
            status.as_u16(),
        )));
    }
    if status != StatusCode::OK {
        return Err(io::Error::other(format!(
            "failed to dial connect-ip: {status}"
        )));
    }
    Ok(stream)
}

pub async fn receive_packet(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    loop {
        let kind = read_varint(reader).await?;
        let length = read_varint(reader).await?.into_inner();
        if kind != DATAGRAM || length > MAX_IP_PACKET {
            let copied = tokio::io::copy(&mut reader.take(length), &mut tokio::io::sink()).await?;
            if copied != length {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            continue;
        }
        let mut packet = vec![0; length as usize];
        reader.read_exact(&mut packet).await?;
        if valid_ip_packet(&packet) {
            return Ok(packet);
        }
    }
}

pub async fn send_packet(
    writer: &mut (impl AsyncWrite + Unpin),
    packet: &mut [u8],
) -> io::Result<()> {
    if !prepare_packet(packet) {
        return Ok(());
    }
    let mut capsule = Vec::with_capacity(2 * VarInt::MAX_SIZE + packet.len());
    DATAGRAM.encode(&mut capsule);
    VarInt::from_u64(packet.len() as u64)
        .map_err(io::Error::other)?
        .encode(&mut capsule);
    capsule.extend_from_slice(packet);
    writer.write_all(&capsule).await
}

fn prepare_packet(packet: &mut [u8]) -> bool {
    match (packet.first().map(|byte| byte >> 4), packet.len()) {
        (None, _) => true,
        (Some(4), 20..) if packet[8] > 1 => {
            packet[8] -= 1;
            packet[10..12].fill(0);
            let checksum = internet_checksum(&[&packet[..20]]);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            true
        }
        (Some(6), 40..) if packet[7] > 1 => {
            packet[7] -= 1;
            true
        }
        _ => false,
    }
}

fn valid_ip_packet(packet: &[u8]) -> bool {
    matches!(
        (packet.first().map(|b| b >> 4), packet.len()),
        (Some(4), 20..) | (Some(6), 40..)
    )
}

// All parts except the last end on a 16-bit boundary.
fn internet_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for part in parts {
        let (words, tail) = part.as_chunks::<2>();
        sum += words
            .iter()
            .map(|word| u32::from(u16::from_be_bytes(*word)))
            .sum::<u32>();
        if let [last] = tail {
            sum += u32::from(*last) << 8;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

async fn read_varint(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<VarInt> {
    let first = reader.read_u8().await?;
    let length = 1 << (first >> 6);
    let mut encoded = [first; VarInt::MAX_SIZE];
    reader.read_exact(&mut encoded[1..length]).await?;
    Ok(VarInt::decode(&mut &encoded[..length]).expect("complete QUIC varint"))
}
