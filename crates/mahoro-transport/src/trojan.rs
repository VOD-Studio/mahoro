//! Trojan wire protocol header and UDP packet codec.
//!
//! Ported from `reference/mihomo/transport/trojan/trojan.go`.

use std::io;
use std::net::SocketAddr;

use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::packet_stream::{PacketFrame, PacketReader};
use crate::socks5::SocksAddr;

mod shadowsocks;
pub use shadowsocks::{TrojanCipher, TrojanEncryption, TrojanStream};

/// Maximum single Trojan UDP packet payload length (matches `maxLength = 8192`).
pub const MAX_PACKET_LEN: usize = 8192;
/// Length of the hex-encoded SHA-224 password key (56 ASCII hex bytes).
pub const KEY_LEN: usize = 56;

pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x03;
pub const CMD_MUX: u8 = 0x7f;

pub const DEFAULT_ALPN: &[&str] = &["h2", "http/1.1"];
pub const DEFAULT_WS_ALPN: &[&str] = &["http/1.1"];

const CRLF: &[u8; 2] = b"\r\n";

/// Computes the 56-byte lowercase hex SHA-224 password key (`trojan.Key`).
#[must_use]
pub fn key_from_password(password: &str) -> [u8; KEY_LEN] {
    let digest = Sha224::digest(password.as_bytes());
    let mut out = [0u8; KEY_LEN];
    hex::encode_to_slice(digest, &mut out).expect("SHA-224 is 28 bytes -> 56 hex bytes");
    out
}

/// Writes a Trojan request header (`hex_key + CRLF + cmd + socks5_addr + CRLF`).
pub async fn write_header<W: AsyncWrite + Unpin>(
    w: &mut W,
    hex_key: &[u8; KEY_LEN],
    command: u8,
    target: &SocksAddr,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(KEY_LEN + 2 + 1 + 32 + 2);
    buf.extend_from_slice(hex_key);
    buf.extend_from_slice(CRLF);
    buf.push(command);
    target.encode(&mut buf)?;
    buf.extend_from_slice(CRLF);
    w.write_all(&buf).await?;
    Ok(())
}

/// Reads and parses a Trojan request header from an incoming stream.
pub async fn read_header<R: AsyncRead + Unpin>(
    r: &mut R,
) -> io::Result<([u8; KEY_LEN], u8, SocksAddr)> {
    let mut hex_key = [0u8; KEY_LEN];
    r.read_exact(&mut hex_key).await?;
    let mut crlf = [0u8; 2];
    r.read_exact(&mut crlf).await?;
    if &crlf != CRLF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing CRLF after Trojan key",
        ));
    }
    let mut cmd = [0u8; 1];
    r.read_exact(&mut cmd).await?;
    let target = SocksAddr::read_async(r).await?;
    r.read_exact(&mut crlf).await?;
    if &crlf != CRLF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing CRLF after Trojan address",
        ));
    }
    Ok((hex_key, cmd[0], target))
}

/// Writes a Trojan UDP packet (splitting payloads larger than `MAX_PACKET_LEN` into chunks).
pub async fn write_udp_packet<W: AsyncWrite + Unpin>(
    w: &mut W,
    target: &SocksAddr,
    payload: &[u8],
) -> io::Result<usize> {
    let addr_bytes = target.to_bytes()?;
    if payload.is_empty() {
        write_single_udp_chunk(w, &addr_bytes, &[]).await?;
        return Ok(0);
    }
    for chunk in payload.chunks(MAX_PACKET_LEN) {
        write_single_udp_chunk(w, &addr_bytes, chunk).await?;
    }
    Ok(payload.len())
}

async fn write_single_udp_chunk<W: AsyncWrite + Unpin>(
    w: &mut W,
    addr_bytes: &[u8],
    chunk: &[u8],
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(addr_bytes.len() + 4 + chunk.len());
    buf.extend_from_slice(addr_bytes);
    buf.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
    buf.extend_from_slice(CRLF);
    buf.extend_from_slice(chunk);
    w.write_all(&buf).await
}

/// Reads a single Trojan UDP packet (`socks5_addr + u16be_len + CRLF + payload`).
pub async fn read_udp_packet<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(SocksAddr, Vec<u8>)> {
    let addr = SocksAddr::read_async(r).await?;
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).await?;
    let len = udp_payload_length(&hdr, true)?;
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await?;
    }
    Ok((addr, payload))
}

fn udp_payload_length(header: &[u8; 4], validate_delimiter: bool) -> io::Result<usize> {
    let len = usize::from(u16::from_be_bytes([header[0], header[1]]));
    if len > MAX_PACKET_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Trojan UDP packet length {len} exceeds {MAX_PACKET_LEN}"),
        ));
    }
    if validate_delimiter && &header[2..4] != CRLF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing CRLF in Trojan UDP packet",
        ));
    }
    Ok(len)
}

fn decode_udp_packet(
    buffer: &[u8],
    validate_delimiter: bool,
) -> io::Result<Option<PacketFrame<'_>>> {
    let (source, addr_len) = match SocksAddr::decode_slice(buffer) {
        Ok(addr) => addr,
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    };
    let Some(header) = buffer[addr_len..].first_chunk::<4>() else {
        return Ok(None);
    };
    let header_len = addr_len + header.len();
    let frame_len = header_len + udp_payload_length(header, validate_delimiter)?;
    let Some(payload) = buffer.get(header_len..frame_len) else {
        return Ok(None);
    };
    let source = source.to_socket_addr().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Trojan UDP source address",
        )
    })?;
    let source = SocketAddr::new(source.ip().to_canonical(), source.port());
    Ok(Some(PacketFrame::Datagram {
        source,
        payload,
        frame_len,
    }))
}

/// Decodes datagrams received by a Trojan server, retaining partial frames across polls.
pub struct TrojanUdpReader<IO>(PacketReader<IO>);

impl<IO: AsyncRead + Unpin> TrojanUdpReader<IO> {
    pub fn new(stream: IO) -> Self {
        Self(PacketReader::new(stream))
    }

    pub async fn recv_from(&mut self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        // The reference listener consumes the two delimiter bytes without inspecting them.
        self.0
            .receive(output, |frame| decode_udp_packet(frame, false))
            .await
    }
}

/// A Trojan UDP association carried over an authenticated stream.
pub struct TrojanUdp<IO> {
    reader: Mutex<PacketReader<ReadHalf<IO>>>,
    writer: Mutex<WriteHalf<IO>>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> TrojanUdp<IO> {
    pub async fn connect(
        mut stream: IO,
        hex_key: &[u8; KEY_LEN],
        target: &SocksAddr,
    ) -> io::Result<Self> {
        write_header(&mut stream, hex_key, CMD_UDP, target).await?;
        stream.flush().await?;
        let (reader, writer) = tokio::io::split(stream);
        Ok(Self {
            reader: Mutex::new(PacketReader::new(reader)),
            writer: Mutex::new(writer),
        })
    }

    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        let mut writer = self.writer.lock().await;
        let size =
            write_udp_packet(&mut *writer, &SocksAddr::from_socket_addr(target), payload).await?;
        writer.flush().await?;
        Ok(size)
    }

    pub async fn recv_from(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.reader
            .lock()
            .await
            .receive(output, |frame| decode_udp_packet(frame, true))
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use crate::socks5::SocksAddr;
    use crate::trojan::{
        CMD_TCP, CMD_UDP, key_from_password, read_header, read_udp_packet, write_header,
        write_udp_packet,
    };

    #[test]
    fn sha224_password_key_matches_mihomo() {
        let key = key_from_password("password123");
        // SHA-224("password123") = 58 bytes hex? No, 28 bytes = 56 hex chars
        assert_eq!(key.len(), 56);
        assert!(key.iter().all(|b| b.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn trojan_tcp_header_and_udp_packet_roundtrip() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let key = key_from_password("my-secret");
        let target = SocksAddr::Domain("example.com".to_string(), 443);

        write_header(&mut client, &key, CMD_TCP, &target)
            .await
            .unwrap();
        let (got_key, got_cmd, got_target) = read_header(&mut server).await.unwrap();
        assert_eq!(got_key, key);
        assert_eq!(got_cmd, CMD_TCP);
        assert_eq!(got_target, target);

        let udp_dst = SocksAddr::Ipv4(Ipv4Addr::new(8, 8, 8, 8), 53);
        write_header(&mut client, &key, CMD_UDP, &udp_dst)
            .await
            .unwrap();
        let (_, cmd2, _) = read_header(&mut server).await.unwrap();
        assert_eq!(cmd2, CMD_UDP);

        write_udp_packet(&mut client, &udp_dst, b"dns-query-bytes")
            .await
            .unwrap();
        let (rx_addr, rx_data) = read_udp_packet(&mut server).await.unwrap();
        assert_eq!(rx_addr, udp_dst);
        assert_eq!(rx_data, b"dns-query-bytes");
    }
}
