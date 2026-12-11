//! Sudoku's first post-handshake message and its SOCKS-formatted target address.

use std::io;
use std::net::Ipv6Addr;

use tokio::io::{AsyncRead, AsyncWrite};

use super::kip;
use crate::socks5::SocksAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionRequest {
    Tcp(SocksAddr),
    Multiplex,
    UdpOverTcp,
}

impl SessionRequest {
    pub async fn read(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        loop {
            let message = kip::read_message(reader).await?;
            match message.kind {
                kip::KEEP_ALIVE => continue,
                kip::OPEN_TCP => return Ok(Self::Tcp(decode_address(&message.payload)?)),
                kip::START_MUX => return Ok(Self::Multiplex),
                kip::START_UOT => return Ok(Self::UdpOverTcp),
                kind => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unknown kip message: {kind}"),
                    ));
                }
            }
        }
    }

    pub async fn write(&self, writer: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        match self {
            Self::Tcp(target) => {
                let mut address = Vec::new();
                encode_address(target, &mut address)?;
                kip::write_message(writer, kip::OPEN_TCP, &address).await
            }
            Self::Multiplex => kip::write_message(writer, kip::START_MUX, &[]).await,
            Self::UdpOverTcp => kip::write_message(writer, kip::START_UOT, &[]).await,
        }
    }
}

pub(crate) fn encode_address(address: &SocksAddr, output: &mut Vec<u8>) -> io::Result<()> {
    match address {
        SocksAddr::Ipv6(ip, port) => encode_ipv6(*ip, *port, output),
        SocksAddr::Domain(host, port) => {
            let host = host
                .split_once('%')
                .map_or(host.as_str(), |(prefix, _)| prefix);
            if let Ok(ip) = host.parse::<Ipv6Addr>() {
                return encode_ipv6(ip, *port, output);
            }
            SocksAddr::parse_host_port(host, *port).encode(output)
        }
        address => address.encode(output),
    }
}

fn encode_ipv6(ip: Ipv6Addr, port: u16, output: &mut Vec<u8>) -> io::Result<()> {
    match ip.to_ipv4_mapped() {
        Some(ip) => SocksAddr::Ipv4(ip, port).encode(output),
        None => SocksAddr::Ipv6(ip, port).encode(output),
    }
}

pub(crate) fn decode_address(bytes: &[u8]) -> io::Result<SocksAddr> {
    if bytes.is_empty() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    SocksAddr::decode_slice(bytes)
        .map(|(address, _)| address)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid address: type {}, {} bytes", bytes[0], bytes.len()),
            )
        })
}
