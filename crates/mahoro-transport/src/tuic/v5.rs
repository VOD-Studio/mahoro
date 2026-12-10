//! TUIC v5 commands and their wire format (`transport/tuic/v5/protocol.go`).
//!
//! Decoding keeps the reference's reader quirks: the version byte is not checked, an unknown
//! address type carries no address bytes but still a port, and errors distinguish a missing field
//! (`EOF`) from a partial one (`unexpected EOF`).

use std::fmt;
use std::net::{IpAddr, SocketAddr};

pub mod client;
pub mod frag;

pub const VERSION: u8 = 0x05;

pub const AUTHENTICATE: u8 = 0x00;
pub const CONNECT: u8 = 0x01;
pub const PACKET: u8 = 0x02;
pub const DISSOCIATE: u8 = 0x03;
pub const HEARTBEAT: u8 = 0x04;

pub const ATYP_DOMAIN: u8 = 0;
pub const ATYP_IPV4: u8 = 1;
pub const ATYP_IPV6: u8 = 2;
/// Used by packet fragments after the first one.
pub const ATYP_NONE: u8 = 255;

pub const PROTOCOL_ERROR: u32 = 0xffff_fff0;
pub const AUTHENTICATION_FAILED: u32 = 0xffff_fff1;
pub const AUTHENTICATION_TIMEOUT: u32 = 0xffff_fff2;
pub const BAD_COMMAND: u32 = 0xffff_fff3;

/// The reference's packet overhead for an IPv6 address. It leaves out the 2-byte size field, and
/// every limit derived from it keeps that.
pub const PACKET_OVERHEAD: usize = 27;
/// A UDP relay payload that fits quic-go's 1200-byte datagram after its 3-byte frame header.
pub const MAX_FRAG_SIZE: usize = 1200 - PACKET_OVERHEAD - 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// A field had no bytes at all.
    Eof,
    /// A field was cut short.
    UnexpectedEof,
    /// The command type was not the one being read.
    CommandType(u8),
}

impl DecodeError {
    /// A stream reader waits for more bytes after these.
    #[must_use]
    pub fn is_incomplete(self) -> bool {
        matches!(self, Self::Eof | Self::UnexpectedEof)
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => f.write_str("EOF"),
            Self::UnexpectedEof => f.write_str("unexpected EOF"),
            Self::CommandType(kind) => write!(f, "error command type: {}", command_name(*kind)),
        }
    }
}

impl std::error::Error for DecodeError {}

fn command_name(kind: u8) -> String {
    match kind {
        AUTHENTICATE => "Authenticate".to_owned(),
        CONNECT => "Connect".to_owned(),
        PACKET => "Packet".to_owned(),
        DISSOCIATE => "Dissociate".to_owned(),
        HEARTBEAT => "Heartbeat".to_owned(),
        _ => format!("UnknowCommand: {kind:#x}"),
    }
}

/// A command target. Domain bytes keep their length prefix, as the reference stores them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub kind: u8,
    pub addr: Vec<u8>,
    pub port: u16,
}

impl Address {
    /// `NewAddress`: a host name, or a missing IP, is sent as a domain. The length prefix is the
    /// host length truncated to a byte, followed by every host byte.
    #[must_use]
    pub fn from_target(host: &str, ip: Option<IpAddr>, port: u16) -> Self {
        let (kind, addr) = match ip {
            Some(IpAddr::V4(ip)) if host.is_empty() => (ATYP_IPV4, ip.octets().to_vec()),
            Some(IpAddr::V6(ip)) if host.is_empty() => (ATYP_IPV6, ip.octets().to_vec()),
            _ => {
                let mut addr = Vec::with_capacity(host.len() + 1);
                addr.push(host.len() as u8);
                addr.extend_from_slice(host.as_bytes());
                (ATYP_DOMAIN, addr)
            }
        };
        Self { kind, addr, port }
    }

    /// `NewAddressAddrPort`: IPv4-mapped addresses are sent as IPv4 and zones are dropped.
    #[must_use]
    pub fn from_socket_addr(address: SocketAddr) -> Self {
        match address.ip().to_canonical() {
            IpAddr::V4(ip) => Self {
                kind: ATYP_IPV4,
                addr: ip.octets().to_vec(),
                port: address.port(),
            },
            IpAddr::V6(ip) => Self {
                kind: ATYP_IPV6,
                addr: ip.octets().to_vec(),
                port: address.port(),
            },
        }
    }

    /// The IP address and port, for IPv4 and IPv6 addresses.
    #[must_use]
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        let ip = match self.kind {
            ATYP_IPV4 => IpAddr::from(<[u8; 4]>::try_from(self.addr.as_slice()).ok()?),
            ATYP_IPV6 => IpAddr::from(<[u8; 16]>::try_from(self.addr.as_slice()).ok()?),
            _ => return None,
        };
        Some(SocketAddr::new(ip, self.port))
    }

    /// The domain name without its length prefix.
    #[must_use]
    pub fn domain(&self) -> Option<&[u8]> {
        (self.kind == ATYP_DOMAIN).then(|| self.addr.get(1..).unwrap_or_default())
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.kind);
        if self.kind == ATYP_NONE {
            return;
        }
        out.extend_from_slice(&self.addr);
        out.extend_from_slice(&self.port.to_be_bytes());
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let kind = reader.byte()?;
        let addr = match kind {
            ATYP_IPV4 => reader.exact(4)?.to_vec(),
            ATYP_IPV6 => reader.exact(16)?.to_vec(),
            ATYP_DOMAIN => {
                let len = reader.byte()?;
                let mut addr = vec![len];
                addr.extend_from_slice(reader.exact(usize::from(len))?);
                addr
            }
            _ => Vec::new(),
        };
        let port = if kind == ATYP_NONE { 0 } else { reader.u16()? };
        Ok(Self { kind, addr, port })
    }
}

/// `Authenticate`: the user's UUID and the token exported from the TLS session.
#[must_use]
pub fn authenticate(uuid: [u8; 16], token: [u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 16 + 32);
    out.extend_from_slice(&[VERSION, AUTHENTICATE]);
    out.extend_from_slice(&uuid);
    out.extend_from_slice(&token);
    out
}

#[must_use]
pub fn connect(address: &Address) -> Vec<u8> {
    let mut out = vec![VERSION, CONNECT];
    address.encode(&mut out);
    out
}

#[must_use]
pub fn dissociate(assoc_id: u16) -> Vec<u8> {
    let mut out = vec![VERSION, DISSOCIATE];
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out
}

#[must_use]
pub fn heartbeat() -> Vec<u8> {
    vec![VERSION, HEARTBEAT]
}

/// Reads a command head (`ReadCommandHead`): the version byte and the command type.
pub fn command_head(data: &[u8]) -> Result<(u8, u8), DecodeError> {
    let mut reader = Reader::new(data);
    Ok((reader.byte()?, reader.byte()?))
}

/// A UDP relay packet or one of its fragments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub version: u8,
    pub assoc_id: u16,
    pub packet_id: u16,
    pub frag_total: u8,
    pub frag_id: u8,
    /// The declared payload size; the reference writes it as given.
    pub size: u16,
    pub address: Address,
    pub data: Vec<u8>,
}

impl Packet {
    /// A whole packet (`NewPacket` with one fragment).
    #[must_use]
    pub fn new(assoc_id: u16, packet_id: u16, address: Address, data: Vec<u8>) -> Self {
        Self {
            version: VERSION,
            assoc_id,
            packet_id,
            frag_total: 1,
            frag_id: 0,
            size: data.len() as u16,
            address,
            data,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[self.version, PACKET]);
        out.extend_from_slice(&self.assoc_id.to_be_bytes());
        out.extend_from_slice(&self.packet_id.to_be_bytes());
        out.extend_from_slice(&[self.frag_total, self.frag_id]);
        out.extend_from_slice(&self.size.to_be_bytes());
        self.address.encode(out);
        out.extend_from_slice(&self.data);
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(10 + self.address.encoded_len() + self.data.len());
        self.encode(&mut out);
        out
    }

    /// `ReadPacket`: decodes one packet from the start of `data` and returns the bytes it used.
    pub fn decode(data: &[u8]) -> Result<(Self, usize), DecodeError> {
        let mut reader = Reader::new(data);
        let version = reader.byte()?;
        let kind = reader.byte()?;
        if kind != PACKET {
            return Err(DecodeError::CommandType(kind));
        }
        let assoc_id = reader.u16()?;
        let packet_id = reader.u16()?;
        let frag_total = reader.exact(1)?[0];
        let frag_id = reader.exact(1)?[0];
        let size = reader.u16()?;
        let address = Address::decode(&mut reader)?;
        let data = reader.exact(usize::from(size))?.to_vec();
        let packet = Self {
            version,
            assoc_id,
            packet_id,
            frag_total,
            frag_id,
            size,
            address,
            data,
        };
        Ok((packet, reader.position))
    }
}

impl Address {
    /// The reference's `BytesLen`, which also counts the address bytes of an `ATYP_NONE` fragment.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        1 + self.addr.len() + 2
    }
}

/// Reads fields with Go's `io.ReadFull` error split.
struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn byte(&mut self) -> Result<u8, DecodeError> {
        Ok(self.exact(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        let bytes = self.exact(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn exact(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let rest = &self.data[self.position..];
        if len == 0 {
            return Ok(&[]);
        }
        if rest.is_empty() {
            return Err(DecodeError::Eof);
        }
        if rest.len() < len {
            return Err(DecodeError::UnexpectedEof);
        }
        self.position += len;
        Ok(&rest[..len])
    }
}

#[cfg(test)]
mod tests;
