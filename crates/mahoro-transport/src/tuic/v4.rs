//! TUIC v4 commands and their wire format (`transport/tuic/v4/protocol.go`).
//!
//! Targets are built as in v5 ([`Address`]), but v4 has no `ATYP_NONE`: every address is written
//! and read with its port, and an unknown type still carries no address bytes. Decoding keeps the
//! reference's reader quirks: the version byte is not checked, and errors distinguish a missing
//! field (`EOF`) from a partial one (`unexpected EOF`).

use std::fmt;

pub use super::v5::{
    ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, AUTHENTICATION_FAILED, AUTHENTICATION_TIMEOUT, Address,
    BAD_COMMAND, PROTOCOL_ERROR,
};
use super::{Reader, Short};

pub mod client;
pub mod server;

pub const VERSION: u8 = 0x04;

pub const AUTHENTICATE: u8 = 0x00;
pub const CONNECT: u8 = 0x01;
pub const PACKET: u8 = 0x02;
pub const DISSOCIATE: u8 = 0x03;
pub const HEARTBEAT: u8 = 0x04;
pub const RESPONSE: u8 = 0xff;

pub const RESPONSE_SUCCEED: u8 = 0x00;
pub const RESPONSE_FAILED: u8 = 0xff;

/// `PacketOverHead`: a packet's header with an IPv6 address.
pub const PACKET_OVERHEAD: usize = 27;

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

impl From<Short> for DecodeError {
    fn from(short: Short) -> Self {
        match short {
            Short::Eof => Self::Eof,
            Short::UnexpectedEof => Self::UnexpectedEof,
        }
    }
}

fn command_name(kind: u8) -> String {
    match kind {
        AUTHENTICATE => "Authenticate".to_owned(),
        CONNECT => "Connect".to_owned(),
        PACKET => "Packet".to_owned(),
        DISSOCIATE => "Dissociate".to_owned(),
        HEARTBEAT => "Heartbeat".to_owned(),
        RESPONSE => "Response".to_owned(),
        _ => format!("UnknowCommand: {kind:#x}"),
    }
}

/// `GenTKN`: the BLAKE3 hash of the configured token.
#[must_use]
pub fn token(token: &str) -> [u8; 32] {
    *blake3::hash(token.as_bytes()).as_bytes()
}

fn encode_address(address: &Address, out: &mut Vec<u8>) {
    out.push(address.kind);
    out.extend_from_slice(&address.addr);
    out.extend_from_slice(&address.port.to_be_bytes());
}

fn decode_address(reader: &mut Reader<'_>) -> Result<Address, DecodeError> {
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
    let port = reader.u16()?;
    Ok(Address { kind, addr, port })
}

/// `Authenticate`: the token's hash from [`token`].
#[must_use]
pub fn authenticate(token: [u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 32);
    out.extend_from_slice(&[VERSION, AUTHENTICATE]);
    out.extend_from_slice(&token);
    out
}

#[must_use]
pub fn connect(address: &Address) -> Vec<u8> {
    let mut out = vec![VERSION, CONNECT];
    encode_address(address, &mut out);
    out
}

#[must_use]
pub fn dissociate(assoc_id: u32) -> Vec<u8> {
    let mut out = vec![VERSION, DISSOCIATE];
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out
}

#[must_use]
pub fn heartbeat() -> Vec<u8> {
    vec![VERSION, HEARTBEAT]
}

/// The server's reply to `Connect`.
#[must_use]
pub fn response(reply: u8) -> Vec<u8> {
    vec![VERSION, RESPONSE, reply]
}

/// `ReadResponse`: the reply code and the bytes used. The type is checked before the reply is
/// read, so a wrong type fails even without it.
pub fn decode_response(data: &[u8]) -> Result<(u8, usize), DecodeError> {
    let mut reader = Reader::new(data);
    reader.byte()?;
    let kind = reader.byte()?;
    if kind != RESPONSE {
        return Err(DecodeError::CommandType(kind));
    }
    let reply = reader.byte()?;
    Ok((reply, reader.position))
}

/// A UDP relay packet. v4 has no fragments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub version: u8,
    pub assoc_id: u32,
    /// The declared payload length; the reference writes it as given.
    pub len: u16,
    pub address: Address,
    pub data: Vec<u8>,
}

impl Packet {
    /// `NewPacket` with the payload length, which the reference truncates to 16 bits.
    #[must_use]
    pub fn new(assoc_id: u32, address: Address, data: Vec<u8>) -> Self {
        Self {
            version: VERSION,
            assoc_id,
            len: data.len() as u16,
            address,
            data,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[self.version, PACKET]);
        out.extend_from_slice(&self.assoc_id.to_be_bytes());
        out.extend_from_slice(&self.len.to_be_bytes());
        encode_address(&self.address, out);
        out.extend_from_slice(&self.data);
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(2 + 4 + 2 + 1 + self.address.addr.len() + 2 + self.data.len());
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
        let assoc_id = reader.u32()?;
        let len = reader.u16()?;
        let address = decode_address(&mut reader)?;
        let data = reader.exact(usize::from(len))?.to_vec();
        let packet = Self {
            version,
            assoc_id,
            len,
            address,
            data,
        };
        Ok((packet, reader.position))
    }
}

#[cfg(test)]
mod tests;
