//! OpenVPN control packet fields and length-prefixed TCP packets.

pub mod acknowledgments;
pub mod async_client;
mod async_control;
pub mod async_tcp_control;
pub mod async_udp_control;
pub mod cipher_policy;
pub mod client_config;
pub mod client_control;
pub mod client_options;
pub mod client_tls;
pub mod data_aead;
pub mod data_cbc;
pub mod data_channel;
mod data_epoch;
pub mod data_epochs;
pub mod data_payload;
pub mod key_method;
pub mod negotiation;
pub mod push;
pub mod receive_window;
pub mod replay;
pub mod tcp_control;
pub mod tls_auth;
pub mod tls_crypt;
pub mod tls_crypt_v2;
pub mod transmit;
pub mod udp_control;

use std::io;

const MAX_ACK_IDS: usize = 8;
const KEY_ID_MASK: u8 = 0x07;
const OPCODE_SHIFT: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ControlOpcode {
    HardResetClientV1 = 1,
    HardResetServerV1 = 2,
    SoftReset = 3,
    Control = 4,
    Ack = 5,
    HardResetClientV2 = 7,
    HardResetServerV2 = 8,
    HardResetClientV3 = 10,
    WrappedClientKey = 11,
}

impl TryFrom<u8> for ControlOpcode {
    type Error = io::Error;

    fn try_from(code: u8) -> io::Result<Self> {
        match code {
            1 => Ok(Self::HardResetClientV1),
            2 => Ok(Self::HardResetServerV1),
            3 => Ok(Self::SoftReset),
            4 => Ok(Self::Control),
            5 => Ok(Self::Ack),
            7 => Ok(Self::HardResetClientV2),
            8 => Ok(Self::HardResetServerV2),
            10 => Ok(Self::HardResetClientV3),
            11 => Ok(Self::WrappedClientKey),
            _ => Err(invalid("not an OpenVPN control opcode")),
        }
    }
}

pub type SessionId = [u8; 8];

#[derive(Debug, PartialEq, Eq)]
pub struct ControlPacket<'a> {
    pub opcode: ControlOpcode,
    pub key_id: u8,
    pub local_session: SessionId,
    pub ack_ids: Vec<u32>,
    pub ack_remote_session: SessionId,
    pub message_id: u32,
    pub payload: &'a [u8],
}

impl<'a> ControlPacket<'a> {
    /// Appends a control header and body before control-channel protection.
    pub fn append(&self, output: &mut Vec<u8>) -> io::Result<()> {
        if self.ack_ids.len() > MAX_ACK_IDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("too many ack ids: {}", self.ack_ids.len()),
            ));
        }
        output.push((self.opcode as u8) << OPCODE_SHIFT | (self.key_id & KEY_ID_MASK));
        output.extend_from_slice(&self.local_session);
        output.push(self.ack_ids.len() as u8);
        for id in &self.ack_ids {
            output.extend_from_slice(&id.to_be_bytes());
        }
        if !self.ack_ids.is_empty() {
            output.extend_from_slice(&self.ack_remote_session);
        }
        if self.opcode != ControlOpcode::Ack {
            output.extend_from_slice(&self.message_id.to_be_bytes());
            output.extend_from_slice(self.payload);
        }
        Ok(())
    }

    /// Reads one complete control packet after control-channel protection is removed.
    pub fn decode(packet: &'a [u8]) -> io::Result<Self> {
        let ([code, local @ .., count], body) = packet
            .split_first_chunk::<10>()
            .ok_or_else(|| invalid("control packet too short"))?;
        let opcode = ControlOpcode::try_from(code >> OPCODE_SHIFT)?;
        let count = usize::from(*count);
        if count > MAX_ACK_IDS {
            return Err(invalid("control ack array exceeds 8 entries"));
        }
        let (ack_bytes, mut remaining) = body
            .split_at_checked(count * 4)
            .ok_or_else(|| invalid("control ack array truncated"))?;
        let ack_ids = ack_bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|ack| u32::from_be_bytes(*ack))
            .collect();
        let mut ack_remote_session = [0; 8];
        if count != 0 {
            let (session, rest) = remaining
                .split_first_chunk::<8>()
                .ok_or_else(|| invalid("control ack remote session truncated"))?;
            ack_remote_session = *session;
            remaining = rest;
        }
        let (message_id, payload) = if opcode == ControlOpcode::Ack {
            if !remaining.is_empty() {
                return Err(invalid("ack packet has trailing payload"));
            }
            (0, remaining)
        } else {
            let (id, payload) = remaining
                .split_first_chunk::<4>()
                .ok_or_else(|| invalid("control message id truncated"))?;
            (u32::from_be_bytes(*id), payload)
        };
        Ok(Self {
            opcode,
            key_id: code & KEY_ID_MASK,
            local_session: *local,
            ack_ids,
            ack_remote_session,
            message_id,
            payload,
        })
    }
}

/// Appends the outer TCP length prefix followed by a complete OpenVPN packet.
pub fn append_tcp_packet(output: &mut Vec<u8>, packet: &[u8]) -> io::Result<()> {
    let length = u16::try_from(packet.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("openvpn TCP packet too large: {}", packet.len()),
        )
    })?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(packet);
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub struct TcpPacket<'a> {
    pub payload: &'a [u8],
    pub remaining: &'a [u8],
}

/// Returns one complete packet and any bytes that follow it.
pub fn decode_tcp_packet(input: &[u8]) -> io::Result<Option<TcpPacket<'_>>> {
    let Some((length, body)) = input.split_first_chunk::<2>() else {
        return Ok(None);
    };
    let length = usize::from(u16::from_be_bytes(*length));
    if length == 0 {
        return Err(invalid("empty openvpn TCP packet"));
    }
    Ok(body
        .split_at_checked(length)
        .map(|(payload, remaining)| TcpPacket { payload, remaining }))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
