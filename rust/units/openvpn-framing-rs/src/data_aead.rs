//! AEAD-protected OpenVPN data packets for one negotiated key epoch.

mod cipher;

use std::io;

use cipher::Direction;
pub use cipher::Suite;

use crate::key_method::SessionKeys;
use crate::{KEY_ID_MASK, OPCODE_SHIFT, invalid};

const DATA_V1: u8 = 6;
const DATA_V2: u8 = 9;
const PEER_ID_UNSET: u32 = 0x00ff_ffff;
const TAG_SIZE: usize = 16;
const REKEY_THRESHOLD: u32 = 0xff00_0000;

pub(crate) fn is_data_packet(packet: &[u8]) -> bool {
    packet
        .first()
        .is_some_and(|code| matches!(code >> OPCODE_SHIFT, DATA_V1 | DATA_V2))
}

pub struct DataChannel {
    send: Direction,
    receive: Direction,
    key_id: u8,
    peer_id: u32,
    send_id: u32,
    highest: u32,
    received: u64,
}

impl DataChannel {
    pub fn new(
        keys: &SessionKeys,
        suite: Suite,
        peer_id: Option<u32>,
        key_id: u8,
    ) -> io::Result<Self> {
        let peer_id = peer_id.unwrap_or(PEER_ID_UNSET);
        if peer_id > PEER_ID_UNSET {
            return Err(invalid("invalid OpenVPN data peer ID"));
        }
        Ok(Self {
            send: Direction::new(suite, &keys.send)?,
            receive: Direction::new(suite, &keys.receive)?,
            key_id: key_id & KEY_ID_MASK,
            peer_id,
            send_id: 0,
            highest: 0,
            received: 0,
        })
    }

    pub fn encrypt(&mut self, body: &[u8]) -> io::Result<Vec<u8>> {
        if self.send_id >= REKEY_THRESHOLD {
            return Err(io::Error::other(
                "OpenVPN data packet ID reached rekey threshold",
            ));
        }
        self.send_id += 1;
        let id = self.send_id.to_be_bytes();
        let mut output = Vec::with_capacity(8 + TAG_SIZE + body.len());
        let header_len = if self.peer_id == PEER_ID_UNSET {
            output.push((DATA_V1 << OPCODE_SHIFT) | self.key_id);
            1
        } else {
            output.push((DATA_V2 << OPCODE_SHIFT) | self.key_id);
            output.extend_from_slice(&self.peer_id.to_be_bytes()[1..]);
            4
        };
        output.extend_from_slice(&id);
        output.resize(output.len() + TAG_SIZE, 0);
        output.extend_from_slice(body);
        let (header, encrypted) = output.split_at_mut(header_len + 4);
        let (tag, encrypted) = encrypted.split_at_mut(TAG_SIZE);
        let aad = if header_len == 1 {
            &header[1..]
        } else {
            header
        };
        tag.copy_from_slice(&self.send.seal(&id, aad, encrypted)?);
        Ok(output)
    }

    pub fn decrypt(&mut self, packet: &[u8]) -> io::Result<Vec<u8>> {
        let code = *packet
            .first()
            .ok_or_else(|| invalid("OpenVPN data packet too short"))?;
        if code & KEY_ID_MASK != self.key_id {
            return Err(invalid("OpenVPN data packet key ID mismatch"));
        }
        let header_len = match code >> OPCODE_SHIFT {
            DATA_V1 => 1,
            DATA_V2 => 4,
            _ => return Err(invalid("not an OpenVPN data packet")),
        };
        let (header, encrypted) = packet
            .split_at_checked(header_len + 4)
            .ok_or_else(|| invalid("OpenVPN data packet too short"))?;
        let (tag, encrypted) = encrypted
            .split_first_chunk::<TAG_SIZE>()
            .filter(|(_, encrypted)| !encrypted.is_empty())
            .ok_or_else(|| invalid("OpenVPN data packet too short"))?;
        let id = header.last_chunk::<4>().expect("fixed packet ID");
        let aad = if header_len == 1 {
            &header[1..]
        } else {
            header
        };
        let mut body = encrypted.to_vec();
        self.receive.open(id, aad, tag, &mut body)?;
        self.accept_id(u32::from_be_bytes(*id))?;
        Ok(body)
    }

    fn accept_id(&mut self, id: u32) -> io::Result<()> {
        if self.received == 0 || id > self.highest {
            let shift = id - self.highest;
            self.received = self.received.checked_shl(shift).unwrap_or(0) | 1;
            self.highest = id;
            return Ok(());
        }
        let offset = self.highest - id;
        let mask = 1u64
            .checked_shl(offset)
            .filter(|mask| self.received & mask == 0)
            .ok_or_else(|| invalid("OpenVPN data packet replay"))?;
        self.received |= mask;
        Ok(())
    }
}
