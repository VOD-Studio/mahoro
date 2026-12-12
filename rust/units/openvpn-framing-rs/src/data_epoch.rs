use std::io;

use crate::push::PEER_ID_UNSET;
use crate::{KEY_ID_MASK, OPCODE_SHIFT, invalid};

const DATA_V1: u8 = 6;
const DATA_V2: u8 = 9;
const REKEY_THRESHOLD: u32 = 0xff00_0000;

pub(crate) fn is_data_packet(packet: &[u8]) -> bool {
    packet
        .first()
        .is_some_and(|code| matches!(code >> OPCODE_SHIFT, DATA_V1 | DATA_V2))
}

pub(crate) struct DataEpoch {
    key_id: u8,
    peer_id: u32,
    send_id: u32,
    highest: u32,
    received: u64,
}

impl DataEpoch {
    pub(crate) fn new(peer_id: Option<u32>, key_id: u8) -> io::Result<Self> {
        let peer_id = peer_id.unwrap_or(PEER_ID_UNSET);
        if peer_id > PEER_ID_UNSET {
            return Err(invalid("invalid OpenVPN data peer ID"));
        }
        Ok(Self {
            peer_id,
            key_id: key_id & KEY_ID_MASK,
            send_id: 0,
            highest: 0,
            received: 0,
        })
    }

    pub(crate) fn next_id(&mut self) -> io::Result<[u8; 4]> {
        if self.send_id >= REKEY_THRESHOLD {
            return Err(io::Error::other(
                "OpenVPN data packet ID reached rekey threshold",
            ));
        }
        self.send_id += 1;
        Ok(self.send_id.to_be_bytes())
    }

    pub(crate) fn append_header(&self, output: &mut Vec<u8>) -> usize {
        if self.peer_id == PEER_ID_UNSET {
            output.push((DATA_V1 << OPCODE_SHIFT) | self.key_id);
            1
        } else {
            output.push((DATA_V2 << OPCODE_SHIFT) | self.key_id);
            output.extend_from_slice(&self.peer_id.to_be_bytes()[1..]);
            4
        }
    }

    pub(crate) fn header_len(&self, packet: &[u8]) -> io::Result<usize> {
        let code = *packet
            .first()
            .ok_or_else(|| invalid("OpenVPN data packet too short"))?;
        if code & KEY_ID_MASK != self.key_id {
            return Err(invalid("OpenVPN data packet key ID mismatch"));
        }
        match code >> OPCODE_SHIFT {
            DATA_V1 => Ok(1),
            DATA_V2 => Ok(4),
            _ => Err(invalid("not an OpenVPN data packet")),
        }
    }

    pub(crate) fn accept_id(&mut self, id: u32) -> io::Result<()> {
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
