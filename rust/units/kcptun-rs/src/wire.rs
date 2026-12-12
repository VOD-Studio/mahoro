//! Standard KCP segments inside the session's UDP packet envelope.

use std::num::TryFromIntError;

pub const HEADER_LEN: usize = 24;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Command {
    Push = 81,
    Ack = 82,
    WindowAsk = 83,
    WindowTell = 84,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Segment<'a> {
    pub conversation: u32,
    pub command: Command,
    pub fragment: u8,
    pub receiving_window: u16,
    pub timestamp: u32,
    pub sequence: u32,
    pub unacknowledged: u32,
    pub payload: &'a [u8],
}

impl<'a> Segment<'a> {
    /// Append this segment to a packet, which can contain multiple segments.
    pub fn encode(&self, packet: &mut Vec<u8>) -> Result<(), TryFromIntError> {
        let length = u32::try_from(self.payload.len())?;
        packet.extend_from_slice(&self.conversation.to_le_bytes());
        packet.push(self.command as u8);
        packet.push(self.fragment);
        packet.extend_from_slice(&self.receiving_window.to_le_bytes());
        packet.extend_from_slice(&self.timestamp.to_le_bytes());
        packet.extend_from_slice(&self.sequence.to_le_bytes());
        packet.extend_from_slice(&self.unacknowledged.to_le_bytes());
        packet.extend_from_slice(&length.to_le_bytes());
        packet.extend_from_slice(self.payload);
        Ok(())
    }

    /// Read one segment and advance to the next segment on success.
    pub fn decode(packet: &mut &'a [u8]) -> Option<Self> {
        let (header, rest) = packet.split_first_chunk::<HEADER_LEN>()?;
        let read_u32 = |offset| u32::from_le_bytes(*header[offset..].first_chunk().unwrap());
        let command = match header[4] {
            81 => Command::Push,
            82 => Command::Ack,
            83 => Command::WindowAsk,
            84 => Command::WindowTell,
            _ => return None,
        };
        let length = usize::try_from(read_u32(20)).ok()?;
        let (payload, rest) = rest.split_at_checked(length)?;
        *packet = rest;
        Some(Self {
            conversation: read_u32(0),
            command,
            fragment: header[5],
            receiving_window: u16::from_le_bytes([header[6], header[7]]),
            timestamp: read_u32(8),
            sequence: read_u32(12),
            unacknowledged: read_u32(16),
            payload,
        })
    }
}
