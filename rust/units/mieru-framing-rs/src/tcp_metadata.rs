//! Mieru TCP metadata after decryption, for session controls and normal data.

use std::io;

pub const METADATA_LEN: usize = 32;
pub const MAX_SESSION_PAYLOAD: u16 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionControl {
    OpenRequest = 2,
    OpenResponse = 3,
    CloseRequest = 4,
    CloseResponse = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DataDirection {
    ClientToServer = 6,
    ServerToClient = 7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentKind {
    Session {
        control: SessionControl,
        status: u8,
    },
    Data {
        direction: DataDirection,
        acknowledged_before: u32,
        receive_window: u16,
        fragment: u8,
        prefix_padding: u8,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpMetadata {
    /// Unix epoch time in whole minutes, supplied by the transport clock.
    pub minute: u32,
    pub session_id: u32,
    pub sequence: u32,
    /// Plaintext payload length before encryption.
    pub payload_len: u16,
    pub suffix_padding: u8,
    pub kind: SegmentKind,
}

impl TcpMetadata {
    /// Returns the ordinary TCP padding preceding an encrypted data payload.
    #[must_use]
    pub const fn prefix_padding(&self) -> u8 {
        match self.kind {
            SegmentKind::Session { .. } => 0,
            SegmentKind::Data { prefix_padding, .. } => prefix_padding,
        }
    }

    #[must_use]
    pub fn encode(&self) -> [u8; METADATA_LEN] {
        let mut wire = [0; METADATA_LEN];
        wire[2..6].copy_from_slice(&self.minute.to_be_bytes());
        wire[6..10].copy_from_slice(&self.session_id.to_be_bytes());
        wire[10..14].copy_from_slice(&self.sequence.to_be_bytes());

        match self.kind {
            SegmentKind::Session { control, status } => {
                wire[0] = control as u8;
                wire[14] = status;
                wire[15..17].copy_from_slice(&self.payload_len.to_be_bytes());
                wire[17] = self.suffix_padding;
            }
            SegmentKind::Data {
                direction,
                acknowledged_before,
                receive_window,
                fragment,
                prefix_padding,
            } => {
                wire[0] = direction as u8;
                wire[14..18].copy_from_slice(&acknowledged_before.to_be_bytes());
                wire[18..20].copy_from_slice(&receive_window.to_be_bytes());
                wire[20] = fragment;
                wire[21] = prefix_padding;
                wire[22..24].copy_from_slice(&self.payload_len.to_be_bytes());
                wire[24] = self.suffix_padding;
            }
        }

        wire
    }

    /// Decodes a complete, decrypted header using the caller's receive clock.
    pub fn decode(wire: &[u8; METADATA_LEN], current_minute: u32) -> io::Result<Self> {
        let (kind, payload_len, suffix_padding) = match wire[0] {
            opcode @ 2..=5 => {
                let control = match opcode {
                    2 => SessionControl::OpenRequest,
                    3 => SessionControl::OpenResponse,
                    4 => SessionControl::CloseRequest,
                    _ => SessionControl::CloseResponse,
                };
                let payload_len = u16::from_be_bytes([wire[15], wire[16]]);
                if payload_len > MAX_SESSION_PAYLOAD {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Mieru session payload exceeds 1024 bytes",
                    ));
                }
                (
                    SegmentKind::Session {
                        control,
                        status: wire[14],
                    },
                    payload_len,
                    wire[17],
                )
            }
            opcode @ 6..=7 => {
                let direction = if opcode == 6 {
                    DataDirection::ClientToServer
                } else {
                    DataDirection::ServerToClient
                };
                let kind = SegmentKind::Data {
                    direction,
                    acknowledged_before: u32::from_be_bytes(wire[14..18].try_into().unwrap()),
                    receive_window: u16::from_be_bytes([wire[18], wire[19]]),
                    fragment: wire[20],
                    prefix_padding: wire[21],
                };
                (kind, u16::from_be_bytes([wire[22], wire[23]]), wire[24])
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unrecognized ordinary Mieru TCP segment",
                ));
            }
        };
        let minute = u32::from_be_bytes(wire[2..6].try_into().unwrap());
        if minute.abs_diff(current_minute) > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Mieru timestamp",
            ));
        }
        Ok(Self {
            minute,
            session_id: u32::from_be_bytes(wire[6..10].try_into().unwrap()),
            sequence: u32::from_be_bytes(wire[10..14].try_into().unwrap()),
            payload_len,
            suffix_padding,
            kind,
        })
    }
}
