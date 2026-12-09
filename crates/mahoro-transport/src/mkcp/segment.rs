//! mKCP segments carried inside an authenticated datagram.

use std::io;

use bytes::{Buf, BufMut, Bytes};

const COMMAND_ACK: u8 = 0;
const COMMAND_DATA: u8 = 1;
pub const COMMAND_TERMINATE: u8 = 2;
pub const COMMAND_PING: u8 = 3;
pub const OPTION_CLOSE: u8 = 1;
pub const DATA_OVERHEAD: usize = 18;
const ACK_OVERHEAD: usize = 17;
const CONTROL_SIZE: usize = 16;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Segment {
    pub conversation: u16,
    pub options: u8,
    pub payload: Payload,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Payload {
    Data {
        timestamp: u32,
        number: u32,
        sending_next: u32,
        bytes: Bytes,
    },
    Ack {
        receiving_window: u32,
        receiving_next: u32,
        timestamp: u32,
        numbers: Vec<u32>,
    },
    Control {
        command: u8,
        sending_next: u32,
        receiving_next: u32,
        peer_rto: u32,
    },
}

impl Segment {
    pub(super) fn encoded_len(&self) -> io::Result<usize> {
        let length = match &self.payload {
            Payload::Data { bytes, .. } if u16::try_from(bytes.len()).is_ok() => {
                DATA_OVERHEAD + bytes.len()
            }
            Payload::Ack { numbers, .. } if u8::try_from(numbers.len()).is_ok() => {
                ACK_OVERHEAD + numbers.len() * 4
            }
            Payload::Control { command, .. } if *command >= COMMAND_TERMINATE => CONTROL_SIZE,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid mKCP segment",
                ));
            }
        };
        Ok(length)
    }

    pub(super) fn write(&self, output: &mut Vec<u8>) {
        output.put_u16(self.conversation);
        output.put_u8(match &self.payload {
            Payload::Data { .. } => COMMAND_DATA,
            Payload::Ack { .. } => COMMAND_ACK,
            Payload::Control { command, .. } => *command,
        });
        output.put_u8(self.options);
        match &self.payload {
            Payload::Data {
                timestamp,
                number,
                sending_next,
                bytes,
            } => {
                output.put_u32(*timestamp);
                output.put_u32(*number);
                output.put_u32(*sending_next);
                output.put_u16(bytes.len() as u16);
                output.extend_from_slice(bytes);
            }
            Payload::Ack {
                receiving_window,
                receiving_next,
                timestamp,
                numbers,
            } => {
                output.put_u32(*receiving_window);
                output.put_u32(*receiving_next);
                output.put_u32(*timestamp);
                output.put_u8(numbers.len() as u8);
                for number in numbers {
                    output.put_u32(*number);
                }
            }
            Payload::Control {
                sending_next,
                receiving_next,
                peer_rto,
                ..
            } => {
                output.put_u32(*sending_next);
                output.put_u32(*receiving_next);
                output.put_u32(*peer_rto);
            }
        }
    }

    pub(super) fn read(input: &mut &[u8]) -> Option<Self> {
        let conversation = input.try_get_u16().ok()?;
        let command = input.try_get_u8().ok()?;
        let options = input.try_get_u8().ok()?;
        let a = input.try_get_u32().ok()?;
        let b = input.try_get_u32().ok()?;
        let c = input.try_get_u32().ok()?;
        let payload = match command {
            COMMAND_DATA => {
                let length = usize::from(input.try_get_u16().ok()?);
                let (bytes, next) = input.split_at_checked(length)?;
                *input = next;
                Payload::Data {
                    timestamp: a,
                    number: b,
                    sending_next: c,
                    bytes: Bytes::copy_from_slice(bytes),
                }
            }
            COMMAND_ACK => {
                let length = usize::from(input.try_get_u8().ok()?) * 4;
                let (numbers, next) = input.split_at_checked(length)?;
                *input = next;
                let numbers = numbers
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .copied()
                    .map(u32::from_be_bytes)
                    .collect();
                Payload::Ack {
                    receiving_window: a,
                    receiving_next: b,
                    timestamp: c,
                    numbers,
                }
            }
            command => Payload::Control {
                command,
                sending_next: a,
                receiving_next: b,
                peer_rto: c,
            },
        };
        Some(Self {
            conversation,
            options,
            payload,
        })
    }
}
