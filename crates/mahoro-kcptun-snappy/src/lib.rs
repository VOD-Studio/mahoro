//! Snappy framing with one flush per Kcptun write.

mod block;
mod stream;

pub use stream::SnappyIo;

use std::fmt;

const BLOCK_SIZE: usize = 65_536;
const MAX_CHUNK_SIZE: usize = 76_494;
const STREAM_MAGIC: &[u8] = b"sNaPpY";
static CRC_TABLE: [u32; 256] = crc_table();

#[derive(Default)]
pub struct Encoder {
    started: bool,
    compressed: Vec<u8>,
    positions: Vec<u16>,
}

impl Encoder {
    /// Append every chunk for this write, including the initial stream identifier.
    pub fn encode_write(&mut self, input: &[u8], wire: &mut Vec<u8>) {
        if !self.started && !input.is_empty() {
            append_header(wire, 0xff, STREAM_MAGIC.len());
            wire.extend_from_slice(STREAM_MAGIC);
            self.started = true;
        }
        for plain in input.chunks(BLOCK_SIZE) {
            block::compress(plain, &mut self.compressed, &mut self.positions);
            let (kind, payload) = if self.compressed.len() < plain.len() - plain.len() / 8 {
                (0x00, self.compressed.as_slice())
            } else {
                (0x01, plain)
            };
            append_header(wire, kind, 4 + payload.len());
            wire.extend_from_slice(&masked_crc(plain).to_le_bytes());
            wire.extend_from_slice(payload);
        }
    }
}

fn append_header(wire: &mut Vec<u8>, kind: u8, size: usize) {
    wire.push(kind);
    wire.extend_from_slice(&(size as u32).to_le_bytes()[..3]);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    Corrupt,
    Unsupported,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Corrupt => f.write_str("snappy: corrupt input"),
            Self::Unsupported => f.write_str("snappy: unsupported input"),
        }
    }
}

impl std::error::Error for DecodeError {}

#[derive(Default)]
pub struct Decoder {
    started: bool,
    decompressed: Vec<u8>,
}

impl Decoder {
    /// Consume one complete chunk and append its plaintext if it carries data.
    /// An incomplete chunk returns `Ok(false)` and leaves input and output untouched.
    pub fn decode_chunk(
        &mut self,
        wire: &mut &[u8],
        plain: &mut Vec<u8>,
    ) -> Result<bool, DecodeError> {
        let Some((&[kind, low, mid, high], body)) = wire.split_first_chunk::<4>() else {
            return Ok(false);
        };
        if !self.started && kind != 0xff {
            return Err(DecodeError::Corrupt);
        }
        let size = u32::from_le_bytes([low, mid, high, 0]) as usize;
        if size > MAX_CHUNK_SIZE {
            return Err(DecodeError::Unsupported);
        }
        let Some((payload, rest)) = body.split_at_checked(size) else {
            return Ok(false);
        };
        match kind {
            0xff if payload == STREAM_MAGIC => self.started = true,
            0xff => return Err(DecodeError::Corrupt),
            0x00 | 0x01 => {
                let (checksum, data) = payload
                    .split_first_chunk::<4>()
                    .ok_or(DecodeError::Corrupt)?;
                let decoded = if kind == 0x00 {
                    block::decompress(data, &mut self.decompressed)?;
                    self.decompressed.as_slice()
                } else {
                    if data.len() > BLOCK_SIZE {
                        return Err(DecodeError::Corrupt);
                    }
                    data
                };
                if u32::from_le_bytes(*checksum) != masked_crc(decoded) {
                    return Err(DecodeError::Corrupt);
                }
                plain.extend_from_slice(decoded);
            }
            0x80..=0xfe => (),
            _ => return Err(DecodeError::Unsupported),
        }
        *wire = rest;
        Ok(true)
    }
}

const fn crc_table() -> [u32; 256] {
    let mut table = [0; 256];
    let mut index = 0;
    while index < table.len() {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            let polynomial = if value & 1 == 1 { 0x82f6_3b78 } else { 0 };
            value = (value >> 1) ^ polynomial;
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

fn masked_crc(input: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in input {
        crc = CRC_TABLE[(crc as u8 ^ byte) as usize] ^ (crc >> 8);
    }
    (!crc).rotate_right(15).wrapping_add(0xa282_ead8)
}
