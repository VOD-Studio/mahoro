use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::invalid;

pub const CHANGE_CIPHER_SPEC: u8 = 20;
pub const ALERT: u8 = 21;
pub const HANDSHAKE: u8 = 22;
pub const APPLICATION_DATA: u8 = 23;
pub const MAX_RECORD_PAYLOAD: usize = 16_384;
const HEADER_LEN: usize = 5;

/// A complete TLS record, retaining its original header and payload for forwarding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record(Vec<u8>);

impl Record {
    pub fn new(kind: u8, version: [u8; 2], payload: &[u8]) -> io::Result<Self> {
        let mut record = Self::with_size(kind, version, payload.len())?;
        record.payload_mut().copy_from_slice(payload);
        Ok(record)
    }

    pub(super) fn with_size(kind: u8, version: [u8; 2], size: usize) -> io::Result<Self> {
        if size > MAX_RECORD_PAYLOAD {
            return Err(invalid("tlsmirror: tls record is too large"));
        }
        let mut wire = vec![0; HEADER_LEN + size];
        wire[0] = kind;
        wire[1..3].copy_from_slice(&version);
        wire[3..5].copy_from_slice(&(size as u16).to_be_bytes());
        Ok(Self(wire))
    }

    #[must_use]
    pub fn kind(&self) -> u8 {
        self.0[0]
    }

    #[must_use]
    pub fn version(&self) -> [u8; 2] {
        [self.0[1], self.0[2]]
    }

    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.0[HEADER_LEN..]
    }

    pub fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.0[HEADER_LEN..]
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub async fn write(&self, output: &mut (impl AsyncWrite + Unpin + ?Sized)) -> io::Result<()> {
        output.write_all(self.as_bytes()).await?;
        output.flush().await
    }
}

fn record_length(header: &[u8]) -> io::Result<usize> {
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if length > MAX_RECORD_PAYLOAD {
        return Err(invalid("tlsmirror: tls record is too large"));
    }
    Ok(HEADER_LEN + length)
}

/// Streaming record reader that preserves partial bytes across cancellation or fallback.
#[derive(Default)]
pub struct RecordReader {
    bytes: Vec<u8>,
    filled: usize,
}

impl RecordReader {
    /// End-of-input before a new header or body returns `None`. The caller can recover
    /// the bytes already read with `take_partial`.
    pub async fn read(
        &mut self,
        input: &mut (impl AsyncRead + Unpin + ?Sized),
    ) -> io::Result<Option<Record>> {
        if self.bytes.is_empty() {
            self.bytes.resize(HEADER_LEN, 0);
        }
        if self.filled < HEADER_LEN && !self.fill(input, 0).await? {
            return Ok(None);
        }
        if self.bytes.len() == HEADER_LEN {
            self.bytes.resize(record_length(&self.bytes)?, 0);
        }
        if !self.fill(input, HEADER_LEN).await? {
            return Ok(None);
        }
        self.filled = 0;
        Ok(Some(Record(std::mem::take(&mut self.bytes))))
    }

    async fn fill(
        &mut self,
        input: &mut (impl AsyncRead + Unpin + ?Sized),
        start: usize,
    ) -> io::Result<bool> {
        while self.filled < self.bytes.len() {
            let count = input.read(&mut self.bytes[self.filled..]).await?;
            if count == 0 {
                return if self.filled == start {
                    Ok(false)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            }
            self.filled += count;
        }
        Ok(true)
    }

    pub fn take_partial(&mut self) -> Vec<u8> {
        self.bytes.truncate(std::mem::take(&mut self.filled));
        std::mem::take(&mut self.bytes)
    }
}

#[derive(Debug)]
pub enum HandshakePrefix {
    /// The total number of bytes needed to continue parsing.
    Need(usize),
    /// The first record, excluding any following TLS bytes.
    Complete(Record),
}

pub fn peek_first_handshake(input: &[u8]) -> io::Result<HandshakePrefix> {
    if input.len() < HEADER_LEN {
        return Ok(HandshakePrefix::Need(HEADER_LEN));
    }
    if input[0] != HANDSHAKE {
        return Err(invalid("tlsmirror: unexpected first tls record type"));
    }
    if !matches!([input[1], input[2]], [1 | 2, _] | [3, 0..=3]) {
        return Err(invalid("tlsmirror: unexpected first tls record version"));
    }
    let length = record_length(input)?;
    match input.get(..length) {
        Some(wire) => Ok(HandshakePrefix::Complete(Record(wire.to_vec()))),
        None => Ok(HandshakePrefix::Need(length)),
    }
}

pub fn client_random(fragment: &[u8]) -> io::Result<[u8; 32]> {
    if fragment.len() < 38 || fragment[0] != 1 {
        return Err(invalid("tlsmirror: invalid client hello"));
    }
    let mut random = [0; 32];
    random.copy_from_slice(&fragment[6..38]);
    Ok(random)
}

pub fn server_hello(fragment: &[u8]) -> io::Result<([u8; 32], u16)> {
    if fragment.len() < 41 || fragment[0] != 2 {
        return Err(invalid("tlsmirror: invalid server hello"));
    }
    let offset = 39 + usize::from(fragment[38]);
    let Some(suite) = fragment.get(offset..offset + 2) else {
        return Err(invalid("tlsmirror: invalid server hello session id"));
    };
    let mut random = [0; 32];
    random.copy_from_slice(&fragment[6..38]);
    Ok((random, u16::from_be_bytes([suite[0], suite[1]])))
}

#[must_use]
pub fn has_zero_explicit_nonce(payload: &[u8]) -> bool {
    payload.first_chunk::<8>() == Some(&[0; 8])
}
