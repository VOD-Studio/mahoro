//! Datagram encoding for the mKCP transport in `reference/mihomo/transport/mkcp`.

mod header;
mod segment;
mod session;
mod stream;

use std::io;

use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit};
use sha2::{Digest, Sha256};

use crate::fnv1a_32;

use header::Header;
pub use segment::{COMMAND_PING, COMMAND_TERMINATE, DATA_OVERHEAD, OPTION_CLOSE, Payload, Segment};
pub use stream::{Config, Datagram, Listener, Stream};
pub(crate) use stream::{DatagramReply, RelayedPacket};

const CHECKSUM_OVERHEAD: usize = 6;
const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;

enum Security {
    Checksum,
    Gcm(Box<Aes128Gcm>),
}

/// Encodes outgoing segments and decodes incoming datagrams using one mKCP configuration.
pub struct PacketCodec {
    header: Header,
    security: Security,
}

impl PacketCodec {
    #[must_use]
    pub fn new(seed: &str, header: &str) -> Self {
        let security = if seed.is_empty() {
            Security::Checksum
        } else {
            let digest = Sha256::digest(seed.as_bytes());
            let key = digest
                .first_chunk::<16>()
                .expect("SHA-256 output contains 32 bytes");
            Security::Gcm(Box::new(Aes128Gcm::new(&(*key).into())))
        };
        Self {
            header: Header::new(header),
            security,
        }
    }

    /// Number of bytes added to a segment on the wire.
    #[must_use]
    pub fn overhead(&self) -> usize {
        self.header.len()
            + match self.security {
                Security::Checksum => CHECKSUM_OVERHEAD,
                Security::Gcm(_) => NONCE_SIZE + TAG_SIZE,
            }
    }

    pub fn seal(&mut self, segment: &Segment) -> io::Result<Vec<u8>> {
        let nonce = match self.security {
            Security::Checksum => [0; NONCE_SIZE],
            Security::Gcm(_) => rand::random(),
        };
        self.seal_with_nonce(segment, nonce)
    }

    fn seal_with_nonce(
        &mut self,
        segment: &Segment,
        nonce: [u8; NONCE_SIZE],
    ) -> io::Result<Vec<u8>> {
        let length = segment.encoded_len()?;
        let mut packet = Vec::with_capacity(self.overhead() + length);
        self.header.write(&mut packet);
        let start = packet.len();
        match &self.security {
            Security::Checksum => {
                let length = u16::try_from(length).map_err(|_| io::ErrorKind::InvalidInput)?;
                packet.extend_from_slice(&[0; 4]);
                packet.extend_from_slice(&length.to_be_bytes());
                segment.write(&mut packet);
                let body = &mut packet[start..];
                let checksum = fnv1a_32(&body[4..]);
                body[..4].copy_from_slice(&checksum.to_be_bytes());
                for index in 4..body.len() {
                    body[index] ^= body[index - 4];
                }
            }
            Security::Gcm(cipher) => {
                packet.extend_from_slice(&nonce);
                let body = packet.len();
                segment.write(&mut packet);
                let tag = cipher
                    .encrypt_inout_detached(&nonce.into(), b"", (&mut packet[body..]).into())
                    .map_err(io::Error::other)?;
                packet.extend_from_slice(&tag);
            }
        }
        Ok(packet)
    }

    /// Opens a datagram in place and returns its complete segments in wire order.
    pub fn open(&self, packet: &mut [u8]) -> Vec<Segment> {
        let Some(mut body) = self.open_payload(packet) else {
            return Vec::new();
        };
        let mut segments = Vec::new();
        while let Some(segment) = Segment::read(&mut body) {
            segments.push(segment);
        }
        segments
    }

    fn open_payload<'a>(&self, packet: &'a mut [u8]) -> Option<&'a [u8]> {
        if packet.len() <= self.overhead() {
            return None;
        }
        let body = &mut packet[self.header.len()..];
        match &self.security {
            Security::Checksum => {
                for index in (4..body.len()).rev() {
                    body[index] ^= body[index - 4];
                }
                let (prefix, payload) = body.split_first_chunk::<CHECKSUM_OVERHEAD>()?;
                let checksum = u32::from_be_bytes(prefix[..4].try_into().ok()?);
                let length = u16::from_be_bytes([prefix[4], prefix[5]]);
                (usize::from(length) == payload.len() && checksum == fnv1a_32(&body[4..]))
                    .then_some(payload)
            }
            Security::Gcm(cipher) => {
                let (nonce, encrypted) = body.split_first_chunk_mut::<NONCE_SIZE>()?;
                let (payload, tag) = encrypted.split_last_chunk_mut::<TAG_SIZE>()?;
                cipher
                    .decrypt_inout_detached(&(*nonce).into(), b"", payload.into(), &(*tag).into())
                    .ok()?;
                Some(payload)
            }
        }
    }
}

#[cfg(test)]
mod tests;
