//! Ordinary UDP metadata and authenticated, payload-free datagrams.
//!
//! A datagram receiver must check the peer and enforce replay admission using
//! the authenticated nonce prefix before delivering a record to a session.

use std::io;

use chacha20poly1305::{AeadInOut, XChaCha20Poly1305};

use crate::tcp_carrier::{
    INITIAL_HEADER_LEN, NONCE_LEN, TAG_LEN, authentication_error, current_cipher, decrypt_header,
    make_nonce,
};
use crate::tcp_metadata::{DataDirection, METADATA_LEN, SegmentKind, TcpMetadata};

const REPLAY_PREFIX_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramMetadata {
    Segment(TcpMetadata),
    Ack(AckMetadata),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckMetadata {
    pub minute: u32,
    pub session_id: u32,
    pub sequence: u32,
    pub direction: DataDirection,
    pub acknowledged_before: u32,
    pub receive_window: u16,
    pub prefix_padding: u8,
    pub suffix_padding: u8,
}

impl DatagramMetadata {
    pub fn encode(self) -> [u8; METADATA_LEN] {
        match self {
            Self::Segment(segment) => segment.encode(),
            Self::Ack(ack) => {
                let mut header = TcpMetadata {
                    minute: ack.minute,
                    session_id: ack.session_id,
                    sequence: ack.sequence,
                    payload_len: 0,
                    suffix_padding: ack.suffix_padding,
                    kind: SegmentKind::Data {
                        direction: ack.direction,
                        acknowledged_before: ack.acknowledged_before,
                        receive_window: ack.receive_window,
                        fragment: 0,
                        prefix_padding: ack.prefix_padding,
                    },
                }
                .encode();
                header[0] = match ack.direction {
                    DataDirection::ClientToServer => 8,
                    DataDirection::ServerToClient => 9,
                };
                header
            }
        }
    }

    pub fn decode(header: &[u8; METADATA_LEN], now: u32) -> io::Result<Self> {
        let direction = match header[0] {
            8 => DataDirection::ClientToServer,
            9 => DataDirection::ServerToClient,
            _ => return TcpMetadata::decode(header, now).map(Self::Segment),
        };
        let mut shared = *header;
        shared[0] = direction as u8;
        let segment = TcpMetadata::decode(&shared, now)?;
        let SegmentKind::Data {
            acknowledged_before,
            receive_window,
            fragment: 0,
            prefix_padding,
            ..
        } = segment.kind
        else {
            return Err(invalid_lengths());
        };
        if segment.payload_len != 0 {
            return Err(invalid_lengths());
        }
        Ok(Self::Ack(AckMetadata {
            minute: segment.minute,
            session_id: segment.session_id,
            sequence: segment.sequence,
            direction,
            acknowledged_before,
            receive_window,
            prefix_padding,
            suffix_padding: segment.suffix_padding,
        }))
    }

    fn empty_padding(self) -> io::Result<(usize, usize)> {
        let (prefix, suffix) = match self {
            Self::Segment(segment) if segment.payload_len != 0 => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "payload-bearing Mieru UDP records are unavailable",
                ));
            }
            Self::Segment(segment) => (segment.prefix_padding(), segment.suffix_padding),
            Self::Ack(ack) => (ack.prefix_padding, ack.suffix_padding),
        };
        Ok((usize::from(prefix), usize::from(suffix)))
    }
}

/// A stateless header codec pinned to a known account and selected key epoch.
pub struct HeaderCodec {
    username: Box<str>,
    cipher: XChaCha20Poly1305,
}

pub struct DecodedHeader<'a> {
    pub metadata: DatagramMetadata,
    pub prefix_padding: &'a [u8],
    pub suffix_padding: &'a [u8],
    pub replay_prefix: [u8; REPLAY_PREFIX_LEN],
}

impl HeaderCodec {
    pub fn new(username: &str, password: &[u8], key_minute: u32) -> io::Result<Self> {
        Ok(Self {
            username: username.into(),
            cipher: current_cipher(username, password, key_minute)?,
        })
    }

    /// Encodes payload-free records using a fresh nonce for each datagram.
    pub fn encode(
        &self,
        metadata: DatagramMetadata,
        prefix: &[u8],
        suffix: &[u8],
    ) -> io::Result<Vec<u8>> {
        if metadata.empty_padding()? != (prefix.len(), suffix.len()) {
            return Err(invalid_lengths());
        }
        let nonce = make_nonce(&self.username)?;
        let mut header = metadata.encode();
        let tag = self
            .cipher
            .encrypt_inout_detached((&nonce).into(), b"", header.as_mut_slice().into())
            .map_err(|_| authentication_error())?;
        let mut datagram =
            Vec::with_capacity(NONCE_LEN + METADATA_LEN + TAG_LEN + prefix.len() + suffix.len());
        datagram.extend_from_slice(&nonce);
        datagram.extend_from_slice(&header);
        datagram.extend_from_slice(&tag);
        datagram.extend_from_slice(prefix);
        datagram.extend_from_slice(suffix);
        Ok(datagram)
    }

    /// Authenticates and validates a complete payload-free datagram.
    pub fn decode<'a>(
        &self,
        datagram: &'a [u8],
        current_minute: u32,
    ) -> io::Result<DecodedHeader<'a>> {
        if datagram.len() < INITIAL_HEADER_LEN {
            return Err(invalid_lengths());
        }
        let (nonce, ciphertext) = datagram
            .split_first_chunk::<NONCE_LEN>()
            .ok_or_else(invalid_lengths)?;
        let metadata = DatagramMetadata::decode(
            &decrypt_header(&self.cipher, nonce, ciphertext)?,
            current_minute,
        )?;
        let (prefix, suffix) = metadata.empty_padding()?;
        if datagram.len() != INITIAL_HEADER_LEN + prefix + suffix {
            return Err(invalid_lengths());
        }
        let (prefix_padding, suffix_padding) = datagram[INITIAL_HEADER_LEN..].split_at(prefix);
        let replay_prefix = *nonce
            .first_chunk::<REPLAY_PREFIX_LEN>()
            .ok_or_else(invalid_lengths)?;
        Ok(DecodedHeader {
            metadata,
            prefix_padding,
            suffix_padding,
            replay_prefix,
        })
    }
}

fn invalid_lengths() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid Mieru UDP datagram lengths",
    )
}
