//! Authenticated Mieru datagrams and ACK metadata.
//!
//! A datagram receiver must check the peer and enforce replay admission using
//! the authenticated nonce prefix before delivering a record to a session.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

use chacha20poly1305::XChaCha20Poly1305;

use crate::low_entropy::Encoding;
use crate::traffic::TrafficPattern;

use crate::tcp_carrier::{
    INITIAL_HEADER_LEN, NONCE_LEN, TAG_LEN, current_cipher, decrypt_header, nonce_for,
    open_payload, seal_payload,
};
use crate::tcp_metadata::{
    DataDirection, MAX_SESSION_PAYLOAD, METADATA_LEN, SegmentKind, TcpMetadata,
};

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

    fn lengths(self) -> (usize, usize, usize) {
        let (prefix, payload, suffix) = match self {
            Self::Segment(segment) => (
                segment.prefix_padding(),
                segment.payload_len,
                segment.suffix_padding,
            ),
            Self::Ack(ack) => (ack.prefix_padding, 0, ack.suffix_padding),
        };
        (
            usize::from(prefix),
            usize::from(payload),
            usize::from(suffix),
        )
    }

    fn is_control(self) -> bool {
        matches!(
            self,
            Self::Segment(TcpMetadata {
                kind: SegmentKind::Session { .. },
                ..
            })
        )
    }

    fn set_padding(&mut self, prefix: u8, suffix: u8) {
        match self {
            Self::Segment(segment) => {
                segment.suffix_padding = suffix;
                if let SegmentKind::Data {
                    ref mut prefix_padding,
                    ..
                } = segment.kind
                {
                    *prefix_padding = prefix;
                }
            }
            Self::Ack(ack) => {
                ack.prefix_padding = prefix;
                ack.suffix_padding = suffix;
            }
        }
    }
}

/// A stateless datagram cipher pinned to a known account and selected key epoch.
/// Only the nonce prefix policy depends on previously sent datagrams.
pub struct HeaderCodec {
    username: Box<str>,
    cipher: XChaCha20Poly1305,
    sent: AtomicBool,
}

pub struct DecodedHeader<'a> {
    pub metadata: DatagramMetadata,
    pub prefix_padding: &'a [u8],
    pub suffix_padding: &'a [u8],
    pub replay_prefix: [u8; REPLAY_PREFIX_LEN],
}

pub struct DecodedPacket<'a> {
    pub header: DecodedHeader<'a>,
    pub payload: Vec<u8>,
    pub encoding: Option<Encoding>,
}

impl HeaderCodec {
    pub fn new(username: &str, password: &[u8], key_minute: u32) -> io::Result<Self> {
        Ok(Self::with_cipher(
            username,
            current_cipher(username, password, key_minute)?,
        ))
    }

    pub(crate) fn username(&self) -> &str {
        &self.username
    }

    pub(crate) fn with_cipher(username: &str, cipher: XChaCha20Poly1305) -> Self {
        Self {
            username: username.into(),
            cipher,
            sent: AtomicBool::new(false),
        }
    }

    /// Encodes payload-free records using a fresh nonce for each datagram.
    pub fn encode(
        &self,
        metadata: DatagramMetadata,
        prefix: &[u8],
        suffix: &[u8],
    ) -> io::Result<Vec<u8>> {
        if metadata.lengths().1 != 0 {
            return Err(payload_required());
        }
        self.encode_packet(metadata, prefix, &[], suffix, None, None)
    }

    /// Authenticates and validates a complete payload-free datagram.
    pub fn decode<'a>(
        &self,
        datagram: &'a [u8],
        current_minute: u32,
    ) -> io::Result<DecodedHeader<'a>> {
        let packet = self.decode_packet(datagram, current_minute)?;
        if !packet.payload.is_empty() {
            return Err(payload_required());
        }
        Ok(packet.header)
    }

    /// Produces a fresh wire packet with the same fields, encoding, padding
    /// and application data. Each retransmission needs its own nonce.
    pub fn reencode(&self, packet: &DecodedPacket<'_>) -> io::Result<Vec<u8>> {
        let header = &packet.header;
        self.encode_packet(
            header.metadata,
            header.prefix_padding,
            &packet.payload,
            header.suffix_padding,
            packet.encoding,
            None,
        )
    }

    pub fn encode_profiled(
        &self,
        mut metadata: DatagramMetadata,
        payload: &[u8],
        profile: &TrafficPattern,
        low_entropy: bool,
    ) -> io::Result<Vec<u8>> {
        let encoding = if low_entropy && !metadata.is_control() && !payload.is_empty() {
            profile.encoding()?
        } else {
            None
        };
        let wire_len = match encoding {
            Some(e) => usize::from(e.wire_len(payload.len())?),
            None => payload.len(),
        };
        let (prefix, suffix) =
            profile.padding(&self.username, wire_len, metadata.is_control(), true)?;
        metadata.set_padding(prefix.len() as u8, suffix.len() as u8);
        self.encode_packet(metadata, &prefix, payload, &suffix, encoding, Some(profile))
    }

    fn encode_packet(
        &self,
        metadata: DatagramMetadata,
        prefix: &[u8],
        payload: &[u8],
        suffix: &[u8],
        encoding: Option<Encoding>,
        profile: Option<&TrafficPattern>,
    ) -> io::Result<Vec<u8>> {
        if metadata.lengths() != (prefix.len(), payload.len(), suffix.len())
            || (metadata.is_control() && payload.len() > usize::from(MAX_SESSION_PAYLOAD))
        {
            return Err(invalid_lengths());
        }
        let first = !self.sent.swap(true, Ordering::Relaxed);
        let nonce = nonce_for(&self.username, profile.filter(|p| first || p.apply_all_udp))?;
        let mut header = metadata.encode();
        if let Some(encoding) = encoding {
            encoding.apply(&mut header)?;
        }
        let mut wire = Vec::with_capacity(
            INITIAL_HEADER_LEN + prefix.len() + payload.len() + TAG_LEN + suffix.len(),
        );
        wire.extend_from_slice(&nonce);
        seal_payload(&self.cipher, &nonce, &mut wire, &header, None)?;
        wire.extend_from_slice(prefix);
        if !payload.is_empty() {
            // The v3.39.0 packet format reuses the header nonce for its
            // separately sealed payload. This is a protocol limitation and
            // must stay confined to Mieru UDP interoperability.
            seal_payload(&self.cipher, &nonce, &mut wire, payload, encoding)?;
        }
        wire.extend_from_slice(suffix);
        Ok(wire)
    }

    pub fn decode_packet<'a>(
        &self,
        datagram: &'a [u8],
        current_minute: u32,
    ) -> io::Result<DecodedPacket<'a>> {
        if datagram.len() < INITIAL_HEADER_LEN {
            return Err(invalid_lengths());
        }
        let (nonce, ciphertext) = datagram
            .split_first_chunk::<NONCE_LEN>()
            .ok_or_else(invalid_lengths)?;
        let mut raw = decrypt_header(&self.cipher, nonce, ciphertext)?;
        let encoding = Encoding::extract(&mut raw)?;
        let metadata = DatagramMetadata::decode(&raw, current_minute)?;
        let (prefix, length, suffix) = metadata.lengths();
        let wire_len = match encoding {
            Some(e) => usize::from(e.wire_len(length)?),
            None => length,
        };
        let start = INITIAL_HEADER_LEN + prefix;
        let end = start + wire_len + if length != 0 { TAG_LEN } else { 0 };
        if datagram.len() != end + suffix {
            return Err(invalid_lengths());
        }
        let payload = open_payload(&self.cipher, nonce, &datagram[start..end], length, encoding)?;
        let header = DecodedHeader {
            metadata,
            prefix_padding: &datagram[INITIAL_HEADER_LEN..start],
            suffix_padding: &datagram[end..],
            replay_prefix: *nonce
                .first_chunk::<REPLAY_PREFIX_LEN>()
                .ok_or_else(invalid_lengths)?,
        };
        Ok(DecodedPacket {
            header,
            payload,
            encoding,
        })
    }
}

fn payload_required() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "use the Mieru packet codec for payload-bearing datagrams",
    )
}

fn invalid_lengths() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid Mieru UDP datagram lengths",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagram_payloads_authenticate_with_all_traffic_modes() {
        let minute = 30_000_000;
        let prefix = b"test-prefix";
        for mode in 0..=4 {
            for apply_all_udp in [true, false] {
                let codec = HeaderCodec::new("fixture", b"test-password", minute).unwrap();
                let profile = TrafficPattern {
                    mode,
                    nonce_type: 3,
                    custom_prefixes: vec![prefix.to_vec()],
                    apply_all_udp,
                    rotation: 240,
                    ..TrafficPattern::default()
                };
                let size = profile.max_payload(true);
                for (i, len) in [size - 13, size].into_iter().enumerate() {
                    let payload = vec![i as u8; len];
                    let metadata = DatagramMetadata::Segment(TcpMetadata {
                        minute,
                        session_id: 7,
                        sequence: i as u32 + 1,
                        payload_len: len as u16,
                        suffix_padding: 0,
                        kind: SegmentKind::Data {
                            direction: DataDirection::ClientToServer,
                            acknowledged_before: 3,
                            receive_window: 256,
                            fragment: 1 - i as u8,
                            prefix_padding: 0,
                        },
                    });
                    let mut wire = codec
                        .encode_profiled(metadata, &payload, &profile, true)
                        .unwrap();
                    assert!(wire.len() <= 1400);
                    assert_eq!(wire.starts_with(prefix), i == 0 || apply_all_udp);
                    let decoded = codec.decode_packet(&wire, minute).unwrap();
                    assert_eq!(decoded.payload, payload);
                    assert_eq!(decoded.encoding.is_some(), mode != 0);
                    let tag_end = wire.len() - decoded.header.suffix_padding.len();
                    assert!(
                        codec
                            .decode_packet(&wire[..wire.len() - 1], minute)
                            .is_err()
                    );
                    assert!(codec.decode_packet(&wire, minute + 2).is_err());
                    wire[tag_end - 1] ^= 1;
                    assert!(codec.decode_packet(&wire, minute).is_err());
                }
            }
        }
    }
}
