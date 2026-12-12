//! Kcptun UDP packet envelopes for standard KCP or FEC datagrams.

use std::io;

use aes::Aes256;
use cfb_mode::cipher::{InnerIvInit, KeyInit};
use sha1::Sha1;
use zeroize::Zeroizing;

const NONCE_LEN: usize = 16;
const CRC_LEN: usize = 4;
const CHECKSUM_OVERHEAD: usize = NONCE_LEN + CRC_LEN;
pub(crate) const MAX_UDP_MTU: u16 = 1500;
const MIN_KCP_MTU: u16 = 50;
const AES_IV: [u8; 16] = [
    167, 115, 79, 156, 18, 172, 27, 1, 164, 21, 242, 193, 252, 120, 230, 107,
];
const AES_SALT: &[u8] = b"kcp-go";
const AES_ROUNDS: u32 = 4096;

/// The reference's `crypt` modes that carry a plaintext KCP datagram.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlaintextEnvelope {
    /// Pass through the KCP datagram.
    Null,
    /// Prefix the KCP datagram with a random nonce and an IEEE CRC32 checksum.
    None,
}

impl PlaintextEnvelope {
    pub fn from_crypt(crypt: &str) -> Option<Self> {
        match crypt {
            "null" => Some(Self::Null),
            "none" => Some(Self::None),
            _ => None,
        }
    }

    pub fn overhead(self) -> usize {
        match self {
            Self::Null => 0,
            Self::None => CHECKSUM_OVERHEAD,
        }
    }

    /// Calculate the MTU passed to the standard KCP session from a UDP payload MTU.
    pub fn kcp_mtu(self, udp_mtu: u16) -> Option<u16> {
        kcp_mtu(udp_mtu, self.overhead())
    }

    /// Append one UDP payload. `none` generates a fresh nonce for every packet.
    pub fn encode(self, datagram: &[u8], output: &mut Vec<u8>) -> io::Result<()> {
        if self == Self::None {
            encode_checksum(&random_nonce()?, datagram, output);
        } else {
            output.extend_from_slice(datagram);
        }
        Ok(())
    }

    /// Recover the borrowed KCP datagram after the optional checksum check.
    pub fn decode(self, packet: &[u8]) -> Option<&[u8]> {
        match self {
            Self::Null => Some(packet),
            Self::None => decode_checksum(packet),
        }
    }
}

/// Packet protection for Kcptun's `null`, `none`, and default `aes` modes.
#[derive(Clone)]
pub struct PacketEnvelope(EnvelopeKind);

#[derive(Clone)]
enum EnvelopeKind {
    Plaintext(PlaintextEnvelope),
    Aes(Box<Aes256>),
}

impl From<PlaintextEnvelope> for PacketEnvelope {
    fn from(envelope: PlaintextEnvelope) -> Self {
        Self(EnvelopeKind::Plaintext(envelope))
    }
}

impl PacketEnvelope {
    /// Select a supported mode using the values from a default-filled Kcptun config.
    pub fn from_crypt(crypt: &str, passphrase: &[u8]) -> Option<Self> {
        if let Some(plaintext) = PlaintextEnvelope::from_crypt(crypt) {
            return Some(plaintext.into());
        }
        if crypt != "aes" {
            return None;
        }
        let key = Zeroizing::new(pbkdf2::pbkdf2_hmac_array::<Sha1, 32>(
            passphrase, AES_SALT, AES_ROUNDS,
        ));
        let cipher = Aes256::new_from_slice(key.as_ref()).expect("32-byte AES-256 key");
        Some(Self(EnvelopeKind::Aes(Box::new(cipher))))
    }

    pub fn overhead(&self) -> usize {
        match self.0 {
            EnvelopeKind::Plaintext(envelope) => envelope.overhead(),
            EnvelopeKind::Aes(_) => CHECKSUM_OVERHEAD,
        }
    }

    /// Calculate the MTU before reserving optional FEC headers.
    pub fn kcp_mtu(&self, udp_mtu: u16) -> Option<u16> {
        kcp_mtu(udp_mtu, self.overhead())
    }

    /// Append one UDP payload, generating a new nonce for `none` or `aes`.
    pub fn encode(&self, datagram: &[u8], output: &mut Vec<u8>) -> io::Result<()> {
        match &self.0 {
            EnvelopeKind::Plaintext(envelope) => envelope.encode(datagram, output),
            EnvelopeKind::Aes(cipher) => {
                encode_aes(cipher, &random_nonce()?, datagram, output);
                Ok(())
            }
        }
    }

    /// Borrow the verified datagram from the packet or the AES decode buffer.
    pub fn decode<'a>(&self, packet: &'a [u8], buffer: &'a mut Vec<u8>) -> Option<&'a [u8]> {
        match &self.0 {
            EnvelopeKind::Plaintext(envelope) => envelope.decode(packet),
            EnvelopeKind::Aes(cipher) => {
                if packet.len() < CHECKSUM_OVERHEAD {
                    return None;
                }
                buffer.clear();
                buffer.extend_from_slice(packet);
                cfb_mode::Decryptor::<Aes256>::inner_iv_init((**cipher).clone(), &AES_IV.into())
                    .decrypt(buffer);
                decode_checksum(buffer)
            }
        }
    }

    pub(crate) fn encode_packet(&self, datagram: Vec<u8>) -> io::Result<Vec<u8>> {
        if self.overhead() == 0 {
            return Ok(datagram);
        }
        let mut wire = Vec::with_capacity(datagram.len() + self.overhead());
        self.encode(&datagram, &mut wire)?;
        Ok(wire)
    }
}

fn kcp_mtu(udp_mtu: u16, overhead: usize) -> Option<u16> {
    let mtu = udp_mtu.min(MAX_UDP_MTU).checked_sub(overhead as u16)?;
    (mtu >= MIN_KCP_MTU).then_some(mtu)
}

fn random_nonce() -> io::Result<[u8; NONCE_LEN]> {
    let mut nonce = [0; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;
    Ok(nonce)
}

fn encode_checksum(nonce: &[u8; NONCE_LEN], datagram: &[u8], output: &mut Vec<u8>) {
    output.extend_from_slice(nonce);
    output.extend_from_slice(&crc32fast::hash(datagram).to_le_bytes());
    output.extend_from_slice(datagram);
}

fn decode_checksum(packet: &[u8]) -> Option<&[u8]> {
    let (_, remainder) = packet.split_first_chunk::<NONCE_LEN>()?;
    let (checksum, datagram) = remainder.split_first_chunk::<CRC_LEN>()?;
    (u32::from_le_bytes(*checksum) == crc32fast::hash(datagram)).then_some(datagram)
}

fn encode_aes(cipher: &Aes256, nonce: &[u8; NONCE_LEN], datagram: &[u8], output: &mut Vec<u8>) {
    let start = output.len();
    encode_checksum(nonce, datagram, output);
    cfb_mode::Encryptor::<Aes256>::inner_iv_init(cipher.clone(), &AES_IV.into())
        .encrypt(&mut output[start..]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_with_a_fixed_nonce_matches_the_pinned_go_packet() {
        let cases: serde_json::Value =
            serde_json::from_str(include_str!("../tests/packet-vectors.json")).unwrap();
        let case = cases
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["mode"] == "aes")
            .unwrap();
        let hex = case["packets"][0].as_str().unwrap();
        let packet: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&hex[offset..offset + 2], 16).unwrap())
            .collect();
        let envelope = PacketEnvelope::from_crypt("aes", b"packet-fixture").unwrap();
        let mut decoded = Vec::new();
        let datagram = envelope.decode(&packet, &mut decoded).unwrap();
        assert_eq!(&datagram[24..], &[0, 73, 146, 219, 36, 109]);
        let datagram = datagram.to_vec();
        let captured_nonce = std::array::from_fn(|i| 0x60 + i as u8);
        assert_eq!(decoded[..NONCE_LEN], captured_nonce);

        let EnvelopeKind::Aes(cipher) = &envelope.0 else {
            unreachable!();
        };
        let prefix = [1, 2, 3];
        let mut wire = prefix.to_vec();
        encode_aes(cipher, &captured_nonce, &datagram, &mut wire);
        assert_eq!(wire[..prefix.len()], prefix);
        assert_eq!(wire[prefix.len()..], packet);
    }
}
