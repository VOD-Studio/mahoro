//! Kcptun UDP packet envelopes for standard KCP or FEC datagrams.

use std::io;

use aes::{Aes128, Aes192, Aes256};
use aes_gcm::{AeadInOut, Aes128Gcm};
use cfb_mode::cipher::{BlockCipherEncrypt, BlockSizeUser, InnerIvInit, KeyInit, consts::U16};
use sha1::Sha1;
use zeroize::Zeroizing;

const NONCE_LEN: usize = 16;
const CRC_LEN: usize = 4;
const CHECKSUM_OVERHEAD: usize = NONCE_LEN + CRC_LEN;
const GCM_NONCE_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;
const GCM_OVERHEAD: usize = GCM_NONCE_LEN + GCM_TAG_LEN;
pub(crate) const MAX_UDP_MTU: u16 = 1500;
pub(crate) const MIN_KCP_MTU: u16 = 50;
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

/// Packet protection for Kcptun's plaintext, AES-CFB, and AES-GCM modes.
#[derive(Clone)]
pub struct PacketEnvelope(EnvelopeKind);

#[derive(Clone)]
enum EnvelopeKind {
    Plaintext(PlaintextEnvelope),
    Aes(AesCipher),
    AesGcm(Box<Aes128Gcm>),
}

#[derive(Clone)]
enum AesCipher {
    Bits128(Box<Aes128>),
    Bits192(Box<Aes192>),
    Bits256(Box<Aes256>),
}

impl AesCipher {
    fn encrypt(&self, nonce: &[u8; NONCE_LEN], datagram: &[u8], output: &mut Vec<u8>) {
        let start = output.len();
        encode_checksum(nonce, datagram, output);
        let packet = &mut output[start..];
        match self {
            Self::Bits128(cipher) => encrypt_aes(&**cipher, packet),
            Self::Bits192(cipher) => encrypt_aes(&**cipher, packet),
            Self::Bits256(cipher) => encrypt_aes(&**cipher, packet),
        }
    }

    fn decrypt(&self, packet: &mut [u8]) {
        match self {
            Self::Bits128(cipher) => decrypt_aes(&**cipher, packet),
            Self::Bits192(cipher) => decrypt_aes(&**cipher, packet),
            Self::Bits256(cipher) => decrypt_aes(&**cipher, packet),
        }
    }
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
        let envelope = match crypt {
            "aes-128" => EnvelopeKind::Aes(AesCipher::Bits128(Box::new(derive_aes(passphrase)))),
            "aes-192" => EnvelopeKind::Aes(AesCipher::Bits192(Box::new(derive_aes(passphrase)))),
            "aes" => EnvelopeKind::Aes(AesCipher::Bits256(Box::new(derive_aes(passphrase)))),
            "aes-128-gcm" => EnvelopeKind::AesGcm(Box::new(derive_aes(passphrase))),
            _ => return None,
        };
        Some(Self(envelope))
    }

    pub fn overhead(&self) -> usize {
        match self.0 {
            EnvelopeKind::Plaintext(envelope) => envelope.overhead(),
            EnvelopeKind::Aes(_) => CHECKSUM_OVERHEAD,
            EnvelopeKind::AesGcm(_) => GCM_OVERHEAD,
        }
    }

    /// Calculate the MTU before reserving optional FEC headers.
    pub fn kcp_mtu(&self, udp_mtu: u16) -> Option<u16> {
        kcp_mtu(udp_mtu, self.overhead())
    }

    /// Validate the MTU for a supported selector without deriving a packet key.
    pub fn kcp_mtu_for_crypt(crypt: &str, udp_mtu: u16) -> Option<u16> {
        kcp_mtu(udp_mtu, overhead_for_crypt(crypt)?)
    }

    /// Append one UDP payload, generating a new nonce for `none` and the AES modes.
    pub fn encode(&self, datagram: &[u8], output: &mut Vec<u8>) -> io::Result<()> {
        match &self.0 {
            EnvelopeKind::Plaintext(envelope) => envelope.encode(datagram, output),
            EnvelopeKind::Aes(cipher) => {
                cipher.encrypt(&random_nonce()?, datagram, output);
                Ok(())
            }
            EnvelopeKind::AesGcm(cipher) => encode_gcm(cipher, &random_nonce()?, datagram, output),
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
                cipher.decrypt(buffer);
                decode_checksum(buffer)
            }
            EnvelopeKind::AesGcm(cipher) => decode_gcm(cipher, packet, buffer),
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

pub(crate) fn overhead_for_crypt(crypt: &str) -> Option<usize> {
    Some(match crypt {
        "aes" | "aes-128" | "aes-192" => CHECKSUM_OVERHEAD,
        "aes-128-gcm" => GCM_OVERHEAD,
        _ => PlaintextEnvelope::from_crypt(crypt)?.overhead(),
    })
}

fn kcp_mtu(udp_mtu: u16, overhead: usize) -> Option<u16> {
    let mtu = udp_mtu.min(MAX_UDP_MTU).checked_sub(overhead as u16)?;
    (mtu >= MIN_KCP_MTU).then_some(mtu)
}

fn random_nonce<const SIZE: usize>() -> io::Result<[u8; SIZE]> {
    let mut nonce = [0; SIZE];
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

fn derive_aes<C: KeyInit>(passphrase: &[u8]) -> C {
    // The pinned selectors take prefixes of one 32-byte derivation.
    let key = Zeroizing::new(pbkdf2::pbkdf2_hmac_array::<Sha1, 32>(
        passphrase, AES_SALT, AES_ROUNDS,
    ));
    C::new_from_slice(&key[..C::key_size()]).expect("fixed-size Kcptun AES key")
}

fn encrypt_aes<C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16> + Clone>(
    cipher: &C,
    packet: &mut [u8],
) {
    cfb_mode::Encryptor::<C>::inner_iv_init(cipher.clone(), &AES_IV.into()).encrypt(packet);
}

fn decrypt_aes<C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16> + Clone>(
    cipher: &C,
    packet: &mut [u8],
) {
    cfb_mode::Decryptor::<C>::inner_iv_init(cipher.clone(), &AES_IV.into()).decrypt(packet);
}

fn encode_gcm(
    cipher: &Aes128Gcm,
    nonce: &[u8; GCM_NONCE_LEN],
    datagram: &[u8],
    output: &mut Vec<u8>,
) -> io::Result<()> {
    let start = output.len();
    output.extend_from_slice(nonce);
    output.extend_from_slice(datagram);
    let payload = &mut output[start + GCM_NONCE_LEN..];
    match cipher.encrypt_inout_detached(&(*nonce).into(), b"", payload.into()) {
        Ok(tag) => {
            output.extend_from_slice(&tag);
            Ok(())
        }
        Err(error) => {
            output.truncate(start);
            Err(io::Error::other(error))
        }
    }
}

fn decode_gcm<'a>(cipher: &Aes128Gcm, packet: &[u8], buffer: &'a mut Vec<u8>) -> Option<&'a [u8]> {
    let (nonce, sealed) = packet.split_first_chunk::<GCM_NONCE_LEN>()?;
    let (payload, tag) = sealed.split_last_chunk::<GCM_TAG_LEN>()?;
    buffer.clear();
    buffer.extend_from_slice(payload);
    cipher
        .decrypt_inout_detached(
            &(*nonce).into(),
            b"",
            buffer.as_mut_slice().into(),
            &(*tag).into(),
        )
        .ok()?;
    Some(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(hex: &serde_json::Value) -> Vec<u8> {
        let hex = hex.as_str().unwrap();
        (0..hex.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&hex[offset..offset + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn aes_key_sizes_with_fixed_nonces_match_the_pinned_go_packets() {
        let cases: serde_json::Value =
            serde_json::from_str(include_str!("../tests/packet-vectors.json")).unwrap();
        for (mode, nonce_start) in [("aes", 0x60), ("aes-128", 0xc0), ("aes-192", 0x20)] {
            let case = cases
                .as_array()
                .unwrap()
                .iter()
                .find(|case| case["mode"] == mode)
                .unwrap();
            let packet = decode_hex(&case["packets"][0]);
            let envelope = PacketEnvelope::from_crypt(mode, b"packet-fixture").unwrap();
            let mut decoded = Vec::new();
            let datagram = envelope.decode(&packet, &mut decoded).unwrap();
            assert_eq!(&datagram[24..], &[0, 73, 146, 219, 36, 109], "{mode}");
            let datagram = datagram.to_vec();
            let captured_nonce = std::array::from_fn(|i| nonce_start + i as u8);
            assert_eq!(decoded[..NONCE_LEN], captured_nonce, "{mode}");

            let EnvelopeKind::Aes(cipher) = &envelope.0 else {
                unreachable!();
            };
            let prefix = [1, 2, 3];
            let mut wire = prefix.to_vec();
            cipher.encrypt(&captured_nonce, &datagram, &mut wire);
            assert_eq!(wire[..prefix.len()], prefix, "{mode}");
            assert_eq!(wire[prefix.len()..], packet, "{mode}");
        }
    }

    #[test]
    fn aes_gcm_opens_and_reproduces_each_fixed_nonce_pinned_go_packet() {
        let cases: serde_json::Value =
            serde_json::from_str(include_str!("../tests/packet-vectors.json")).unwrap();
        let envelope = PacketEnvelope::from_crypt("aes-128-gcm", b"packet-fixture").unwrap();
        let EnvelopeKind::AesGcm(cipher) = &envelope.0 else {
            unreachable!();
        };
        let mut decoded = Vec::new();
        let mut nonce_start = 0x80;
        for case in cases
            .as_array()
            .unwrap()
            .iter()
            .filter(|case| case["mode"] == "aes-128-gcm")
        {
            for hex in case["packets"].as_array().unwrap() {
                let packet = decode_hex(hex);
                let datagram = envelope.decode(&packet, &mut decoded).unwrap();
                let nonce = std::array::from_fn(|i| nonce_start + i as u8);
                assert_eq!(packet[..GCM_NONCE_LEN], nonce);

                let prefix = [1, 2, 3];
                let mut wire = prefix.to_vec();
                encode_gcm(cipher, &nonce, datagram, &mut wire).unwrap();
                assert_eq!(wire[..prefix.len()], prefix);
                assert_eq!(wire[prefix.len()..], packet);
                nonce_start += GCM_NONCE_LEN as u8;
            }
        }
        assert_eq!(nonce_start, 0xc8, "six captured UDP payloads");
    }
}
