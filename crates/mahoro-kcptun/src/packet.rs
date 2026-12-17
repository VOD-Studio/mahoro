//! Kcptun UDP packet envelopes for standard KCP or FEC datagrams.

use std::io;
use std::sync::Arc;

use aes::{Aes128, Aes192, Aes256};
use aes_gcm::{AeadInOut, Aes128Gcm};
use blowfish::Blowfish;
use cast5::Cast5;
use cfb_mode::cipher::{Block, BlockCipherEncrypt, BlockSizeUser, InnerIvInit, KeyInit};
use des::TdesEde3;
use salsa20::{
    Salsa20,
    cipher::{KeyIvInit, StreamCipher},
};
use sha1::Sha1;
use twofish::Twofish;
use zeroize::Zeroizing;

mod tea;
mod xtea;
use self::tea::Tea;
use self::xtea::BigEndianXtea;

const NONCE_LEN: usize = 16;
const CRC_LEN: usize = 4;
const CHECKSUM_OVERHEAD: usize = NONCE_LEN + CRC_LEN;
const SALSA20_NONCE_LEN: usize = 8;
const XOR_MASK_LEN: usize = MAX_UDP_MTU as usize;
const XOR_SALT: &[u8] = b"sH3CIVoF#rWLtJo6";
const XOR_ROUNDS: u32 = 32;
const GCM_NONCE_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;
const GCM_OVERHEAD: usize = GCM_NONCE_LEN + GCM_TAG_LEN;
pub(crate) const MAX_UDP_MTU: u16 = 1500;
pub(crate) const MIN_KCP_MTU: u16 = 50;
const CFB_IV: [u8; 16] = [
    167, 115, 79, 156, 18, 172, 27, 1, 164, 21, 242, 193, 252, 120, 230, 107,
];
const KEY_SALT: &[u8] = b"kcp-go";
const KEY_ROUNDS: u32 = 4096;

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

/// Packet envelopes for Kcptun's plaintext and configured cipher modes.
#[derive(Clone)]
pub struct PacketEnvelope(EnvelopeKind);

#[derive(Clone)]
enum EnvelopeKind {
    Plaintext(PlaintextEnvelope),
    Cfb(CfbCipher),
    AesGcm(Box<Aes128Gcm>),
    Salsa20(Box<Zeroizing<[u8; 32]>>),
    Xor(Arc<Zeroizing<[u8; XOR_MASK_LEN]>>),
}

#[derive(Clone)]
enum CfbCipher {
    Aes128(Box<Aes128>),
    Aes192(Box<Aes192>),
    Aes256(Box<Aes256>),
    Twofish(Box<Twofish>),
    TripleDes(Box<TdesEde3>),
    Cast5(Box<Cast5>),
    Blowfish(Box<Blowfish>),
    Xtea(Arc<BigEndianXtea>),
    Tea(Box<Tea>),
}

impl CfbCipher {
    fn encrypt(&self, packet: &mut [u8]) {
        match self {
            Self::Aes128(cipher) => encrypt_cfb(&**cipher, packet),
            Self::Aes192(cipher) => encrypt_cfb(&**cipher, packet),
            Self::Aes256(cipher) => encrypt_cfb(&**cipher, packet),
            Self::Twofish(cipher) => encrypt_cfb(&**cipher, packet),
            Self::TripleDes(cipher) => encrypt_cfb(&**cipher, packet),
            Self::Cast5(cipher) => encrypt_cfb(&**cipher, packet),
            Self::Blowfish(cipher) => encrypt_cfb(&**cipher, packet),
            Self::Xtea(cipher) => encrypt_cfb(&**cipher, packet),
            Self::Tea(cipher) => encrypt_cfb(&**cipher, packet),
        }
    }

    fn decrypt(&self, packet: &mut [u8]) {
        match self {
            Self::Aes128(cipher) => decrypt_cfb(&**cipher, packet),
            Self::Aes192(cipher) => decrypt_cfb(&**cipher, packet),
            Self::Aes256(cipher) => decrypt_cfb(&**cipher, packet),
            Self::Twofish(cipher) => decrypt_cfb(&**cipher, packet),
            Self::TripleDes(cipher) => decrypt_cfb(&**cipher, packet),
            Self::Cast5(cipher) => decrypt_cfb(&**cipher, packet),
            Self::Blowfish(cipher) => decrypt_cfb(&**cipher, packet),
            Self::Xtea(cipher) => decrypt_cfb(&**cipher, packet),
            Self::Tea(cipher) => decrypt_cfb(&**cipher, packet),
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
            "aes-128" => EnvelopeKind::Cfb(CfbCipher::Aes128(Box::new(derive_cipher(passphrase)))),
            "aes-192" => EnvelopeKind::Cfb(CfbCipher::Aes192(Box::new(derive_cipher(passphrase)))),
            "aes" => EnvelopeKind::Cfb(CfbCipher::Aes256(Box::new(derive_cipher(passphrase)))),
            "aes-128-gcm" => EnvelopeKind::AesGcm(Box::new(derive_cipher(passphrase))),
            "salsa20" => EnvelopeKind::Salsa20(Box::new(derive_key(passphrase))),
            "twofish" => EnvelopeKind::Cfb(CfbCipher::Twofish(Box::new(derive_cipher(passphrase)))),
            "3des" => EnvelopeKind::Cfb(CfbCipher::TripleDes(Box::new(derive_cipher(passphrase)))),
            "cast5" => EnvelopeKind::Cfb(CfbCipher::Cast5(Box::new(derive_cipher(passphrase)))),
            "blowfish" => {
                let key = derive_key(passphrase);
                let cipher =
                    Blowfish::new_from_slice(&key[..]).expect("fixed-size Kcptun Blowfish key");
                EnvelopeKind::Cfb(CfbCipher::Blowfish(Box::new(cipher)))
            }
            "xtea" => EnvelopeKind::Cfb(CfbCipher::Xtea(Arc::new(derive_cipher(passphrase)))),
            "tea" => EnvelopeKind::Cfb(CfbCipher::Tea(Box::new(derive_cipher(passphrase)))),
            "xor" => EnvelopeKind::Xor(Arc::new(derive_xor_mask(passphrase))),
            _ => return None,
        };
        Some(Self(envelope))
    }

    pub fn overhead(&self) -> usize {
        match self.0 {
            EnvelopeKind::Plaintext(envelope) => envelope.overhead(),
            EnvelopeKind::Cfb(_) | EnvelopeKind::Salsa20(_) | EnvelopeKind::Xor(_) => {
                CHECKSUM_OVERHEAD
            }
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

    /// Append one UDP payload, generating a new nonce for every mode except `null`.
    pub fn encode(&self, datagram: &[u8], output: &mut Vec<u8>) -> io::Result<()> {
        match &self.0 {
            EnvelopeKind::Plaintext(envelope) => envelope.encode(datagram, output),
            EnvelopeKind::Cfb(cipher) => {
                encode_with_checksum(&random_nonce()?, datagram, output, |packet| {
                    cipher.encrypt(packet);
                });
                Ok(())
            }
            EnvelopeKind::AesGcm(cipher) => encode_gcm(cipher, &random_nonce()?, datagram, output),
            EnvelopeKind::Salsa20(key) => {
                encode_with_checksum(&random_nonce()?, datagram, output, |packet| {
                    apply_salsa20(key, packet);
                });
                Ok(())
            }
            EnvelopeKind::Xor(mask) => {
                if datagram.len() > XOR_MASK_LEN - CHECKSUM_OVERHEAD {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Kcptun XOR datagram exceeds the UDP MTU",
                    ));
                }
                encode_with_checksum(&random_nonce()?, datagram, output, |packet| {
                    apply_xor(mask, packet);
                });
                Ok(())
            }
        }
    }

    /// Borrow the verified datagram from the packet or the decrypted buffer.
    pub fn decode<'a>(&self, packet: &'a [u8], buffer: &'a mut Vec<u8>) -> Option<&'a [u8]> {
        match &self.0 {
            EnvelopeKind::Plaintext(envelope) => envelope.decode(packet),
            EnvelopeKind::Cfb(cipher) => decode_with_checksum(packet, buffer, |packet| {
                cipher.decrypt(packet);
            }),
            EnvelopeKind::AesGcm(cipher) => decode_gcm(cipher, packet, buffer),
            EnvelopeKind::Salsa20(key) => decode_with_checksum(packet, buffer, |packet| {
                apply_salsa20(key, packet);
            }),
            EnvelopeKind::Xor(mask) => {
                if packet.len() > XOR_MASK_LEN {
                    return None;
                }
                decode_with_checksum(packet, buffer, |packet| {
                    apply_xor(mask, packet);
                })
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

pub(crate) fn overhead_for_crypt(crypt: &str) -> Option<usize> {
    Some(match crypt {
        "aes" | "aes-128" | "aes-192" | "salsa20" | "twofish" | "3des" | "cast5" | "blowfish"
        | "xtea" | "tea" | "xor" => CHECKSUM_OVERHEAD,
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

fn encode_with_checksum(
    nonce: &[u8; NONCE_LEN],
    datagram: &[u8],
    output: &mut Vec<u8>,
    encrypt: impl FnOnce(&mut [u8]),
) {
    let start = output.len();
    encode_checksum(nonce, datagram, output);
    encrypt(&mut output[start..]);
}

fn decode_with_checksum<'a>(
    packet: &[u8],
    buffer: &'a mut Vec<u8>,
    decrypt: impl FnOnce(&mut [u8]),
) -> Option<&'a [u8]> {
    if packet.len() < CHECKSUM_OVERHEAD {
        return None;
    }
    buffer.clear();
    buffer.extend_from_slice(packet);
    decrypt(buffer);
    decode_checksum(buffer)
}

fn derive_key(passphrase: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(pbkdf2::pbkdf2_hmac_array::<Sha1, 32>(
        passphrase, KEY_SALT, KEY_ROUNDS,
    ))
}

fn derive_cipher<C: KeyInit>(passphrase: &[u8]) -> C {
    // The pinned selectors take prefixes of one 32-byte derivation.
    let key = derive_key(passphrase);
    C::new_from_slice(&key[..C::key_size()]).expect("fixed-size Kcptun cipher key")
}

fn derive_xor_mask(passphrase: &[u8]) -> Zeroizing<[u8; XOR_MASK_LEN]> {
    let key = derive_key(passphrase);
    Zeroizing::new(pbkdf2::pbkdf2_hmac_array::<Sha1, XOR_MASK_LEN>(
        &key[..],
        XOR_SALT,
        XOR_ROUNDS,
    ))
}

fn apply_xor(mask: &[u8; XOR_MASK_LEN], packet: &mut [u8]) {
    let mask = &mask[..packet.len()];
    for (byte, mask_byte) in packet.iter_mut().zip(mask) {
        *byte ^= mask_byte;
    }
}

fn apply_salsa20(key: &[u8; 32], packet: &mut [u8]) {
    let (nonce, payload) = packet.split_at_mut(SALSA20_NONCE_LEN);
    Salsa20::new_from_slices(key, nonce)
        .expect("fixed-size Kcptun Salsa20 key and nonce")
        .apply_keystream(payload);
}

fn cfb_iv<C: BlockSizeUser>() -> Block<C> {
    Block::<C>::try_from(&CFB_IV[..C::block_size()]).expect("fixed-size Kcptun CFB IV")
}

fn encrypt_cfb<C: BlockCipherEncrypt>(cipher: &C, packet: &mut [u8]) {
    cfb_mode::Encryptor::<&C>::inner_iv_init(cipher, &cfb_iv::<C>()).encrypt(packet);
}

fn decrypt_cfb<C: BlockCipherEncrypt>(cipher: &C, packet: &mut [u8]) {
    cfb_mode::Decryptor::<&C>::inner_iv_init(cipher, &cfb_iv::<C>()).decrypt(packet);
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
    fn cfb_modes_reproduce_each_fixed_nonce_pinned_go_packet() {
        let cases: serde_json::Value =
            serde_json::from_str(include_str!("../tests/packet-vectors.json")).unwrap();
        for (mode, nonce_start) in [
            ("aes", 0x60u8),
            ("aes-128", 0xc0),
            ("aes-192", 0x20),
            ("twofish", 0x28),
            ("3des", 0x88),
            ("cast5", 0xe8),
            ("blowfish", 0x48),
            ("xtea", 0xa8),
            ("tea", 0x08),
        ] {
            let envelope = PacketEnvelope::from_crypt(mode, b"packet-fixture").unwrap();
            let EnvelopeKind::Cfb(cipher) = &envelope.0 else {
                unreachable!();
            };
            let mut decoded = Vec::new();
            let packets = cases
                .as_array()
                .unwrap()
                .iter()
                .filter(|case| case["mode"] == mode)
                .flat_map(|case| case["packets"].as_array().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(packets.len(), 6, "{mode}");
            for (index, hex) in packets.into_iter().enumerate() {
                let packet = decode_hex(hex);
                let datagram = envelope.decode(&packet, &mut decoded).unwrap();
                let nonce_offset = nonce_start.wrapping_add((index * NONCE_LEN) as u8);
                let nonce = std::array::from_fn(|i| nonce_offset.wrapping_add(i as u8));
                if index == 0 {
                    assert_eq!(&datagram[24..], &[0, 73, 146, 219, 36, 109], "{mode}");
                }

                let prefix = [1, 2, 3];
                let mut wire = prefix.to_vec();
                encode_with_checksum(&nonce, datagram, &mut wire, |packet| {
                    cipher.encrypt(packet);
                });
                assert_eq!(wire[..prefix.len()], prefix, "{mode}");
                assert_eq!(wire[prefix.len()..], packet, "{mode}");
                assert_eq!(decoded[..NONCE_LEN], nonce, "{mode}");
            }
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

    #[test]
    fn xor_opens_and_reproduces_each_fixed_nonce_pinned_go_packet() {
        let cases: serde_json::Value =
            serde_json::from_str(include_str!("../tests/packet-vectors.json")).unwrap();
        let envelope = PacketEnvelope::from_crypt("xor", b"packet-fixture").unwrap();
        let EnvelopeKind::Xor(mask) = &envelope.0 else {
            unreachable!();
        };
        let mut decoded = Vec::new();
        let mut nonce_start = 0x68u8;
        for hex in cases
            .as_array()
            .unwrap()
            .iter()
            .filter(|case| case["mode"] == "xor")
            .flat_map(|case| case["packets"].as_array().unwrap())
        {
            let packet = decode_hex(hex);
            let datagram = envelope.decode(&packet, &mut decoded).unwrap();
            let nonce = std::array::from_fn(|i| nonce_start.wrapping_add(i as u8));
            let mut wire = Vec::new();
            encode_with_checksum(&nonce, datagram, &mut wire, |packet| {
                apply_xor(mask, packet);
            });
            assert_eq!(wire, packet);
            assert_eq!(decoded[..NONCE_LEN], nonce);
            nonce_start = nonce_start.wrapping_add(NONCE_LEN as u8);
        }
        assert_eq!(nonce_start, 0xc8, "six captured UDP payloads");
    }

    #[test]
    fn xor_appends_only_datagrams_that_fit_the_pinned_udp_mtu() {
        let envelope = PacketEnvelope::from_crypt("xor", b"packet-fixture").unwrap();
        let largest = vec![42; XOR_MASK_LEN - CHECKSUM_OVERHEAD];
        let mut wire = vec![1, 2, 3];
        envelope.encode(&largest, &mut wire).unwrap();
        assert_eq!(&wire[..3], &[1, 2, 3]);
        assert_eq!(wire.len() - 3, XOR_MASK_LEN);
        let mut decoded = Vec::new();
        assert_eq!(
            envelope.decode(&wire[3..], &mut decoded),
            Some(&largest[..])
        );
        let mut too_large = largest;
        too_large.push(42);
        let previous = wire.clone();
        assert_eq!(
            envelope.encode(&too_large, &mut wire).unwrap_err().kind(),
            io::ErrorKind::InvalidInput,
        );
        assert_eq!(wire, previous);
    }

    #[test]
    fn salsa20_opens_and_reproduces_each_fixed_nonce_pinned_go_packet() {
        let cases: serde_json::Value =
            serde_json::from_str(include_str!("../tests/packet-vectors.json")).unwrap();
        let envelope = PacketEnvelope::from_crypt("salsa20", b"packet-fixture").unwrap();
        let EnvelopeKind::Salsa20(key) = &envelope.0 else {
            unreachable!();
        };
        let mut decoded = Vec::new();
        let mut nonce_start = 0xc8u8;
        for case in cases
            .as_array()
            .unwrap()
            .iter()
            .filter(|case| case["mode"] == "salsa20")
        {
            for hex in case["packets"].as_array().unwrap() {
                let packet = decode_hex(hex);
                let datagram = envelope.decode(&packet, &mut decoded).unwrap();
                let nonce = std::array::from_fn(|i| nonce_start.wrapping_add(i as u8));
                assert_eq!(packet[..SALSA20_NONCE_LEN], nonce[..SALSA20_NONCE_LEN]);

                let prefix = [1, 2, 3];
                let mut wire = prefix.to_vec();
                encode_with_checksum(&nonce, datagram, &mut wire, |packet| {
                    apply_salsa20(key, packet);
                });
                assert_eq!(wire[..prefix.len()], prefix);
                assert_eq!(wire[prefix.len()..], packet);
                assert_eq!(decoded[..NONCE_LEN], nonce);
                nonce_start = nonce_start.wrapping_add(NONCE_LEN as u8);
            }
        }
        assert_eq!(nonce_start, 0x28, "six captured UDP payloads");
    }
}
