//! TLS 1.2 ECDHE AES-CBC suites for ClientHello profiles that offer them.

use aes::cipher::consts::U16;
use aes::cipher::{
    BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, InnerIvInit,
    KeyInit, block_padding::NoPadding,
};
use aes::{Aes128, Aes256};
use rustls_shaped::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls12AeadAlgorithm, UnsupportedOperationError, make_tls12_aad,
};
use rustls_shaped::crypto::ring::cipher_suite;
use rustls_shaped::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, Error, SupportedCipherSuite,
    Tls12CipherSuite,
};
use sha1::block_api::compress;
use subtle::{ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};
use zeroize::{Zeroize, Zeroizing};

const BLOCK_LEN: usize = 16;
const MAC_LEN: usize = 20;
const MAX_PADDING: usize = 256;
const MAX_CONTENT: usize = 16 * 1024;
const HASH_BLOCK_LEN: usize = 64;
const MAC_HEADER_LEN: usize = 13;
const SHA1_IV: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];

const fn suite(
    template: SupportedCipherSuite,
    suite: CipherSuite,
    algorithm: &'static CbcSha1,
) -> Tls12CipherSuite {
    let SupportedCipherSuite::Tls12(template) = template else {
        panic!("TLS 1.2 suite required");
    };
    Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite,
            hash_provider: template.common.hash_provider,
            confidentiality_limit: u64::MAX,
        },
        prf_provider: template.prf_provider,
        kx: template.kx,
        sign: template.sign,
        aead_alg: algorithm,
    }
}

pub(crate) const SUITES: &[SupportedCipherSuite] = &[
    SupportedCipherSuite::Tls12(&suite(
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
        &CbcSha1::Aes128,
    )),
    SupportedCipherSuite::Tls12(&suite(
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        &CbcSha1::Aes256,
    )),
    SupportedCipherSuite::Tls12(&suite(
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        &CbcSha1::Aes128,
    )),
    SupportedCipherSuite::Tls12(&suite(
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        &CbcSha1::Aes256,
    )),
];

enum CbcSha1 {
    Aes128,
    Aes256,
}

impl Tls12AeadAlgorithm for CbcSha1 {
    fn mac_key_len(&self) -> usize {
        MAC_LEN
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: match self {
                Self::Aes128 => 16,
                Self::Aes256 => 32,
            },
            fixed_iv_len: 0,
            explicit_nonce_len: 0,
        }
    }

    fn encrypter_with_mac_key(
        &self,
        key: AeadKey,
        _: &[u8],
        _: &[u8],
        mac_key: &[u8],
    ) -> Box<dyn MessageEncrypter> {
        let mac = Sha1Mac::new(mac_key);
        match self {
            Self::Aes128 => Box::new(CbcRecord {
                aes: Aes128::new_from_slice(key.as_ref()).expect("128-bit AES key"),
                mac,
            }),
            Self::Aes256 => Box::new(CbcRecord {
                aes: Aes256::new_from_slice(key.as_ref()).expect("256-bit AES key"),
                mac,
            }),
        }
    }

    fn decrypter_with_mac_key(
        &self,
        key: AeadKey,
        _: &[u8],
        mac_key: &[u8],
    ) -> Box<dyn MessageDecrypter> {
        let mac = Sha1Mac::new(mac_key);
        match self {
            Self::Aes128 => Box::new(CbcRecord {
                aes: Aes128::new_from_slice(key.as_ref()).expect("128-bit AES key"),
                mac,
            }),
            Self::Aes256 => Box::new(CbcRecord {
                aes: Aes256::new_from_slice(key.as_ref()).expect("256-bit AES key"),
                mac,
            }),
        }
    }

    fn encrypter(&self, _key: AeadKey, _iv: &[u8], _extra: &[u8]) -> Box<dyn MessageEncrypter> {
        unreachable!("the TLS key schedule supplies a separate CBC MAC key")
    }

    fn decrypter(&self, _key: AeadKey, _iv: &[u8]) -> Box<dyn MessageDecrypter> {
        unreachable!("the TLS key schedule supplies a separate CBC MAC key")
    }

    fn extract_keys(
        &self,
        _key: AeadKey,
        _iv: &[u8],
        _extra: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

struct CbcRecord<C> {
    aes: C,
    mac: Sha1Mac,
}

impl<C: BlockCipherEncrypt<BlockSize = U16> + Clone + Send + Sync> MessageEncrypter
    for CbcRecord<C>
{
    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        BLOCK_LEN + ((payload_len + MAC_LEN) / BLOCK_LEN + 1) * BLOCK_LEN
    }

    fn encrypt(
        &mut self,
        message: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let content_len = message.payload.len();
        let encrypted_len = self.encrypted_payload_len(content_len);
        let mut iv = [0; BLOCK_LEN];
        getrandom::fill(&mut iv).map_err(|_| Error::FailedToGetRandomBytes)?;
        let mut payload = PrefixedPayload::with_capacity(encrypted_len);
        payload.extend_from_slice(&iv);
        payload.extend_from_chunks(&message.payload);
        let header = make_tls12_aad(seq, message.typ, message.version, content_len);
        let tag = self.mac.tag(
            &header,
            &payload.as_ref()[BLOCK_LEN..],
            content_len,
            content_len..=content_len,
        );
        payload.extend_from_slice(&tag);
        let padding_len = encrypted_len - BLOCK_LEN - content_len - MAC_LEN;
        payload.extend_from_slice(&[(padding_len - 1) as u8; BLOCK_LEN][..padding_len]);
        let ciphertext = &mut payload.as_mut()[BLOCK_LEN..];
        cbc::Encryptor::inner_iv_init(self.aes.clone(), &iv.into())
            .encrypt_padded::<NoPadding>(ciphertext, ciphertext.len())
            .map_err(|_| Error::EncryptError)?;
        Ok(OutboundOpaqueMessage::new(
            message.typ,
            message.version,
            payload,
        ))
    }
}

impl<C: BlockCipherDecrypt<BlockSize = U16> + Clone + Send + Sync> MessageDecrypter
    for CbcRecord<C>
{
    fn decrypt<'a>(
        &mut self,
        mut message: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let (iv, ciphertext) = message
            .payload
            .split_first_chunk_mut::<BLOCK_LEN>()
            .ok_or(Error::DecryptError)?;
        if ciphertext.len() <= MAC_LEN || ciphertext.len() > MAX_CONTENT + MAC_LEN + MAX_PADDING {
            return Err(Error::DecryptError);
        }
        let plaintext = cbc::Decryptor::inner_iv_init(self.aes.clone(), &(*iv).into())
            .decrypt_padded::<NoPadding>(ciphertext)
            .map_err(|_| Error::DecryptError)?;

        // The record length is public. Scan every possible pad length and MAC
        // position for this length before making any decision about validity.
        let padding_byte = plaintext[plaintext.len() - 1];
        let padding_len = u16::from(padding_byte) + 1;
        let max_padding = MAX_PADDING.min(plaintext.len() - MAC_LEN);
        let length_valid = !((max_padding as u16).ct_lt(&padding_len));
        let content_len = plaintext.len()
            - MAC_LEN
            - usize::from(u16::conditional_select(&1, &padding_len, length_valid));
        let mut valid = length_valid;
        let mut received = [0u8; MAC_LEN];
        for pad in 1..=max_padding {
            let inner_padding = !padding_len.ct_lt(&(pad as u16));
            valid &= !inner_padding | plaintext[plaintext.len() - pad].ct_eq(&padding_byte);
            let mac_end = plaintext.len() - pad;
            let matching_length = padding_len.ct_eq(&(pad as u16));
            for (out, byte) in received
                .iter_mut()
                .zip(&plaintext[mac_end - MAC_LEN..mac_end])
            {
                out.conditional_assign(byte, matching_length);
            }
        }
        let header = make_tls12_aad(seq, message.typ, message.version, content_len);
        let tag = self.mac.tag(
            &header,
            plaintext,
            content_len,
            plaintext.len() - MAC_LEN - max_padding..=plaintext.len() - MAC_LEN - 1,
        );
        if !bool::from(valid & received.ct_eq(&tag)) {
            return Err(Error::DecryptError);
        }
        if content_len > MAX_CONTENT {
            return Err(Error::PeerSentOversizedRecord);
        }
        Ok(message.into_plain_message_range(BLOCK_LEN..BLOCK_LEN + content_len))
    }
}

struct Sha1Mac {
    inner: Zeroizing<[u32; 5]>,
    outer: Zeroizing<[u32; 5]>,
}

impl Sha1Mac {
    fn new(key: &[u8]) -> Self {
        let mut inner = Zeroizing::new(SHA1_IV);
        let mut outer = Zeroizing::new(SHA1_IV);
        let mut block = Zeroizing::new([0x36; HASH_BLOCK_LEN]);
        for (padded, byte) in block.iter_mut().zip(key) {
            *padded ^= byte;
        }
        compress(&mut inner, &[*block]);
        for byte in block.iter_mut() {
            *byte ^= 0x36 ^ 0x5c;
        }
        compress(&mut outer, &[*block]);
        Self { inner, outer }
    }

    fn tag(
        &self,
        header: &[u8; MAC_HEADER_LEN],
        data: &[u8],
        content_len: usize,
        public_range: std::ops::RangeInclusive<usize>,
    ) -> [u8; MAC_LEN] {
        let mut sha1 = Zeroizing::new(*self.inner);
        let mut block = Zeroizing::new([0; HASH_BLOCK_LEN]);
        let mut digest = Zeroizing::new([0; 5]);
        let message_len = MAC_HEADER_LEN + content_len;
        let bit_len = ((HASH_BLOCK_LEN + message_len) as u64 * 8).to_be_bytes();
        let final_block = ((message_len + 8) / HASH_BLOCK_LEN) as u32;
        let public_final_block = (MAC_HEADER_LEN + public_range.end() + 8) / HASH_BLOCK_LEN;
        let guaranteed_blocks = (MAC_HEADER_LEN + public_range.start()) / HASH_BLOCK_LEN;
        if guaranteed_blocks > 0 {
            block[..MAC_HEADER_LEN].copy_from_slice(header);
            block[MAC_HEADER_LEN..].copy_from_slice(&data[..HASH_BLOCK_LEN - MAC_HEADER_LEN]);
            compress(&mut sha1, &[*block]);
            let tail = &data[HASH_BLOCK_LEN - MAC_HEADER_LEN
                ..guaranteed_blocks * HASH_BLOCK_LEN - MAC_HEADER_LEN];
            compress(&mut sha1, tail.as_chunks::<HASH_BLOCK_LEN>().0);
        }

        // Only the final blocks can contain the secret CBC padding boundary.
        // Process all candidate blocks and select the real digest with masks.
        for index in guaranteed_blocks..=public_final_block {
            let last = (index as u32).ct_eq(&final_block);
            for (offset, byte) in block.iter_mut().enumerate() {
                let position = index * HASH_BLOCK_LEN + offset;
                let input = if position < MAC_HEADER_LEN {
                    header[position]
                } else {
                    data.get(position - MAC_HEADER_LEN).copied().unwrap_or(0)
                };
                let before_padding = (position as u32).ct_lt(&(message_len as u32));
                let first_padding = (position as u32).ct_eq(&(message_len as u32));
                *byte = u8::conditional_select(&0, &input, before_padding);
                byte.conditional_assign(&0x80, first_padding);
                if offset >= HASH_BLOCK_LEN - 8 {
                    byte.conditional_assign(&bit_len[offset + 8 - HASH_BLOCK_LEN], last);
                }
            }
            compress(&mut sha1, &[*block]);
            for (output, state) in digest.iter_mut().zip(sha1.iter()) {
                output.conditional_assign(state, last);
            }
        }

        block.zeroize();
        write_digest(&digest, &mut block[..MAC_LEN]);
        block[MAC_LEN] = 0x80;
        block[HASH_BLOCK_LEN - 8..]
            .copy_from_slice(&(((HASH_BLOCK_LEN + MAC_LEN) as u64 * 8).to_be_bytes()));
        *sha1 = *self.outer;
        compress(&mut sha1, &[*block]);
        let mut tag = [0; MAC_LEN];
        write_digest(&sha1, &mut tag);
        tag
    }
}

fn write_digest(state: &[u32; 5], output: &mut [u8]) {
    for (word, bytes) in state.iter().zip(output.as_chunks_mut::<4>().0) {
        *bytes = word.to_be_bytes();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};
    use rustls_shaped::{ContentType, ProtocolVersion};
    use sha1::Sha1;

    const KEY: [u8; MAC_LEN] = [0x19; MAC_LEN];

    fn reference_mac(header: &[u8], plaintext: &[u8]) -> [u8; MAC_LEN] {
        let mut mac = <Hmac<Sha1> as hmac::KeyInit>::new_from_slice(&KEY).unwrap();
        mac.update(header);
        mac.update(plaintext);
        mac.finalize().into_bytes().into()
    }

    #[test]
    fn cbc_mac_agrees_with_hmac_at_every_padding_boundary() {
        let mac = Sha1Mac::new(&KEY);
        let mut data = [0; 4096];
        for (index, byte) in data.iter_mut().enumerate() {
            *byte = index as u8;
        }
        for maximum in [31usize, 255, 319, 4095] {
            let minimum = maximum.saturating_sub(MAX_PADDING - 1);
            for length in minimum..=maximum {
                let header = make_tls12_aad(
                    1,
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    length,
                );
                assert_eq!(
                    mac.tag(&header, &data, length, minimum..=maximum),
                    reference_mac(&header, &data[..length]),
                    "content length {length} with public range {minimum}..={maximum}",
                );
            }
        }
    }

    #[test]
    fn cbc_accepts_long_padding_and_rejects_invalid_records() {
        let typ = ContentType::ApplicationData;
        let version = ProtocolVersion::TLSv1_2;
        let aes = Aes128::new(&[0x17; 16].into());
        let mut cipher = CbcRecord {
            aes: aes.clone(),
            mac: Sha1Mac::new(&KEY),
        };
        let plaintext = [42; 12];
        let tag = reference_mac(
            &make_tls12_aad(7, typ, version, plaintext.len()),
            &plaintext,
        );
        let mut record = vec![0x28; BLOCK_LEN];
        record.extend_from_slice(&plaintext);
        record.extend_from_slice(&tag);
        record.extend_from_slice(&[255; MAX_PADDING]);

        let seal = |mut record: Vec<u8>| {
            let (iv, body) = record.split_first_chunk_mut::<BLOCK_LEN>().unwrap();
            cbc::Encryptor::inner_iv_init(aes.clone(), &(*iv).into())
                .encrypt_padded::<NoPadding>(body, body.len())
                .unwrap();
            record
        };
        let valid = &mut seal(record.clone());
        assert_eq!(
            cipher
                .decrypt(InboundOpaqueMessage::new(typ, version, valid), 7)
                .unwrap()
                .payload,
            plaintext,
        );
        for offset in [BLOCK_LEN + plaintext.len(), record.len() - 2] {
            let mut invalid = record.clone();
            invalid[offset] ^= 1;
            let mut invalid = seal(invalid);
            assert!(matches!(
                cipher.decrypt(InboundOpaqueMessage::new(typ, version, &mut invalid), 7),
                Err(Error::DecryptError)
            ));
        }
    }
}
