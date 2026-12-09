//! AES-CBC suites for ClientHello profiles that offer them.

use std::marker::PhantomData;
use std::ops::RangeInclusive;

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
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, Error, SignatureScheme,
    SupportedCipherSuite, Tls12CipherSuite,
};
use sha1::block_api::compress as compress_sha1;
use sha2::block_api::compress256 as compress_sha256;
use subtle::{ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};
use zeroize::{Zeroize, Zeroizing};

const BLOCK_LEN: usize = 16;
const MAX_MAC_LEN: usize = 32;
const MAX_PADDING: usize = 256;
const MAX_CONTENT: usize = 16 * 1024;
const HASH_BLOCK_LEN: usize = 64;
const MAC_HEADER_LEN: usize = 13;
static SHA1: ShaParameters<5> = ShaParameters {
    iv: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0],
    compress: compress_sha1,
};
static SHA256: ShaParameters<8> = ShaParameters {
    iv: [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ],
    compress: compress_sha256,
};

static AES128_SHA1: CbcSuite<Aes128, 5> = CbcSuite::new(&SHA1);
static AES256_SHA1: CbcSuite<Aes256, 5> = CbcSuite::new(&SHA1);
static AES128_SHA256: CbcSuite<Aes128, 8> = CbcSuite::new(&SHA256);
static AES128_SHA1_CHAINED: CbcSuite<Aes128, 5> = CbcSuite::new(&SHA1).with_chained_iv();
static AES256_SHA1_CHAINED: CbcSuite<Aes256, 5> = CbcSuite::new(&SHA1).with_chained_iv();

const fn suite(
    template: SupportedCipherSuite,
    suite: CipherSuite,
    algorithm: &'static dyn Tls12AeadAlgorithm,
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
        &AES128_SHA1,
    )),
    SupportedCipherSuite::Tls12(&suite(
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        &AES256_SHA1,
    )),
    SupportedCipherSuite::Tls12(&suite(
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        &AES128_SHA1,
    )),
    SupportedCipherSuite::Tls12(&suite(
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        &AES256_SHA1,
    )),
    SupportedCipherSuite::Tls12(&suite(
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        &AES128_SHA256,
    )),
    SupportedCipherSuite::Tls12(&suite(
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
        &AES128_SHA256,
    )),
];

pub(crate) const RSA_SUITES: &[SupportedCipherSuite] = &[
    SupportedCipherSuite::Tls12(&crate::tls12_rsa::with_rsa_key_transport(suite(
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
        &AES128_SHA1,
    ))),
    SupportedCipherSuite::Tls12(&crate::tls12_rsa::with_rsa_key_transport(suite(
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
        &AES256_SHA1,
    ))),
    SupportedCipherSuite::Tls12(&crate::tls12_rsa::with_rsa_key_transport(suite(
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA256,
        &AES128_SHA256,
    ))),
];

const fn legacy_suites(
    aes128: &'static dyn Tls12AeadAlgorithm,
    aes256: &'static dyn Tls12AeadAlgorithm,
) -> [Tls12CipherSuite; 6] {
    let ecdsa = cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    let rsa = cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
    let mut suites = [
        suite(
            ecdsa,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
            aes128,
        ),
        suite(
            ecdsa,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
            aes256,
        ),
        suite(rsa, CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, aes128),
        suite(rsa, CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, aes256),
        crate::tls12_rsa::with_rsa_key_transport(suite(
            rsa,
            CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
            aes128,
        )),
        crate::tls12_rsa::with_rsa_key_transport(suite(
            rsa,
            CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
            aes256,
        )),
    ];
    suites[0].sign = &[SignatureScheme::ECDSA_SHA1_Legacy];
    suites[1].sign = suites[0].sign;
    suites[2].sign = &[SignatureScheme::RSA_PKCS1_SHA1];
    suites[3].sign = suites[2].sign;
    let mut index = 0;
    while index < suites.len() {
        suites[index].common.hash_provider = &crate::legacy_tls::LegacyHash;
        suites[index].prf_provider = &crate::legacy_tls::LegacyPrf;
        index += 1;
    }
    suites
}

pub(crate) static TLS10_SUITES: [Tls12CipherSuite; 6] =
    legacy_suites(&AES128_SHA1_CHAINED, &AES256_SHA1_CHAINED);
pub(crate) static TLS11_SUITES: [Tls12CipherSuite; 6] = legacy_suites(&AES128_SHA1, &AES256_SHA1);

struct CbcSuite<C, const WORDS: usize> {
    hash: &'static ShaParameters<WORDS>,
    cipher: PhantomData<C>,
    chained_iv: bool,
}

impl<C: KeyInit, const WORDS: usize> CbcSuite<C, WORDS> {
    const fn new(hash: &'static ShaParameters<WORDS>) -> Self {
        Self {
            hash,
            cipher: PhantomData,
            chained_iv: false,
        }
    }

    const fn with_chained_iv(mut self) -> Self {
        self.chained_iv = true;
        self
    }

    fn record(&self, key: &AeadKey, iv: &[u8], mac_key: &[u8]) -> CbcRecord<C, WORDS> {
        CbcRecord {
            aes: C::new_from_slice(key.as_ref()).expect("TLS suite's AES key size"),
            mac: CbcMac::new(self.hash, mac_key),
            chained_iv: self
                .chained_iv
                .then(|| iv.try_into().expect("TLS 1.0 CBC IV")),
        }
    }
}

impl<C, const WORDS: usize> Tls12AeadAlgorithm for CbcSuite<C, WORDS>
where
    C: KeyInit
        + BlockCipherEncrypt<BlockSize = U16>
        + BlockCipherDecrypt<BlockSize = U16>
        + Clone
        + Send
        + Sync
        + 'static,
{
    fn mac_key_len(&self) -> usize {
        CbcMac::<WORDS>::LEN
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: C::key_size(),
            fixed_iv_len: if self.chained_iv { BLOCK_LEN } else { 0 },
            explicit_nonce_len: 0,
        }
    }

    fn encrypter_with_mac_key(
        &self,
        key: AeadKey,
        iv: &[u8],
        _: &[u8],
        mac_key: &[u8],
    ) -> Box<dyn MessageEncrypter> {
        Box::new(self.record(&key, iv, mac_key))
    }

    fn decrypter_with_mac_key(
        &self,
        key: AeadKey,
        iv: &[u8],
        mac_key: &[u8],
    ) -> Box<dyn MessageDecrypter> {
        Box::new(self.record(&key, iv, mac_key))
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

struct CbcRecord<C, const WORDS: usize> {
    aes: C,
    mac: CbcMac<WORDS>,
    chained_iv: Option<[u8; BLOCK_LEN]>,
}

impl<C, const WORDS: usize> CbcRecord<C, WORDS> {
    fn explicit_iv_len(&self) -> usize {
        if self.chained_iv.is_some() {
            0
        } else {
            BLOCK_LEN
        }
    }
}

impl<C: BlockCipherEncrypt<BlockSize = U16> + Clone + Send + Sync, const WORDS: usize>
    MessageEncrypter for CbcRecord<C, WORDS>
{
    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        self.explicit_iv_len() + ((payload_len + CbcMac::<WORDS>::LEN) / BLOCK_LEN + 1) * BLOCK_LEN
    }

    fn encrypt(
        &mut self,
        message: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let content_len = message.payload.len();
        let encrypted_len = self.encrypted_payload_len(content_len);
        let prefix_len = self.explicit_iv_len();
        let mut payload = PrefixedPayload::with_capacity(encrypted_len);
        let iv = match self.chained_iv {
            Some(iv) => iv,
            None => {
                let mut iv = [0; BLOCK_LEN];
                getrandom::fill(&mut iv).map_err(|_| Error::FailedToGetRandomBytes)?;
                payload.extend_from_slice(&iv);
                iv
            }
        };
        payload.extend_from_chunks(&message.payload);
        let header = make_tls12_aad(seq, message.typ, message.version, content_len);
        let mut tag = [0; MAX_MAC_LEN];
        let tag = &mut tag[..CbcMac::<WORDS>::LEN];
        self.mac.tag(
            &header,
            &payload.as_ref()[prefix_len..],
            content_len,
            content_len..=content_len,
            tag,
        );
        payload.extend_from_slice(tag);
        let padding_len = encrypted_len - prefix_len - content_len - tag.len();
        payload.extend_from_slice(&[(padding_len - 1) as u8; BLOCK_LEN][..padding_len]);
        let ciphertext = &mut payload.as_mut()[prefix_len..];
        cbc::Encryptor::inner_iv_init(self.aes.clone(), &iv.into())
            .encrypt_padded::<NoPadding>(ciphertext, ciphertext.len())
            .map_err(|_| Error::EncryptError)?;
        if let Some(iv) = self.chained_iv.as_mut() {
            *iv = *ciphertext.last_chunk::<BLOCK_LEN>().unwrap();
        }
        Ok(OutboundOpaqueMessage::new(
            message.typ,
            message.version,
            payload,
        ))
    }
}

impl<C: BlockCipherDecrypt<BlockSize = U16> + Clone + Send + Sync, const WORDS: usize>
    MessageDecrypter for CbcRecord<C, WORDS>
{
    fn decrypt<'a>(
        &mut self,
        mut message: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let prefix_len = self.explicit_iv_len();
        let (iv, ciphertext) = match self.chained_iv {
            Some(iv) => (iv, &mut *message.payload),
            None => {
                let (iv, ciphertext) = message
                    .payload
                    .split_first_chunk_mut::<BLOCK_LEN>()
                    .ok_or(Error::DecryptError)?;
                (*iv, ciphertext)
            }
        };
        let mac_len = CbcMac::<WORDS>::LEN;
        if ciphertext.len() <= mac_len || ciphertext.len() > MAX_CONTENT + mac_len + MAX_PADDING {
            return Err(Error::DecryptError);
        }
        let next_iv = self
            .chained_iv
            .map(|_| *ciphertext.last_chunk::<BLOCK_LEN>().unwrap());
        let plaintext = cbc::Decryptor::inner_iv_init(self.aes.clone(), &iv.into())
            .decrypt_padded::<NoPadding>(ciphertext)
            .map_err(|_| Error::DecryptError)?;

        // The record length is public. Scan every possible pad length and MAC
        // position for this length before making any decision about validity.
        let padding_byte = plaintext[plaintext.len() - 1];
        let padding_len = u16::from(padding_byte) + 1;
        let max_padding = MAX_PADDING.min(plaintext.len() - mac_len);
        let length_valid = !((max_padding as u16).ct_lt(&padding_len));
        let content_len = plaintext.len()
            - mac_len
            - usize::from(u16::conditional_select(&1, &padding_len, length_valid));
        let mut valid = length_valid;
        let mut received = [0u8; MAX_MAC_LEN];
        let received = &mut received[..mac_len];
        for pad in 1..=max_padding {
            let inner_padding = !padding_len.ct_lt(&(pad as u16));
            valid &= !inner_padding | plaintext[plaintext.len() - pad].ct_eq(&padding_byte);
            let mac_end = plaintext.len() - pad;
            let matching_length = padding_len.ct_eq(&(pad as u16));
            for (out, byte) in received
                .iter_mut()
                .zip(&plaintext[mac_end - mac_len..mac_end])
            {
                out.conditional_assign(byte, matching_length);
            }
        }
        let header = make_tls12_aad(seq, message.typ, message.version, content_len);
        let mut tag = [0; MAX_MAC_LEN];
        let tag = &mut tag[..mac_len];
        self.mac.tag(
            &header,
            plaintext,
            content_len,
            plaintext.len() - mac_len - max_padding..=plaintext.len() - mac_len - 1,
            tag,
        );
        if !bool::from(valid & received.ct_eq(tag)) {
            return Err(Error::DecryptError);
        }
        if content_len > MAX_CONTENT {
            return Err(Error::PeerSentOversizedRecord);
        }
        self.chained_iv = next_iv;
        Ok(message.into_plain_message_range(prefix_len..prefix_len + content_len))
    }
}

struct ShaParameters<const WORDS: usize> {
    iv: [u32; WORDS],
    compress: fn(&mut [u32; WORDS], &[[u8; HASH_BLOCK_LEN]]),
}

struct CbcMac<const WORDS: usize> {
    inner: Zeroizing<[u32; WORDS]>,
    outer: Zeroizing<[u32; WORDS]>,
    hash: &'static ShaParameters<WORDS>,
}

impl<const WORDS: usize> CbcMac<WORDS> {
    const LEN: usize = WORDS * size_of::<u32>();

    fn new(hash: &'static ShaParameters<WORDS>, key: &[u8]) -> Self {
        let mut inner = Zeroizing::new(hash.iv);
        let mut outer = Zeroizing::new(hash.iv);
        let mut block = Zeroizing::new([0x36; HASH_BLOCK_LEN]);
        for (padded, byte) in block.iter_mut().zip(key) {
            *padded ^= byte;
        }
        (hash.compress)(&mut inner, &[*block]);
        for byte in block.iter_mut() {
            *byte ^= 0x36 ^ 0x5c;
        }
        (hash.compress)(&mut outer, &[*block]);
        Self { inner, outer, hash }
    }

    fn tag(
        &self,
        header: &[u8; MAC_HEADER_LEN],
        data: &[u8],
        content_len: usize,
        public_range: RangeInclusive<usize>,
        tag: &mut [u8],
    ) {
        let mut state = Zeroizing::new(*self.inner);
        let mut block = Zeroizing::new([0; HASH_BLOCK_LEN]);
        let mut digest = Zeroizing::new([0; WORDS]);
        let compress = self.hash.compress;
        let message_len = MAC_HEADER_LEN + content_len;
        let bit_len = ((HASH_BLOCK_LEN + message_len) as u64 * 8).to_be_bytes();
        let final_block = ((message_len + 8) / HASH_BLOCK_LEN) as u32;
        let public_final_block = (MAC_HEADER_LEN + public_range.end() + 8) / HASH_BLOCK_LEN;
        let guaranteed_blocks = (MAC_HEADER_LEN + public_range.start()) / HASH_BLOCK_LEN;
        if guaranteed_blocks > 0 {
            block[..MAC_HEADER_LEN].copy_from_slice(header);
            block[MAC_HEADER_LEN..].copy_from_slice(&data[..HASH_BLOCK_LEN - MAC_HEADER_LEN]);
            compress(&mut state, &[*block]);
            let tail = &data[HASH_BLOCK_LEN - MAC_HEADER_LEN
                ..guaranteed_blocks * HASH_BLOCK_LEN - MAC_HEADER_LEN];
            compress(&mut state, tail.as_chunks::<HASH_BLOCK_LEN>().0);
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
            compress(&mut state, &[*block]);
            for (output, state) in digest.iter_mut().zip(state.iter()) {
                output.conditional_assign(state, last);
            }
        }

        block.zeroize();
        write_digest(digest.as_slice(), &mut block[..Self::LEN]);
        block[Self::LEN] = 0x80;
        block[HASH_BLOCK_LEN - 8..]
            .copy_from_slice(&(((HASH_BLOCK_LEN + Self::LEN) as u64 * 8).to_be_bytes()));
        *state = *self.outer;
        compress(&mut state, &[*block]);
        write_digest(state.as_slice(), tag);
    }
}

fn write_digest(state: &[u32], output: &mut [u8]) {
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
    use sha2::Sha256;

    const SHA1_KEY: [u8; 20] = [0x19; 20];
    const SHA256_KEY: [u8; 32] = [0x29; 32];

    fn reference_mac<H: Mac + hmac::KeyInit>(
        key: &[u8],
        header: &[u8],
        plaintext: &[u8],
    ) -> Vec<u8> {
        let mut mac = <H as hmac::KeyInit>::new_from_slice(key).unwrap();
        mac.update(header);
        mac.update(plaintext);
        mac.finalize().into_bytes().to_vec()
    }

    #[test]
    fn cbc_mac_agrees_with_hmac_at_every_padding_boundary() {
        assert_mac::<Hmac<Sha1>, 5>(&SHA1, &SHA1_KEY);
        assert_mac::<Hmac<Sha256>, 8>(&SHA256, &SHA256_KEY);
    }

    fn assert_mac<H: Mac + hmac::KeyInit, const WORDS: usize>(
        hash: &'static ShaParameters<WORDS>,
        key: &[u8],
    ) {
        let mac = CbcMac::new(hash, key);
        let mut tag = [0; MAX_MAC_LEN];
        let tag = &mut tag[..CbcMac::<WORDS>::LEN];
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
                mac.tag(&header, &data, length, minimum..=maximum, tag);
                assert_eq!(
                    tag,
                    reference_mac::<H>(key, &header, &data[..length]),
                    "content length {length} with public range {minimum}..={maximum}",
                );
            }
        }
    }

    #[test]
    fn cbc_accepts_long_padding_and_rejects_invalid_records() {
        assert_cbc_record::<Hmac<Sha1>, 5>(&SHA1, &SHA1_KEY);
        assert_cbc_record::<Hmac<Sha256>, 8>(&SHA256, &SHA256_KEY);
    }

    fn assert_cbc_record<H: Mac + hmac::KeyInit, const WORDS: usize>(
        hash: &'static ShaParameters<WORDS>,
        key: &[u8],
    ) {
        let typ = ContentType::ApplicationData;
        let version = ProtocolVersion::TLSv1_2;
        let aes = Aes128::new(&[0x17; 16].into());
        let mut cipher = CbcRecord {
            aes: aes.clone(),
            mac: CbcMac::new(hash, key),
            chained_iv: None,
        };
        let plaintext = &([42; BLOCK_LEN * 3])[..BLOCK_LEN * 3 - CbcMac::<WORDS>::LEN];
        let tag = reference_mac::<H>(
            key,
            &make_tls12_aad(7, typ, version, plaintext.len()),
            plaintext,
        );
        let mut record = vec![0x28; BLOCK_LEN];
        record.extend_from_slice(plaintext);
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
