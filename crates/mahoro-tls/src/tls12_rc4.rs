//! RC4/HMAC-SHA1 records for explicit TLSMirror fingerprints that offer them.

use hmac::{Hmac, Mac};
use rc4::{KeyInit, Rc4, StreamCipher};
use rustls_shaped::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls12AeadAlgorithm, UnsupportedOperationError, make_tls12_aad,
};
use rustls_shaped::crypto::ring::cipher_suite;
use rustls_shaped::{
    CipherSuite, ConnectionTrafficSecrets, Error, SignatureScheme, SupportedCipherSuite,
    Tls12CipherSuite,
};
use sha1::Sha1;

use crate::legacy_tls::{suite, with_legacy_prf};
use crate::tls12_rsa::with_rsa_key_transport;

const KEY_LEN: usize = 16;
const MAC_LEN: usize = 20;
const MAX_CONTENT: usize = 16 * 1024;

const ECDSA: Tls12CipherSuite = suite(
    cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_RC4_128_SHA,
    &Rc4Suite,
);
const RSA: Tls12CipherSuite = suite(
    cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_RC4_128_SHA,
    &Rc4Suite,
);
const STATIC_RSA: Tls12CipherSuite = with_rsa_key_transport(suite(
    cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_RSA_WITH_RC4_128_SHA,
    &Rc4Suite,
));

pub(crate) const SUITES: &[SupportedCipherSuite] = &[
    SupportedCipherSuite::Tls12(&ECDSA),
    SupportedCipherSuite::Tls12(&RSA),
    SupportedCipherSuite::Tls12(&STATIC_RSA),
];

pub(crate) const LEGACY_SUITES: &[Tls12CipherSuite] = &[
    with_legacy_prf(ECDSA, &[SignatureScheme::ECDSA_SHA1_Legacy]),
    with_legacy_prf(RSA, &[SignatureScheme::RSA_PKCS1_SHA1]),
    with_legacy_prf(STATIC_RSA, &[]),
];

struct Rc4Suite;

impl Tls12AeadAlgorithm for Rc4Suite {
    fn mac_key_len(&self) -> usize {
        MAC_LEN
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: KEY_LEN,
            fixed_iv_len: 0,
            explicit_nonce_len: 0,
        }
    }

    fn encrypter_with_mac_key(
        &self,
        key: AeadKey,
        _iv: &[u8],
        _extra: &[u8],
        mac_key: &[u8],
    ) -> Box<dyn MessageEncrypter> {
        Box::new(Rc4Record::new(&key, mac_key))
    }

    fn decrypter_with_mac_key(
        &self,
        key: AeadKey,
        _iv: &[u8],
        mac_key: &[u8],
    ) -> Box<dyn MessageDecrypter> {
        Box::new(Rc4Record::new(&key, mac_key))
    }

    fn encrypter(&self, _key: AeadKey, _iv: &[u8], _extra: &[u8]) -> Box<dyn MessageEncrypter> {
        unreachable!("the TLS key schedule supplies a separate RC4 MAC key")
    }

    fn decrypter(&self, _key: AeadKey, _iv: &[u8]) -> Box<dyn MessageDecrypter> {
        unreachable!("the TLS key schedule supplies a separate RC4 MAC key")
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

struct Rc4Record {
    cipher: Rc4,
    mac: Hmac<Sha1>,
}

impl Rc4Record {
    fn new(key: &AeadKey, mac_key: &[u8]) -> Self {
        Self {
            cipher: Rc4::new_from_slice(key.as_ref()).expect("TLS RC4 key size"),
            mac: <Hmac<Sha1> as KeyInit>::new_from_slice(mac_key).expect("TLS HMAC key size"),
        }
    }
}

impl MessageEncrypter for Rc4Record {
    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + MAC_LEN
    }

    fn encrypt(
        &mut self,
        message: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let content_len = message.payload.len();
        let mut payload = PrefixedPayload::with_capacity(self.encrypted_payload_len(content_len));
        payload.extend_from_chunks(&message.payload);
        let mut mac = self.mac.clone();
        mac.update(&make_tls12_aad(
            seq,
            message.typ,
            message.version,
            content_len,
        ));
        mac.update(payload.as_ref());
        payload.extend_from_slice(&mac.finalize().into_bytes());
        self.cipher.apply_keystream(payload.as_mut());
        Ok(OutboundOpaqueMessage::new(
            message.typ,
            message.version,
            payload,
        ))
    }
}

impl MessageDecrypter for Rc4Record {
    fn decrypt<'a>(
        &mut self,
        mut message: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let content_len = message
            .payload
            .len()
            .checked_sub(MAC_LEN)
            .ok_or(Error::DecryptError)?;
        self.cipher.apply_keystream(&mut message.payload);
        let (content, tag) = message.payload.split_at(content_len);
        let mut mac = self.mac.clone();
        mac.update(&make_tls12_aad(
            seq,
            message.typ,
            message.version,
            content_len,
        ));
        mac.update(content);
        mac.verify_slice(tag).map_err(|_| Error::DecryptError)?;
        if content_len > MAX_CONTENT {
            return Err(Error::PeerSentOversizedRecord);
        }
        Ok(message.into_plain_message_range(0..content_len))
    }
}
