use std::sync::Arc;

use rustls::crypto::cipher::{
    AeadKey, KeyBlockShape, MessageDecrypter, MessageEncrypter, Tls12AeadAlgorithm,
    UnsupportedOperationError,
};
use rustls::crypto::{CryptoProvider, ring::cipher_suite};
use rustls::{CipherSuiteCommon, ConnectionTrafficSecrets, SupportedCipherSuite, Tls12CipherSuite};

use crate::ca::default_crypto_provider;

struct SequentialNonce(&'static dyn Tls12AeadAlgorithm);

impl Tls12AeadAlgorithm for SequentialNonce {
    fn encrypter(&self, key: AeadKey, iv: &[u8], _extra: &[u8]) -> Box<dyn MessageEncrypter> {
        // Ring XORs this suffix with the record sequence. A zero suffix puts
        // the sequence itself on the wire, as expected by the Go TLS carrier.
        self.0.encrypter(key, iv, &[0; 8])
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        self.0.decrypter(key, iv)
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        self.0.key_block_shape()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: &[u8],
        _extra: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        self.0.extract_keys(key, iv, &[0; 8])
    }
}

macro_rules! sequential_suites {
    ($($name:ident),+ $(,)?) => {
        $(static $name: Tls12CipherSuite = {
            const BASE: &Tls12CipherSuite = match cipher_suite::$name {
                SupportedCipherSuite::Tls12(suite) => suite,
                _ => panic!("expected a TLS 1.2 cipher suite"),
            };
            static AEAD: SequentialNonce = SequentialNonce(BASE.aead_alg);

            Tls12CipherSuite {
                common: CipherSuiteCommon {
                    suite: BASE.common.suite,
                    hash_provider: BASE.common.hash_provider,
                    confidentiality_limit: BASE.common.confidentiality_limit,
                },
                prf_provider: BASE.prf_provider,
                kx: BASE.kx,
                sign: BASE.sign,
                aead_alg: &AEAD,
            }
        };)+

        static SUITES: &[&Tls12CipherSuite] = &[$(&$name),+];
    };
}

sequential_suites!(
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
);

pub(crate) fn provider() -> Arc<CryptoProvider> {
    let mut provider = default_crypto_provider();
    for suite in &mut Arc::make_mut(&mut provider).cipher_suites {
        if let Some(replacement) = SUITES
            .iter()
            .find(|entry| entry.common.suite == suite.suite())
        {
            *suite = SupportedCipherSuite::Tls12(replacement);
        }
    }
    provider
}
