use std::{
    cell::Cell,
    sync::{Arc, LazyLock},
};

use rustls::{
    CipherSuite, CipherSuiteCommon, SupportedCipherSuite, Tls13CipherSuite,
    crypto::{
        ActiveKeyExchange, CryptoProvider, hmac,
        ring::{self, cipher_suite},
        tls13::{Hkdf, HkdfExpander, OkmBlock, OutputLengthError},
    },
};

thread_local! {
    // rustls derives the next traffic secret synchronously in write_hs and next_packet_keys.
    static LEGACY_UPDATE: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn with_update_label<T>(legacy: bool, operation: impl FnOnce() -> T) -> T {
    LEGACY_UPDATE.with(|flag| {
        struct Reset<'a>(&'a Cell<bool>, bool);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.0.set(self.1);
            }
        }
        let _reset = Reset(flag, flag.replace(legacy));
        operation()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn only_the_v2_key_update_label_changes_inside_the_compatibility_scope() {
        // The traffic secret and standard v2 outputs come from RFC 9369, Appendix A.5.
        let input = OkmBlock::new(&hex!(
            "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b"
        ));
        let provider = CHACHA20.tls13().unwrap().hkdf_provider;
        let label: &[&[u8]] = &[b"\0\x20", b"\x0f", b"tls13 ", b"quicv2 ku", b"\0", b""];
        let standard = hex!("c69374c49e3d2a9466fa689e49d476db5d0dfbc87d32ceeaa6343fd0ae4c7d88");
        let legacy = hex!("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9");
        let update = || provider.expander_for_okm(&input).expand_block(label);
        assert_eq!(update().as_ref(), standard);
        with_update_label(true, || {
            assert_eq!(update().as_ref(), legacy);
            assert_eq!(with_update_label(false, &update).as_ref(), standard);
            assert_eq!(update().as_ref(), legacy);

            let mut key = [0; 32];
            provider
                .expander_for_okm(&input)
                .expand_slice(
                    &[b"\0\x20", b"\x10", b"tls13 ", b"quicv2 key", b"\0", b""],
                    &mut key,
                )
                .unwrap();
            assert_eq!(
                key,
                hex!("3bfcddd72bcf02541d7fa0dd1f5f9eeea817e09a6963a0e6c7df0f9a1bab90f2")
            );
        });
        assert_eq!(update().as_ref(), standard);
    }
}

/// A ring TLS provider that also supports the pinned Mihomo peer's QUIC v2 key updates.
///
/// The QUIC session selects the legacy update label only after JLS authentication when the
/// peer's TLS transport parameters omit RFC 9368 version information. Packet and header
/// protection still use the QUIC v2 labels.
pub fn mihomo_quic_provider() -> Arc<CryptoProvider> {
    static PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
        let mut provider = ring::default_provider();
        for suite in &mut provider.cipher_suites {
            *suite = match suite.suite() {
                CipherSuite::TLS13_AES_128_GCM_SHA256 => AES_128,
                CipherSuite::TLS13_AES_256_GCM_SHA384 => AES_256,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => CHACHA20,
                _ => *suite,
            };
        }
        Arc::new(provider)
    });
    PROVIDER.clone()
}

macro_rules! with_legacy_hkdf {
    ($suite:ident) => {{
        const ORIGINAL: &Tls13CipherSuite = cipher_suite::$suite.tls13().unwrap();
        static HKDF: LegacyHkdf = LegacyHkdf(ORIGINAL.hkdf_provider);
        static SUITE: Tls13CipherSuite = Tls13CipherSuite {
            common: CipherSuiteCommon {
                suite: ORIGINAL.common.suite,
                hash_provider: ORIGINAL.common.hash_provider,
                confidentiality_limit: ORIGINAL.common.confidentiality_limit,
            },
            hkdf_provider: &HKDF,
            aead_alg: ORIGINAL.aead_alg,
            quic: ORIGINAL.quic,
        };
        SupportedCipherSuite::Tls13(&SUITE)
    }};
}

static AES_128: SupportedCipherSuite = with_legacy_hkdf!(TLS13_AES_128_GCM_SHA256);
static AES_256: SupportedCipherSuite = with_legacy_hkdf!(TLS13_AES_256_GCM_SHA384);
static CHACHA20: SupportedCipherSuite = with_legacy_hkdf!(TLS13_CHACHA20_POLY1305_SHA256);

struct LegacyHkdf(&'static dyn Hkdf);

impl Hkdf for LegacyHkdf {
    fn extract_from_zero_ikm(&self, salt: Option<&[u8]>) -> Box<dyn HkdfExpander> {
        self.0.extract_from_zero_ikm(salt)
    }

    fn extract_from_secret(&self, salt: Option<&[u8]>, secret: &[u8]) -> Box<dyn HkdfExpander> {
        self.0.extract_from_secret(salt, secret)
    }

    fn extract_from_kx_shared_secret(
        &self,
        salt: Option<&[u8]>,
        kx: Box<dyn ActiveKeyExchange>,
        peer_pub_key: &[u8],
    ) -> Result<Box<dyn HkdfExpander>, rustls::Error> {
        self.0.extract_from_kx_shared_secret(salt, kx, peer_pub_key)
    }

    fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn HkdfExpander> {
        let expander = self.0.expander_for_okm(okm);
        if LEGACY_UPDATE.get() {
            return Box::new(LegacyUpdateExpander(expander));
        }
        expander
    }

    fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> hmac::Tag {
        self.0.hmac_sign(key, message)
    }

    fn fips(&self) -> bool {
        self.0.fips()
    }
}

struct LegacyUpdateExpander(Box<dyn HkdfExpander>);

impl HkdfExpander for LegacyUpdateExpander {
    fn expand_slice(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), OutputLengthError> {
        self.0.expand_slice(info, output)
    }

    fn expand_block(&self, info: &[&[u8]]) -> OkmBlock {
        // HKDF-Expand-Label encodes the length of the combined TLS prefix and label.
        if let [length, b"\x0f", b"tls13 ", b"quicv2 ku", b"\0", b""] = info {
            return self
                .0
                .expand_block(&[length, b"\x0d", b"tls13 ", b"quic ku", b"\0", b""]);
        }
        self.0.expand_block(info)
    }

    fn hash_len(&self) -> usize {
        self.0.hash_len()
    }
}
