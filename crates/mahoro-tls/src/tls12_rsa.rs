//! TLS 1.2 RSA key transport for fingerprinted TLSMirror clients.

use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Encrypt, PublicKey};
use rustls_shaped::crypto::KeyExchangeAlgorithm;
use rustls_shaped::crypto::ring::cipher_suite;
use rustls_shaped::crypto::tls12::RsaPremasterEncryptor;
use rustls_shaped::pki_types::CertificateDer;
use rustls_shaped::server::ParsedCertificate;
use rustls_shaped::{
    CipherSuite, CipherSuiteCommon, Error, SupportedCipherSuite, Tls12CipherSuite,
};

use crate::tls12_sequence::ShapedSequentialNonce;

#[derive(Debug)]
struct Rsa;

impl RsaPremasterEncryptor for Rsa {
    fn encrypt(&self, cert: &CertificateDer<'_>, premaster: &[u8; 48]) -> Result<Vec<u8>, Error> {
        let spki = ParsedCertificate::try_from(cert)?.subject_public_key_info();
        let key = PublicKey::from_public_key_der(spki.as_ref()).map_err(|_| {
            Error::General("TLS 1.2 key transport requires an RSA certificate".into())
        })?;
        key.encrypt(&mut getrandom::SysRng, Pkcs1v15Encrypt, premaster)
            .map_err(|error| {
                Error::General(format!("TLS 1.2 RSA premaster encryption failed: {error}"))
            })
    }
}

pub(crate) const ENCRYPTOR: &dyn RsaPremasterEncryptor = &Rsa;

pub(crate) const fn with_rsa_key_transport(mut suite: Tls12CipherSuite) -> Tls12CipherSuite {
    suite.kx = KeyExchangeAlgorithm::RSA;
    suite.sign = &[];
    suite
}

const AES128_GCM: Tls12CipherSuite = rsa_gcm(
    cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
);
const AES256_GCM: Tls12CipherSuite = rsa_gcm(
    cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384,
);
static AES128_GCM_SEQUENCE: ShapedSequentialNonce = ShapedSequentialNonce(AES128_GCM.aead_alg);
static AES256_GCM_SEQUENCE: ShapedSequentialNonce = ShapedSequentialNonce(AES256_GCM.aead_alg);

const fn rsa_gcm(template: SupportedCipherSuite, id: CipherSuite) -> Tls12CipherSuite {
    let SupportedCipherSuite::Tls12(template) = template else {
        panic!("TLS 1.2 GCM suite required");
    };
    with_rsa_key_transport(Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: id,
            hash_provider: template.common.hash_provider,
            confidentiality_limit: template.common.confidentiality_limit,
        },
        prf_provider: template.prf_provider,
        kx: template.kx,
        sign: template.sign,
        aead_alg: template.aead_alg,
    })
}

pub(crate) fn gcm_suites(sequence_nonces: bool) -> &'static [SupportedCipherSuite] {
    const NORMAL: &[SupportedCipherSuite] = &[
        SupportedCipherSuite::Tls12(&AES128_GCM),
        SupportedCipherSuite::Tls12(&AES256_GCM),
    ];
    const SEQUENCE: &[SupportedCipherSuite] = &[
        SupportedCipherSuite::Tls12(&Tls12CipherSuite {
            aead_alg: &AES128_GCM_SEQUENCE,
            ..AES128_GCM
        }),
        SupportedCipherSuite::Tls12(&Tls12CipherSuite {
            aead_alg: &AES256_GCM_SEQUENCE,
            ..AES256_GCM
        }),
    ];
    if sequence_nonces { SEQUENCE } else { NORMAL }
}
