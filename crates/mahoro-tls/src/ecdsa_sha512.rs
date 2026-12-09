//! Additional handshake signature verification for shaped TLSMirror clients.

use std::sync::OnceLock;

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use rustls_shaped::SignatureScheme;
use rustls_shaped::crypto::CryptoProvider;
use rustls_shaped::pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};
use sha2::{Digest, Sha512};

type Mapping = (
    SignatureScheme,
    &'static [&'static dyn SignatureVerificationAlgorithm],
);

pub(crate) fn configure(provider: &mut CryptoProvider) {
    static MAPPING: OnceLock<Vec<Mapping>> = OnceLock::new();
    provider.signature_verification_algorithms.mapping = MAPPING.get_or_init(|| {
        let mut mapping = provider.signature_verification_algorithms.mapping.to_vec();
        // TLS 1.3 takes the first algorithm and requires the matching P-521
        // key. TLS 1.2 treats the scheme as ECDSA with SHA-512 on any curve.
        const ALGORITHMS: &[&dyn SignatureVerificationAlgorithm] =
            &[&EcdsaSha512::P521, &EcdsaSha512::P256, &EcdsaSha512::P384];
        mapping.push((SignatureScheme::ECDSA_NISTP521_SHA512, ALGORITHMS));
        mapping
    });
}

#[derive(Debug)]
enum EcdsaSha512 {
    P256,
    P384,
    P521,
}

impl SignatureVerificationAlgorithm for EcdsaSha512 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let digest = Sha512::digest(message);
        match self {
            Self::P256 => {
                let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                    .map_err(|_| InvalidSignature)?;
                let signature =
                    p256::ecdsa::Signature::from_der(signature).map_err(|_| InvalidSignature)?;
                key.verify_prehash(&digest, &signature)
            }
            Self::P384 => {
                let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                    .map_err(|_| InvalidSignature)?;
                let signature =
                    p384::ecdsa::Signature::from_der(signature).map_err(|_| InvalidSignature)?;
                key.verify_prehash(&digest, &signature)
            }
            Self::P521 => {
                let key = p521::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                    .map_err(|_| InvalidSignature)?;
                let signature =
                    p521::ecdsa::Signature::from_der(signature).map_err(|_| InvalidSignature)?;
                key.verify_prehash(&digest, &signature)
            }
        }
        .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        match self {
            Self::P256 => alg_id::ECDSA_P256,
            Self::P384 => alg_id::ECDSA_P384,
            Self::P521 => alg_id::ECDSA_P521,
        }
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA512
    }
}
