//! The TLS 1.0 and 1.1 transcript, PRF, and server key exchange signatures.

use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Sign, PublicKey};
use rustls_shaped::client::danger::HandshakeSignatureValid;
use rustls_shaped::crypto::ActiveKeyExchange;
use rustls_shaped::crypto::hash::{self, Context, Hash, HashAlgorithm};
use rustls_shaped::crypto::tls12::{LegacyClientConfig, LegacySignatureVerifier, Prf};
use rustls_shaped::pki_types::CertificateDer;
use rustls_shaped::server::ParsedCertificate;
use rustls_shaped::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};
use sha1::{Digest, Sha1};

pub(crate) fn config(tls10: bool, tls11: bool) -> Option<LegacyClientConfig> {
    (tls10 || tls11).then_some(LegacyClientConfig {
        tls10: if tls10 {
            &crate::tls12_cbc::TLS10_SUITES
        } else {
            &[]
        },
        tls11: if tls11 {
            &crate::tls12_cbc::TLS11_SUITES
        } else {
            &[]
        },
        verifier: &ServerSignature,
    })
}

pub(crate) struct LegacyHash;

#[derive(Clone, Default)]
struct LegacyTranscript {
    md5: Md5,
    sha1: Sha1,
}

impl Hash for LegacyHash {
    fn start(&self) -> Box<dyn Context> {
        Box::<LegacyTranscript>::default()
    }

    fn hash(&self, data: &[u8]) -> hash::Output {
        let mut transcript = LegacyTranscript::default();
        transcript.update(data);
        transcript.digest()
    }

    fn output_len(&self) -> usize {
        36
    }

    fn algorithm(&self) -> HashAlgorithm {
        // The combined hash has no TLS HashAlgorithm wire identifier.
        HashAlgorithm::Unknown(0xff)
    }
}

impl LegacyTranscript {
    fn digest(self) -> hash::Output {
        let mut bytes = [0; 36];
        bytes[..16].copy_from_slice(&self.md5.finalize());
        bytes[16..].copy_from_slice(&self.sha1.finalize());
        hash::Output::new(&bytes)
    }
}

impl Context for LegacyTranscript {
    fn fork_finish(&self) -> hash::Output {
        self.clone().digest()
    }

    fn fork(&self) -> Box<dyn Context> {
        Box::new(self.clone())
    }

    fn finish(self: Box<Self>) -> hash::Output {
        self.digest()
    }

    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.md5, data);
        Digest::update(&mut self.sha1, data);
    }
}

pub(crate) struct LegacyPrf;

impl Prf for LegacyPrf {
    fn for_key_exchange(
        &self,
        output: &mut [u8; 48],
        kx: Box<dyn ActiveKeyExchange>,
        peer_key: &[u8],
        label: &[u8],
        seed: &[u8],
    ) -> Result<(), Error> {
        let secret = kx.complete_for_tls_version(peer_key, &rustls_shaped::version::TLS12)?;
        self.for_secret(output, secret.secret_bytes(), label, seed);
        Ok(())
    }

    fn for_secret(&self, output: &mut [u8], secret: &[u8], label: &[u8], seed: &[u8]) {
        // For odd-length secrets the middle byte belongs to both halves.
        let half = secret.len().div_ceil(2);
        output.fill(0);
        xor_p_hash::<Hmac<Md5>>(output, &secret[..half], label, seed);
        xor_p_hash::<Hmac<Sha1>>(output, &secret[secret.len() - half..], label, seed);
    }
}

fn xor_p_hash<M: Mac + KeyInit + Clone>(output: &mut [u8], key: &[u8], label: &[u8], seed: &[u8]) {
    let mac = <M as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    let mut initial = mac.clone();
    initial.update(label);
    initial.update(seed);
    let mut a = initial.finalize().into_bytes();
    for chunk in output.chunks_mut(a.len()) {
        let mut block = mac.clone();
        block.update(&a);
        block.update(label);
        block.update(seed);
        for (byte, mask) in chunk.iter_mut().zip(block.finalize().into_bytes()) {
            *byte ^= mask;
        }
        let mut next = mac.clone();
        next.update(&a);
        a = next.finalize().into_bytes();
    }
}

#[derive(Debug)]
struct ServerSignature;

impl LegacySignatureVerifier for ServerSignature {
    fn verify(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let spki = ParsedCertificate::try_from(cert)?.subject_public_key_info();
        let sig = signature.signature();
        let valid = match signature.scheme {
            SignatureScheme::RSA_PKCS1_SHA1 => {
                let digest = LegacyHash.hash(message);
                PublicKey::from_public_key_der(spki.as_ref()).is_ok_and(|key| {
                    key.verify(Pkcs1v15Sign::new_unprefixed(), digest.as_ref(), sig)
                        .is_ok()
                })
            }
            SignatureScheme::ECDSA_SHA1_Legacy => {
                verify_ecdsa(spki.as_ref(), &Sha1::digest(message), sig)
            }
            _ => false,
        };
        if valid {
            Ok(HandshakeSignatureValid::assertion())
        } else {
            Err(Error::InvalidCertificate(CertificateError::BadSignature))
        }
    }
}

fn verify_ecdsa(spki: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    // Left-pad SHA-1 to the size of each curve's field for the prehash API.
    let mut padded = [0; 66];
    padded[66 - digest.len()..].copy_from_slice(digest);
    if let Ok(key) = p256::ecdsa::VerifyingKey::from_public_key_der(spki) {
        return p256::ecdsa::Signature::from_der(signature)
            .is_ok_and(|sig| key.verify_prehash(&padded[34..], &sig).is_ok());
    }
    if let Ok(key) = p384::ecdsa::VerifyingKey::from_public_key_der(spki) {
        return p384::ecdsa::Signature::from_der(signature)
            .is_ok_and(|sig| key.verify_prehash(&padded[18..], &sig).is_ok());
    }
    if let Ok(key) = p521::ecdsa::VerifyingKey::from_public_key_der(spki) {
        // P-521's conversion truncates the final seven bits of 66-byte input.
        // A 65-byte input holds the entire digest without truncation.
        return p521::ecdsa::Signature::from_der(signature)
            .is_ok_and(|sig| key.verify_prehash(&padded[1..], &sig).is_ok());
    }
    false
}
