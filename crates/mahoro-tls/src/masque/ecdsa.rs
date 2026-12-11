use std::sync::Arc;

use p521::ecdsa::signature::hazmat::PrehashVerifier;
use rustls::pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, SignatureVerificationAlgorithm,
    SubjectPublicKeyInfoDer, alg_id,
};
use rustls_shaped::client::ResolvesClientCert;
use rustls_shaped::sign::{CertifiedKey, Signer, SigningKey};
use rustls_shaped::{Error, ProtocolVersion, SignatureAlgorithm, SignatureScheme};
use sha2::{Digest, Sha256, Sha384, Sha512};
use time::{Duration, OffsetDateTime};
use yasna::models::{GeneralizedTime, UTCTime};
use yasna::{DERWriter, Tag, construct_der};

use crate::legacy_tls::P521ClientKey;

pub(super) const P521_SHA256: &[&dyn SignatureVerificationAlgorithm] =
    &[&P521Verification(Hash::Sha256)];
pub(super) const P521_SHA384: &[&dyn SignatureVerificationAlgorithm] =
    &[&P521Verification(Hash::Sha384)];

#[derive(Clone, Copy, Debug)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn from_scheme(scheme: SignatureScheme) -> Option<Self> {
        match scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256 => Some(Self::Sha256),
            SignatureScheme::ECDSA_NISTP384_SHA384 => Some(Self::Sha384),
            SignatureScheme::ECDSA_NISTP521_SHA512 => Some(Self::Sha512),
            _ => None,
        }
    }

    fn digest_p521(self, message: &[u8]) -> [u8; 64] {
        // Left-padding short hashes preserves the ECDSA integer and meets RustCrypto's size limit.
        let mut digest = [0u8; 64];
        match self {
            Self::Sha256 => digest[32..].copy_from_slice(&Sha256::digest(message)),
            Self::Sha384 => digest[16..].copy_from_slice(&Sha384::digest(message)),
            Self::Sha512 => digest.copy_from_slice(&Sha512::digest(message)),
        }
        digest
    }

    fn signature_alg_id(self) -> AlgorithmIdentifier {
        match self {
            Self::Sha256 => alg_id::ECDSA_SHA256,
            Self::Sha384 => alg_id::ECDSA_SHA384,
            Self::Sha512 => alg_id::ECDSA_SHA512,
        }
    }
}

#[derive(Debug)]
struct P521Verification(Hash);

impl SignatureVerificationAlgorithm for P521Verification {
    fn verify_signature(
        &self,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key = p521::ecdsa::VerifyingKey::from_sec1_bytes(key).map_err(|_| InvalidSignature)?;
        let signature =
            p521::ecdsa::Signature::from_der(signature).map_err(|_| InvalidSignature)?;
        key.verify_prehash(&self.0.digest_p521(message), &signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P521
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.0.signature_alg_id()
    }
}

#[derive(Debug)]
pub(super) struct VersionedIdentity {
    pub(super) tls12: Arc<CertifiedKey>,
    pub(super) tls13: Option<Arc<CertifiedKey>>,
}

impl ResolvesClientCert for VersionedIdentity {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.tls13.clone()
    }

    fn resolve_for_version(
        &self,
        version: ProtocolVersion,
        _: &[&[u8]],
        _: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        if version == ProtocolVersion::TLSv1_2 {
            Some(self.tls12.clone())
        } else {
            self.tls13.clone()
        }
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[derive(Debug)]
pub(super) struct P521Tls12Key(pub(super) P521ClientKey);

impl SigningKey for P521Tls12Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.iter().find_map(|&scheme| {
            let hash = Hash::from_scheme(scheme)?;
            Some(Box::new(P521Tls12Signer {
                key: self.0.clone(),
                scheme,
                hash,
            }) as Box<dyn Signer>)
        })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.0.public_key_der().into())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

#[derive(Debug)]
struct P521Tls12Signer {
    key: P521ClientKey,
    scheme: SignatureScheme,
    hash: Hash,
}

impl Signer for P521Tls12Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.key.sign_digest(&self.hash.digest_p521(message))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

impl rustls_jls::sign::SigningKey for P521ClientKey {
    fn choose_scheme(
        &self,
        offered: &[rustls_jls::SignatureScheme],
    ) -> Option<Box<dyn rustls_jls::sign::Signer>> {
        offered
            .contains(&rustls_jls::SignatureScheme::ECDSA_NISTP521_SHA512)
            .then(|| Box::new(self.clone()) as Box<dyn rustls_jls::sign::Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.public_key_der().into())
    }

    fn algorithm(&self) -> rustls_jls::SignatureAlgorithm {
        rustls_jls::SignatureAlgorithm::ECDSA
    }
}

impl rustls_jls::sign::Signer for P521ClientKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls_jls::Error> {
        self.sign_digest(&Hash::Sha512.digest_p521(message))
            .map_err(|error| rustls_jls::Error::General(error.to_string()))
    }

    fn scheme(&self) -> rustls_jls::SignatureScheme {
        rustls_jls::SignatureScheme::ECDSA_NISTP521_SHA512
    }
}

pub(super) fn p521_certificate(key: &P521ClientKey) -> Result<CertificateDer<'static>, String> {
    self_signed_certificate(key.public_key_der(), alg_id::ECDSA_SHA512, |message| {
        key.sign_digest(&Hash::Sha512.digest_p521(message))
            .map_err(|error| error.to_string())
    })
}

fn self_signed_certificate(
    spki: &[u8],
    signature_algorithm: AlgorithmIdentifier,
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<CertificateDer<'static>, String> {
    let algorithm = |writer: DERWriter<'_>| {
        writer.write_sequence(|fields| fields.next().write_der(signature_algorithm.as_ref()));
    };
    let start = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .map_err(|error| error.to_string())?;
    let end = start + Duration::days(1);
    let tbs = construct_der(|writer| {
        writer.write_sequence(|fields| {
            fields
                .next()
                .write_tagged(Tag::context(0), |version| version.write_u8(2));
            fields.next().write_u8(0); // serial number
            algorithm(fields.next());
            fields.next().write_sequence(|_| {}); // empty issuer
            fields.next().write_sequence(|validity| {
                write_time(validity.next(), start);
                write_time(validity.next(), end);
            });
            fields.next().write_sequence(|_| {}); // empty subject
            fields.next().write_der(spki);
        })
    });
    let signature = sign(&tbs)?;
    Ok(construct_der(|writer| {
        writer.write_sequence(|fields| {
            fields.next().write_der(&tbs);
            algorithm(fields.next());
            fields
                .next()
                .write_bitvec_bytes(&signature, signature.len() * 8);
        })
    })
    .into())
}

fn write_time(writer: DERWriter<'_>, time: OffsetDateTime) {
    if let Some(time) = UTCTime::from_datetime_opt(time) {
        writer.write_utctime(&time);
    } else {
        writer.write_generalized_time(&GeneralizedTime::from_datetime(time));
    }
}
