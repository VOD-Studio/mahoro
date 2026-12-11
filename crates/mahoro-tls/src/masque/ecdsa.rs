use std::sync::Arc;

use p224::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p224::pkcs8::{DecodePrivateKey, EncodePublicKey};
use rustls::pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, PrivateKeyDer,
    SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer, alg_id,
};
use rustls_shaped::client::ResolvesClientCert;
use rustls_shaped::sign::{CertifiedKey, Signer, SigningKey};
use rustls_shaped::{Error, ProtocolVersion, SignatureAlgorithm, SignatureScheme};
use sha2::{Digest, Sha256, Sha384, Sha512};
use time::{Duration, OffsetDateTime};
use yasna::models::{GeneralizedTime, UTCTime};
use yasna::{DERWriter, Tag, construct_der};

use crate::legacy_tls::P521ClientKey;

// AlgorithmIdentifier contents for id-ecPublicKey with secp224r1 parameters.
const ECDSA_P224: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x21,
]);

pub(super) const TLS12_SHA256: &[&dyn SignatureVerificationAlgorithm] = &[
    &Verification::P521(Hash::Sha256),
    &Verification::P224(Hash::Sha256),
];
pub(super) const TLS12_SHA384: &[&dyn SignatureVerificationAlgorithm] = &[
    &Verification::P521(Hash::Sha384),
    &Verification::P224(Hash::Sha384),
];
pub(super) const TLS12_SHA512: &[&dyn SignatureVerificationAlgorithm] = {
    let [p521, p256, p384] = crate::ecdsa_sha512::ALGORITHMS;
    &[p521, p256, p384, &Verification::P224(Hash::Sha512)]
};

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

    fn with_digest<T>(self, message: &[u8], use_value: impl FnOnce(&[u8]) -> T) -> T {
        match self {
            Self::Sha256 => use_value(&Sha256::digest(message)),
            Self::Sha384 => use_value(&Sha384::digest(message)),
            Self::Sha512 => use_value(&Sha512::digest(message)),
        }
    }

    fn digest_p521(self, message: &[u8]) -> [u8; 64] {
        // Left-padding short hashes preserves the ECDSA integer and meets RustCrypto's size limit.
        self.with_digest(message, |value| {
            let mut digest = [0u8; 64];
            digest[64 - value.len()..].copy_from_slice(value);
            digest
        })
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
enum Verification {
    P224(Hash),
    P521(Hash),
}

impl SignatureVerificationAlgorithm for Verification {
    fn verify_signature(
        &self,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        match self {
            Self::P224(hash) => {
                let key = p224::ecdsa::VerifyingKey::from_sec1_bytes(key);
                let signature = p224::ecdsa::Signature::from_der(signature);
                key.and_then(|key| {
                    let signature = signature?;
                    hash.with_digest(message, |digest| key.verify_prehash(digest, &signature))
                })
            }
            Self::P521(hash) => {
                let key = p521::ecdsa::VerifyingKey::from_sec1_bytes(key);
                let signature = p521::ecdsa::Signature::from_der(signature);
                key.and_then(|key| key.verify_prehash(&hash.digest_p521(message), &signature?))
            }
        }
        .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        match self {
            Self::P224(_) => ECDSA_P224,
            Self::P521(_) => alg_id::ECDSA_P521,
        }
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        match self {
            Self::P224(hash) | Self::P521(hash) => hash.signature_alg_id(),
        }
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

#[derive(Clone, Debug)]
pub(super) enum Tls12Key {
    P224 {
        key: Arc<p224::ecdsa::SigningKey>,
        spki: Arc<[u8]>,
    },
    P256 {
        key: Arc<p256::ecdsa::SigningKey>,
        spki: Arc<[u8]>,
    },
    P384 {
        key: Arc<p384::ecdsa::SigningKey>,
        spki: Arc<[u8]>,
    },
    P521(P521ClientKey),
}

impl Tls12Key {
    pub(super) fn from_pkcs8(key: &PrivateKeyDer<'_>) -> Result<Self, String> {
        if let Ok(secret) = p256::SecretKey::from_pkcs8_der(key.secret_der()) {
            let spki = secret
                .public_key()
                .to_public_key_der()
                .map_err(|error| error.to_string())?;
            return Ok(Self::P256 {
                key: Arc::new(secret.into()),
                spki: Arc::from(spki.as_bytes()),
            });
        }
        let secret =
            p384::SecretKey::from_pkcs8_der(key.secret_der()).map_err(|error| error.to_string())?;
        let spki = secret
            .public_key()
            .to_public_key_der()
            .map_err(|error| error.to_string())?;
        Ok(Self::P384 {
            key: Arc::new(secret.into()),
            spki: Arc::from(spki.as_bytes()),
        })
    }

    pub(super) fn p224(secret: p224::SecretKey) -> Result<(CertificateDer<'static>, Self), String> {
        let spki = secret
            .public_key()
            .to_public_key_der()
            .map_err(|error| error.to_string())?;
        let key = Self::P224 {
            key: Arc::new(secret.into()),
            spki: Arc::from(spki.as_bytes()),
        };
        let certificate =
            self_signed_certificate(key.public_key_der(), alg_id::ECDSA_SHA256, |message| {
                key.sign(Hash::Sha256, message)
                    .map_err(|error| error.to_string())
            })?;
        Ok((certificate, key))
    }

    fn public_key_der(&self) -> &[u8] {
        match self {
            Self::P224 { spki, .. } | Self::P256 { spki, .. } | Self::P384 { spki, .. } => spki,
            Self::P521(key) => key.public_key_der(),
        }
    }

    fn sign(&self, hash: Hash, message: &[u8]) -> Result<Vec<u8>, Error> {
        let signature = match self {
            Self::P224 { key, .. } => hash
                .with_digest(message, |digest| key.sign_prehash(digest))
                .map(|signature: p224::ecdsa::Signature| signature.to_der().as_bytes().to_vec()),
            Self::P256 { key, .. } => hash
                .with_digest(message, |digest| key.sign_prehash(digest))
                .map(|signature: p256::ecdsa::Signature| signature.to_der().as_bytes().to_vec()),
            Self::P384 { key, .. } => hash
                .with_digest(message, |digest| key.sign_prehash(digest))
                .map(|signature: p384::ecdsa::Signature| signature.to_der().as_bytes().to_vec()),
            Self::P521(key) => return key.sign_digest(&hash.digest_p521(message)),
        };
        signature.map_err(|error| Error::General(error.to_string()))
    }
}

impl SigningKey for Tls12Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.iter().find_map(|&scheme| {
            let hash = Hash::from_scheme(scheme)?;
            Some(Box::new(Tls12Signer {
                key: self.clone(),
                scheme,
                hash,
            }) as Box<dyn Signer>)
        })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.public_key_der().into())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

#[derive(Debug)]
struct Tls12Signer {
    key: Tls12Key,
    scheme: SignatureScheme,
    hash: Hash,
}

impl Signer for Tls12Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.key.sign(self.hash, message)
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
