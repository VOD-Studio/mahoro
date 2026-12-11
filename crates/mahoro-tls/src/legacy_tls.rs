//! The TLS 1.0 and 1.1 transcript, PRF, and handshake signatures.

use std::sync::Arc;

use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey};
use rsa::{Pkcs1v15Sign, PrivateKey, PublicKey};
use rustls_shaped::client::danger::HandshakeSignatureValid;
use rustls_shaped::crypto::ActiveKeyExchange;
use rustls_shaped::crypto::cipher::Tls12AeadAlgorithm;
use rustls_shaped::crypto::hash::{self, Context, Hash, HashAlgorithm};
use rustls_shaped::crypto::tls12::{
    LegacyClientAuth, LegacyClientConfig, LegacySignatureVerifier, Prf,
};
use rustls_shaped::pki_types::{CertificateDer, PrivateKeyDer, SubjectPublicKeyInfoDer};
use rustls_shaped::server::ParsedCertificate;
use rustls_shaped::sign::{CertifiedKey, Signer, SigningKey};
use rustls_shaped::{
    CertificateError, CipherSuite, CipherSuiteCommon, DigitallySignedStruct, Error,
    PeerIncompatible, SignatureAlgorithm, SignatureScheme, SupportedCipherSuite, Tls12CipherSuite,
};
use sha1::{Digest, Sha1};

pub(crate) fn config(tls10: bool, tls11: bool) -> Option<LegacyClientConfig> {
    static TLS10: &[&[Tls12CipherSuite]] = &[
        &crate::tls12_cbc::TLS10_SUITES,
        crate::tls12_rc4::LEGACY_SUITES,
    ];
    static TLS11: &[&[Tls12CipherSuite]] = &[
        &crate::tls12_cbc::TLS11_SUITES,
        crate::tls12_rc4::LEGACY_SUITES,
    ];
    (tls10 || tls11).then_some(LegacyClientConfig {
        tls10: if tls10 { TLS10 } else { &[] },
        tls11: if tls11 { TLS11 } else { &[] },
        verifier: &ServerSignature,
        client_auth: None,
    })
}

pub(crate) const fn suite(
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

pub(crate) const fn with_legacy_prf(
    mut suite: Tls12CipherSuite,
    sign: &'static [SignatureScheme],
) -> Tls12CipherSuite {
    suite.common.hash_provider = &LegacyHash;
    suite.prf_provider = &LegacyPrf;
    suite.sign = sign;
    suite
}

#[derive(Debug)]
struct ClientIdentity {
    chain: Vec<CertificateDer<'static>>,
    key: ClientKey,
}

enum ClientKey {
    Rsa(Box<PrivateKey>),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(P521ClientKey),
    Unsupported,
}

impl std::fmt::Debug for ClientKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let algorithm = match self {
            Self::Rsa(_) => "RSA",
            Self::P256(_) => "P-256",
            Self::P384(_) => "P-384",
            Self::P521(_) => "P-521",
            Self::Unsupported => "unsupported",
        };
        formatter.write_str(algorithm)
    }
}

macro_rules! ec_key {
    ($key:expr, $curve:ident) => {
        match $key {
            PrivateKeyDer::Sec1(key) => {
                $curve::SecretKey::from_sec1_der(key.secret_sec1_der()).ok()
            }
            PrivateKeyDer::Pkcs8(key) => {
                $curve::SecretKey::from_pkcs8_der(key.secret_pkcs8_der()).ok()
            }
            _ => None,
        }
    };
}

impl ClientKey {
    fn from_der(key: &PrivateKeyDer<'_>, p521: Option<P521ClientKey>) -> Self {
        if let Some(key) = p521 {
            return Self::P521(key);
        }
        let rsa = match key {
            PrivateKeyDer::Pkcs1(key) => PrivateKey::from_pkcs1_der(key.secret_pkcs1_der()).ok(),
            PrivateKeyDer::Pkcs8(key) => PrivateKey::from_pkcs8_der(key.secret_pkcs8_der()).ok(),
            _ => None,
        };
        if let Some(key) = rsa {
            return Self::Rsa(Box::new(key));
        }
        if let Some(key) = ec_key!(key, p256) {
            return Self::P256(key.into());
        }
        if let Some(key) = ec_key!(key, p384) {
            return Self::P384(key.into());
        }
        Self::Unsupported
    }
}

pub(crate) fn client_identity(
    chain: &[CertificateDer<'static>],
    key: &PrivateKeyDer<'_>,
    p521: Option<P521ClientKey>,
) -> Arc<dyn LegacyClientAuth> {
    Arc::new(ClientIdentity {
        chain: chain.to_vec(),
        key: ClientKey::from_der(key, p521),
    })
}

impl LegacyClientAuth for ClientIdentity {
    fn chain(&self) -> &[CertificateDer<'static>] {
        &self.chain
    }

    fn sign_transcript(&self, digest: &[u8]) -> Result<Vec<u8>, Error> {
        let digest: &[u8; 36] = digest.try_into().map_err(|_| {
            Error::General("unexpected TLS 1.0 or 1.1 transcript digest length".into())
        })?;
        let padded = pad_sha1(&digest[16..]);
        let signature = match &self.key {
            ClientKey::Rsa(key) => key
                .sign_with_rng(
                    &mut getrandom::SysRng,
                    Pkcs1v15Sign::new_unprefixed(),
                    digest,
                )
                .ok(),
            ClientKey::P256(key) => {
                let sig: Result<p256::ecdsa::DerSignature, _> = key.sign_prehash(&padded[34..]);
                sig.ok().map(|sig| sig.as_bytes().to_vec())
            }
            ClientKey::P384(key) => {
                let sig: Result<p384::ecdsa::DerSignature, _> = key.sign_prehash(&padded[18..]);
                sig.ok().map(|sig| sig.as_bytes().to_vec())
            }
            ClientKey::P521(key) => key.sign_digest(&padded[1..]).ok(),
            ClientKey::Unsupported => {
                return Err(PeerIncompatible::NoSignatureSchemesInCommon.into());
            }
        };
        signature.ok_or_else(|| Error::General("legacy TLS client signature failed".into()))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct P521ClientKey {
    key: Arc<p521::ecdsa::SigningKey>,
    public_key: Arc<[u8]>,
}

impl P521ClientKey {
    pub(crate) fn from_der(key: &PrivateKeyDer<'_>) -> Option<Self> {
        let key = ec_key!(key, p521)?;
        let public_key = key.public_key().to_public_key_der().ok()?;
        Some(Self {
            key: Arc::new(key.into()),
            public_key: Arc::from(public_key.as_bytes()),
        })
    }

    pub(crate) fn certified(
        self,
        certs: Vec<CertificateDer<'static>>,
    ) -> Result<CertifiedKey, Error> {
        let certified = CertifiedKey::new(certs, Arc::new(self));
        certified.keys_match()?;
        Ok(certified)
    }

    pub(crate) fn public_key_der(&self) -> &[u8] {
        &self.public_key
    }

    pub(crate) fn sign_digest(&self, digest: &[u8]) -> Result<Vec<u8>, Error> {
        let signature: p521::ecdsa::DerSignature = self
            .key
            .sign_prehash(digest)
            .map_err(|_| Error::General("P-521 client signature failed".into()))?;
        Ok(signature.as_bytes().to_vec())
    }
}

impl SigningKey for P521ClientKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&self.scheme())
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.public_key.as_ref()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl Signer for P521ClientKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_digest(&sha2::Sha512::digest(message))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP521_SHA512
    }
}

struct LegacyHash;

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

struct LegacyPrf;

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
    let padded = pad_sha1(digest);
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

fn pad_sha1(digest: &[u8]) -> [u8; 66] {
    // Left-pad SHA-1 to the size of each curve's field for the prehash API.
    let mut padded = [0; 66];
    padded[66 - digest.len()..].copy_from_slice(digest);
    padded
}
