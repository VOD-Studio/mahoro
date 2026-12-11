//! A MASQUE client identity from a SEC1 key, with peer ECDSA public key pinning.

mod ecdsa;
mod key_exchange;

use std::sync::Arc;

use p256::pkcs8::{DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use rcgen::{
    CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls_shaped as shaped;
use tokio::io::{AsyncRead, AsyncWrite};

use self::ecdsa::{Tls12Key, VersionedIdentity, p521_certificate};
use crate::legacy_tls::P521ClientKey;
use crate::shaped_stream::ShapedStream;
use crate::time::NtpTime;

pub struct H2Client {
    config: Arc<shaped::ClientConfig>,
    server_name: ServerName<'static>,
}

impl H2Client {
    pub fn new(
        private_key: &[u8],
        peer_key: &[u8],
        sni: String,
        skip_verify: bool,
    ) -> Result<Self, String> {
        Ok(Self {
            config: h2_client_config(private_key, peer_key, skip_verify)?,
            server_name: ServerName::try_from(sni).map_err(|error| error.to_string())?,
        })
    }

    pub async fn connect<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: IO,
    ) -> std::io::Result<ShapedStream<IO>> {
        let connection =
            shaped::ClientConnection::new(self.config.clone(), self.server_name.clone())
                .map_err(std::io::Error::other)?;
        ShapedStream::connect(stream, connection)
            .await
            .map_err(|(error, _)| error)
    }
}

fn h2_client_config(
    private_key: &[u8],
    peer_key: &[u8],
    skip_verify: bool,
) -> Result<Arc<shaped::ClientConfig>, String> {
    let identity = identity(private_key)?;
    let mut provider = shaped::crypto::ring::default_provider();
    key_exchange::configure_stream(&mut provider);
    provider
        .cipher_suites
        .extend(crate::tls12_cbc::SUITES.iter().copied().filter(|suite| {
            use shaped::CipherSuite::*;
            matches!(
                suite.suite(),
                TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
                    | TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
                    | TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
                    | TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
            )
        }));
    let provider = Arc::new(provider);
    let verifier = PinnedPeer {
        public_key: peer_pin(peer_key, skip_verify)?,
        algorithms: provider.signature_verification_algorithms,
    };
    let builder = shaped::ClientConfig::builder_with_details(provider.clone(), Arc::new(NtpTime))
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier));
    let mut config = match identity {
        Identity::Ring(certificate, key) => {
            let legacy = Tls12Key::from_pkcs8(&key)?;
            let modern =
                shaped::sign::CertifiedKey::from_der(vec![certificate.clone()], key, &provider)
                    .map_err(|error| error.to_string())?;
            let legacy = shaped::sign::CertifiedKey::new(vec![certificate], Arc::new(legacy));
            builder.with_client_cert_resolver(Arc::new(VersionedIdentity {
                tls12: Arc::new(legacy),
                tls13: Some(Arc::new(modern)),
            }))
        }
        Identity::P521(certificate, key) => {
            let legacy = shaped::sign::CertifiedKey::new(
                vec![certificate.clone()],
                Arc::new(Tls12Key::P521(key.clone())),
            );
            let modern = key
                .certified(vec![certificate])
                .map_err(|error| error.to_string())?;
            builder.with_client_cert_resolver(Arc::new(VersionedIdentity {
                tls12: Arc::new(legacy),
                tls13: Some(Arc::new(modern)),
            }))
        }
        Identity::P224(certificate, key) => {
            let legacy = shaped::sign::CertifiedKey::new(vec![certificate], Arc::new(key));
            builder.with_client_cert_resolver(Arc::new(VersionedIdentity {
                tls12: Arc::new(legacy),
                tls13: None,
            }))
        }
    };
    config.alpn_protocols = vec![b"h2".to_vec()];
    config.resumption = shaped::client::Resumption::disabled();
    Ok(Arc::new(config))
}

pub fn h3_client_config(
    private_key: &[u8],
    peer_key: &[u8],
    skip_verify: bool,
    mut provider: Arc<rustls_jls::crypto::CryptoProvider>,
) -> Result<rustls_jls::ClientConfig, String> {
    let identity = identity(private_key)?;
    key_exchange::configure_quic(&mut provider);
    let verifier = PinnedPeer {
        public_key: peer_pin(peer_key, skip_verify)?,
        algorithms: provider.signature_verification_algorithms,
    };
    let builder = rustls_jls::ClientConfig::builder_with_details(provider, Arc::new(NtpTime))
        .with_protocol_versions(&[&rustls_jls::version::TLS13])
        .map_err(|error| error.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier));
    let mut config = match identity {
        Identity::Ring(certificate, key) => builder
            .with_client_auth_cert(vec![certificate], key)
            .map_err(|error| error.to_string())?,
        Identity::P521(certificate, key) => {
            let certified = rustls_jls::sign::CertifiedKey::new(vec![certificate], Arc::new(key));
            certified.keys_match().map_err(|error| error.to_string())?;
            builder.with_client_cert_resolver(Arc::new(rustls_jls::sign::SingleCertAndKey::from(
                certified,
            )))
        }
        // TLS 1.3 has no certificate signature scheme for this curve.
        Identity::P224(..) => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.resumption = rustls_jls::client::Resumption::disabled();
    Ok(config)
}

enum Identity {
    Ring(CertificateDer<'static>, PrivateKeyDer<'static>),
    P521(CertificateDer<'static>, P521ClientKey),
    P224(CertificateDer<'static>, Tls12Key),
}

fn identity(key: &[u8]) -> Result<Identity, String> {
    let (key, signing_algorithm) = if let Ok(key) = p256::SecretKey::from_sec1_der(key) {
        (key.to_pkcs8_der(), &PKCS_ECDSA_P256_SHA256)
    } else if let Ok(key) = p384::SecretKey::from_sec1_der(key) {
        (key.to_pkcs8_der(), &PKCS_ECDSA_P384_SHA384)
    } else if let Some(key) = P521ClientKey::from_der(&PrivateKeyDer::Sec1(key.into())) {
        let certificate = p521_certificate(&key)?;
        return Ok(Identity::P521(certificate, key));
    } else if let Ok(key) = p224::SecretKey::from_sec1_der(key) {
        let (certificate, key) = Tls12Key::p224(key)?;
        return Ok(Identity::P224(certificate, key));
    } else {
        return Err("failed to parse private key: x509: failed to parse EC private key".to_owned());
    };
    let key = key.map_err(|error| error.to_string())?;
    let key = PrivatePkcs8KeyDer::from(key.as_bytes().to_vec());
    let signer = KeyPair::from_pkcs8_der_and_sign_algo(&key, signing_algorithm)
        .map_err(|error| error.to_string())?;
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.serial_number = Some(0u64.into());
    params.not_before = time::OffsetDateTime::now_utc();
    params.not_after = params.not_before + time::Duration::days(1);
    let certificate = params
        .self_signed(&signer)
        .map_err(|error| error.to_string())?;
    Ok(Identity::Ring(certificate.der().clone(), key.into()))
}

fn peer_pin(peer_key: &[u8], skip_verify: bool) -> Result<Option<Vec<u8>>, String> {
    // Parse and normalize the configured point, then compare the peer's encoded public key.
    let peer_key = if let Ok(peer) = p256::PublicKey::from_public_key_der(peer_key) {
        peer.to_public_key_der()
    } else if let Ok(peer) = p384::PublicKey::from_public_key_der(peer_key) {
        peer.to_public_key_der()
    } else if let Ok(peer) = p521::PublicKey::from_public_key_der(peer_key) {
        peer.to_public_key_der()
    } else if let Ok(peer) = p224::PublicKey::from_public_key_der(peer_key) {
        peer.to_public_key_der()
    } else {
        return Err("failed to assert public key as ECDSA".to_owned());
    }
    .map_err(|error| error.to_string())?;
    Ok((!skip_verify).then(|| peer_key.as_bytes().to_vec()))
}

#[derive(Debug)]
struct PinnedPeer<Algorithms> {
    public_key: Option<Vec<u8>>,
    algorithms: Algorithms,
}

impl<Algorithms> PinnedPeer<Algorithms> {
    fn verify_pin(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
    ) -> Result<(), rustls::Error> {
        if let Some(key) = &self.public_key {
            for certificate in std::iter::once(leaf).chain(chain) {
                let certificate = ParsedCertificate::try_from(certificate)?;
                if certificate.subject_public_key_info().as_ref() != key {
                    return Err(rustls::Error::General(
                        "remote endpoint has a different public key than what we trust".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

// The stream and QUIC backends use separate rustls types with the same verification API.
macro_rules! impl_pinned_peer {
    ($tls:ident) => {
        impl $tls::client::danger::ServerCertVerifier
            for PinnedPeer<$tls::crypto::WebPkiSupportedAlgorithms>
        {
            fn verify_server_cert(
                &self,
                leaf: &CertificateDer<'_>,
                chain: &[CertificateDer<'_>],
                _: &ServerName<'_>,
                _: &[u8],
                _: UnixTime,
            ) -> Result<$tls::client::danger::ServerCertVerified, $tls::Error> {
                self.verify_pin(leaf, chain)
                    .map_err(|error| $tls::Error::General(error.to_string()))?;
                Ok($tls::client::danger::ServerCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                certificate: &CertificateDer<'_>,
                signature: &$tls::DigitallySignedStruct,
            ) -> Result<$tls::client::danger::HandshakeSignatureValid, $tls::Error> {
                use $tls::SignatureScheme::*;
                use $tls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature};
                let primary =
                    verify_tls12_signature(message, certificate, signature, &self.algorithms);
                if primary.is_ok() {
                    return primary;
                }
                let extra = WebPkiSupportedAlgorithms {
                    all: &[],
                    mapping: &[
                        (ECDSA_NISTP256_SHA256, ecdsa::TLS12_SHA256),
                        (ECDSA_NISTP384_SHA384, ecdsa::TLS12_SHA384),
                        (ECDSA_NISTP521_SHA512, ecdsa::TLS12_SHA512),
                    ],
                };
                if extra
                    .mapping
                    .iter()
                    .any(|(scheme, _)| *scheme == signature.scheme)
                {
                    verify_tls12_signature(message, certificate, signature, &extra).or(primary)
                } else {
                    primary
                }
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                certificate: &CertificateDer<'_>,
                signature: &$tls::DigitallySignedStruct,
            ) -> Result<$tls::client::danger::HandshakeSignatureValid, $tls::Error> {
                use $tls::SignatureScheme::ECDSA_NISTP521_SHA512;
                use $tls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature};
                if signature.scheme == ECDSA_NISTP521_SHA512 {
                    let p521 = WebPkiSupportedAlgorithms {
                        all: &[],
                        mapping: &[(ECDSA_NISTP521_SHA512, &crate::ecdsa_sha512::ALGORITHMS)],
                    };
                    verify_tls13_signature(message, certificate, signature, &p521)
                } else {
                    verify_tls13_signature(message, certificate, signature, &self.algorithms)
                }
            }

            fn supported_verify_schemes(&self) -> Vec<$tls::SignatureScheme> {
                use $tls::SignatureScheme::ECDSA_NISTP521_SHA512;
                let mut schemes = self.algorithms.supported_schemes();
                if !schemes.contains(&ECDSA_NISTP521_SHA512) {
                    schemes.push(ECDSA_NISTP521_SHA512);
                }
                schemes
            }
        }
    };
}

impl_pinned_peer!(shaped);
impl_pinned_peer!(rustls_jls);
