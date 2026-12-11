//! A MASQUE client identity from a SEC1 key, with peer ECDSA public key pinning.

use std::sync::Arc;

use p256::pkcs8::{DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use rcgen::{
    CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::ca::default_crypto_provider;
use crate::quic::QuicVerifier;
use crate::time::NtpTime;

pub struct H2Client {
    connector: TlsConnector,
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
            connector: TlsConnector::from(h2_client_config(private_key, peer_key, skip_verify)?),
            server_name: ServerName::try_from(sni).map_err(|error| error.to_string())?,
        })
    }

    pub async fn connect<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: IO,
    ) -> std::io::Result<TlsStream<IO>> {
        self.connector
            .connect(self.server_name.clone(), stream)
            .await
    }
}

fn h2_client_config(
    private_key: &[u8],
    peer_key: &[u8],
    skip_verify: bool,
) -> Result<Arc<ClientConfig>, String> {
    let (certificate, key, verifier) = identity(private_key, peer_key, skip_verify)?;
    let mut config =
        ClientConfig::builder_with_details(verifier.provider.clone(), Arc::new(NtpTime))
            .with_safe_default_protocol_versions()
            .map_err(|error| error.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_client_auth_cert(vec![certificate], key)
            .map_err(|error| error.to_string())?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

pub fn h3_client_config(
    private_key: &[u8],
    peer_key: &[u8],
    skip_verify: bool,
    provider: Arc<rustls_jls::crypto::CryptoProvider>,
) -> Result<rustls_jls::ClientConfig, String> {
    let (certificate, key, verifier) = identity(private_key, peer_key, skip_verify)?;
    let mut config =
        rustls_jls::ClientConfig::builder_with_details(provider.clone(), Arc::new(NtpTime))
            .with_protocol_versions(&[&rustls_jls::version::TLS13])
            .map_err(|error| error.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(QuicVerifier {
                certificates: Arc::new(verifier),
                provider,
            }))
            .with_client_auth_cert(vec![certificate], key)
            .map_err(|error| error.to_string())?;
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.resumption = rustls_jls::client::Resumption::disabled();
    Ok(config)
}

fn identity(
    private_key: &[u8],
    peer_key: &[u8],
    skip_verify: bool,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>, PinnedPeer), String> {
    let (key, signing_algorithm) = if let Ok(key) = p256::SecretKey::from_sec1_der(private_key) {
        (key.to_pkcs8_der(), &PKCS_ECDSA_P256_SHA256)
    } else if let Ok(key) = p384::SecretKey::from_sec1_der(private_key) {
        (key.to_pkcs8_der(), &PKCS_ECDSA_P384_SHA384)
    } else if p521::SecretKey::from_sec1_der(private_key).is_ok() {
        return Err("masque outbound is unavailable".to_owned());
    } else {
        return Err("failed to parse private key: x509: failed to parse EC private key".to_owned());
    };
    // Parse and normalize the configured point, then compare the peer's encoded public key.
    let peer_key = if let Ok(peer) = p256::PublicKey::from_public_key_der(peer_key) {
        peer.to_public_key_der()
    } else if let Ok(peer) = p384::PublicKey::from_public_key_der(peer_key) {
        peer.to_public_key_der()
    } else if p521::PublicKey::from_public_key_der(peer_key).is_ok() {
        return Err("masque outbound is unavailable".to_owned());
    } else {
        return Err("failed to assert public key as ECDSA".to_owned());
    }
    .map_err(|error| error.to_string())?;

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
    let verifier = PinnedPeer {
        public_key: (!skip_verify).then(|| peer_key.as_bytes().to_vec()),
        provider: default_crypto_provider(),
    };
    Ok((certificate.der().clone(), key.into(), verifier))
}

#[derive(Debug)]
struct PinnedPeer {
    public_key: Option<Vec<u8>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedPeer {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if let Some(key) = &self.public_key {
            for certificate in std::iter::once(leaf).chain(chain) {
                let certificate = ParsedCertificate::try_from(certificate)?;
                if certificate.subject_public_key_info().as_ref() != key {
                    return Err(Error::General(
                        "remote endpoint has a different public key than what we trust".to_owned(),
                    ));
                }
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
