//! TLS 1.3 configuration for standard QUIC connections using the JLS-capable provider.

use std::sync::{Arc, RwLock};

pub use rustls_jls::ServerConfig as QuicTlsServerConfig;
use rustls_jls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls_jls::client::{EchConfig, EchMode};
use rustls_jls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls_jls::pki_types::{
    CertificateDer, EchConfigListBytes, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
};
use rustls_jls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls_jls::server::{ClientHello, ResolvesServerCert};
use rustls_jls::sign::{CertifiedKey, SingleCertAndKey};
use rustls_jls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error, NamedGroup, RootCertStore,
    SignatureScheme,
};
use subtle::ConstantTimeEq;

use crate::ca::{
    CaError, ClientAuthMode, build_root_store, default_crypto_provider, ephemeral_keypair,
    parse_pem_keypair,
};
use crate::client::{
    EchSource, TlsClientError, TlsClientOptions, custom_certificate_verifier_with_roots,
};
use crate::jls::client_trust_roots;
use crate::time::NtpTime;

/// Build a TLS 1.3 server identity and client-certificate policy for QUIC.
pub fn server_config(
    cert: &[u8],
    key: &[u8],
    alpn: &[String],
    mode: ClientAuthMode,
    client_ca: &[u8],
    provider: Arc<CryptoProvider>,
) -> Result<(QuicTlsServerConfig, Arc<QuicServerIdentity>), CaError> {
    let identity = Arc::new(QuicServerIdentity {
        current: RwLock::new(QuicServerIdentity::load(cert, key, &provider)?),
        provider: provider.clone(),
    });
    let config = build_server_config(
        identity.clone(),
        protocols(alpn),
        mode,
        client_ca,
        provider,
        &[&rustls_jls::version::TLS13],
    )?;
    Ok((config, identity))
}

/// Build a QUIC server with a new self-signed RSA identity.
pub fn ephemeral_server_config(
    alpn: &[String],
    mode: ClientAuthMode,
    client_ca: &[u8],
    provider: Arc<CryptoProvider>,
) -> Result<QuicTlsServerConfig, CaError> {
    let (certs, key) = ephemeral_keypair()?;
    let identity = CertifiedKey::from_der(certs, key, &provider)
        .map_err(|error| CaError::Tls(error.to_string()))?;
    build_server_config(
        Arc::new(SingleCertAndKey::from(identity)),
        protocols(alpn),
        mode,
        client_ca,
        provider,
        &[&rustls_jls::version::TLS13],
    )
}

fn protocols(alpn: &[String]) -> Vec<Vec<u8>> {
    alpn.iter().map(|p| p.as_bytes().to_vec()).collect()
}

pub(crate) fn build_server_config(
    identity: Arc<dyn ResolvesServerCert>,
    alpn: Vec<Vec<u8>>,
    mode: ClientAuthMode,
    client_ca: &[u8],
    provider: Arc<CryptoProvider>,
    versions: &[&'static rustls_jls::SupportedProtocolVersion],
) -> Result<QuicTlsServerConfig, CaError> {
    let builder = QuicTlsServerConfig::builder_with_details(provider.clone(), Arc::new(NtpTime))
        .with_protocol_versions(versions)
        .map_err(|error| CaError::Tls(error.to_string()))?;
    let mut tls = if mode == ClientAuthMode::None {
        builder.with_no_client_auth()
    } else {
        let certificates = mode.verifier(client_ca, default_crypto_provider())?;
        let hints = certificates
            .root_hint_subjects()
            .iter()
            .map(|name| DistinguishedName::from(name.as_ref().to_vec()))
            .collect();
        builder.with_client_cert_verifier(Arc::new(ClientVerifier {
            certificates,
            provider,
            hints,
        }))
    }
    .with_cert_resolver(identity);
    tls.alpn_protocols = alpn;
    Ok(tls)
}

/// A server identity shared by QUIC handshakes, including across config clones.
#[derive(Debug)]
pub struct QuicServerIdentity {
    current: RwLock<Arc<CertifiedKey>>,
    provider: Arc<CryptoProvider>,
}

impl QuicServerIdentity {
    fn load(
        cert: &[u8],
        key: &[u8],
        provider: &CryptoProvider,
    ) -> Result<Arc<CertifiedKey>, CaError> {
        let (certs, key) = parse_pem_keypair(cert, key)?;
        CertifiedKey::from_der(certs, key, provider)
            .map(Arc::new)
            .map_err(|error| CaError::Tls(error.to_string()))
    }

    pub fn reload(&self, cert: &[u8], key: &[u8]) -> Result<(), CaError> {
        let next = Self::load(cert, key, &self.provider)?;
        *self.current.write().expect("QUIC server identity lock") = next;
        Ok(())
    }
}

impl ResolvesServerCert for QuicServerIdentity {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(
            self.current
                .read()
                .expect("QUIC server identity lock")
                .clone(),
        )
    }
}

#[derive(Debug)]
struct ClientVerifier {
    certificates: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    provider: Arc<CryptoProvider>,
    hints: Vec<DistinguishedName>,
}

impl ClientCertVerifier for ClientVerifier {
    fn client_auth_mandatory(&self) -> bool {
        self.certificates.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }

    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.certificates
            .verify_client_cert(cert, chain, now)
            .map(|_| ClientCertVerified::assertion())
            .map_err(|error| Error::General(error.to_string()))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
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

/// Builds QUIC TLS with the same certificate policies as the stream client.
pub fn client_config(
    options: &TlsClientOptions,
    provider: Arc<CryptoProvider>,
) -> Result<ClientConfig, TlsClientError> {
    let builder = ClientConfig::builder_with_details(provider.clone(), Arc::new(NtpTime));
    let builder = match &options.ech {
        Some(EchSource::Config(bytes)) => {
            let config = EchConfig::new(
                EchConfigListBytes::from(bytes.as_slice()),
                crate::ech_hpke::quic_suites(),
            )
            .map_err(|error| CaError::Tls(error.to_string()))?;
            builder.with_ech(EchMode::Enable(config))
        }
        Some(EchSource::Dns(_)) => {
            return Err(CaError::Tls("ECH configuration was not resolved".to_owned()).into());
        }
        None => builder.with_protocol_versions(&[&rustls_jls::version::TLS13]),
    }
    .map_err(|error| CaError::Tls(error.to_string()))?;

    let roots = || -> Result<rustls::RootCertStore, CaError> {
        if options.disable_embed_ca {
            build_root_store(false, &options.custom_ca_pems)
        } else {
            Ok(client_trust_roots(&options.custom_ca_pems))
        }
    };
    let verifier = custom_certificate_verifier_with_roots(
        options,
        options.certificate_name.as_deref(),
        default_crypto_provider(),
        roots,
    )?;
    let builder = if let Some(certificates) = verifier {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(QuicVerifier {
                certificates,
                provider,
            }))
    } else {
        builder.with_root_certificates(RootCertStore {
            roots: roots()?.roots,
        })
    };
    let mut tls = match (&options.client_cert_pem, &options.client_key_pem) {
        (Some(cert), Some(key)) if !cert.is_empty() && !key.is_empty() => {
            let (certs, key) = parse_pem_keypair(cert.as_bytes(), key.as_bytes())?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|error| CaError::Tls(error.to_string()))?
        }
        _ => builder.with_no_client_auth(),
    };
    tls.alpn_protocols = options
        .alpn
        .iter()
        .map(|alpn| alpn.as_bytes().to_vec())
        .collect();
    Ok(tls)
}

#[derive(Debug)]
struct QuicVerifier {
    certificates: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for QuicVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.certificates
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .map(|_| ServerCertVerified::assertion())
            .map_err(|error| Error::General(error.to_string()))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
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

/// Ed25519 PKCS#8 v1 prefix preceding a 32-byte raw seed (RFC 8410).
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Ed25519 SubjectPublicKeyInfo algorithm OID bytes (`1.3.101.112`).
const ED25519_OID_DER: &[u8] = &[0x2b, 0x65, 0x70];

fn x25519_only_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls_jls::crypto::ring::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == NamedGroup::X25519);
    Arc::new(provider)
}

/// Builds a QUIC TLS 1.3 server config for Sudoku v2 native UDP, presenting a
/// self-signed Ed25519 certificate seeded from the session's exported secret.
pub fn tsudoku_server_config(
    secret: &[u8; 32],
    alpn: &str,
) -> Result<QuicTlsServerConfig, CaError> {
    let mut pkcs8_bytes = Vec::with_capacity(ED25519_PKCS8_PREFIX.len() + secret.len());
    pkcs8_bytes.extend_from_slice(&ED25519_PKCS8_PREFIX);
    pkcs8_bytes.extend_from_slice(secret);
    let pkcs8 = PrivatePkcs8KeyDer::from(pkcs8_bytes);
    let signer = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &rcgen::PKCS_ED25519)
        .map_err(|error| CaError::Tls(format!("build Ed25519 keypair: {error}")))?;
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.serial_number = Some(1u64.into());
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(365);
    let cert = params
        .self_signed(&signer)
        .map_err(|error| CaError::Tls(format!("generate self-signed Ed25519 cert: {error}")))?;

    let provider = x25519_only_provider();
    let key = PrivateKeyDer::Pkcs8(pkcs8);
    let identity = CertifiedKey::from_der(vec![cert.der().clone()], key, &provider)
        .map_err(|error| CaError::Tls(error.to_string()))?;
    let mut tls = QuicTlsServerConfig::builder_with_details(provider, Arc::new(NtpTime))
        .with_protocol_versions(&[&rustls_jls::version::TLS13])
        .map_err(|error| CaError::Tls(error.to_string()))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(identity)));
    tls.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    tls.send_tls13_tickets = 0;
    Ok(tls)
}

/// Builds a QUIC TLS 1.3 client config for Sudoku v2 native UDP, verifying the
/// server's single Ed25519 certificate against the session's exported secret.
pub fn tsudoku_client_config(
    secret_provider: Arc<dyn Fn() -> Option<[u8; 32]> + Send + Sync>,
    alpn: &str,
) -> Result<ClientConfig, CaError> {
    let provider = x25519_only_provider();
    let mut tls = ClientConfig::builder_with_details(provider.clone(), Arc::new(NtpTime))
        .with_protocol_versions(&[&rustls_jls::version::TLS13])
        .map_err(|error| CaError::Tls(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TsudokuVerifier {
            secret_provider,
            provider,
        }))
        .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    Ok(tls)
}

struct TsudokuVerifier {
    secret_provider: Arc<dyn Fn() -> Option<[u8; 32]> + Send + Sync>,
    provider: Arc<CryptoProvider>,
}

impl std::fmt::Debug for TsudokuVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TsudokuVerifier").finish_non_exhaustive()
    }
}

impl ServerCertVerifier for TsudokuVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if !intermediates.is_empty() {
            return Err(Error::General(
                "sudoku: QUIC certificate does not match the session".to_owned(),
            ));
        }
        let secret = (self.secret_provider)().ok_or_else(|| {
            Error::General("sudoku: QUIC certificate does not match the session".to_owned())
        })?;
        let expected = ring::signature::Ed25519KeyPair::from_seed_unchecked(&secret)
            .map_err(|_| Error::General("sudoku: invalid Ed25519 session secret".to_owned()))?;
        let (_, parsed) = x509_parser::parse_x509_certificate(end_entity.as_ref())
            .map_err(|_| Error::General("sudoku: invalid peer certificate".to_owned()))?;
        let spki = parsed.public_key();
        let expected_pub = ring::signature::KeyPair::public_key(&expected).as_ref();
        if spki.algorithm.algorithm.as_bytes() != ED25519_OID_DER
            || !bool::from(spki.subject_public_key.data.as_ref().ct_eq(expected_pub))
        {
            return Err(Error::General(
                "sudoku: QUIC certificate does not match the session".to_owned(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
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
