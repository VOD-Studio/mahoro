//! TLS 1.3 configuration for standard QUIC connections using the JLS-capable provider.

use std::sync::{Arc, RwLock};

pub use rustls_jls::ServerConfig as QuicTlsServerConfig;
use rustls_jls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls_jls::client::{EchConfig, EchMode};
use rustls_jls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls_jls::pki_types::{CertificateDer, EchConfigListBytes, ServerName, UnixTime};
use rustls_jls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls_jls::server::{ClientHello, ResolvesServerCert};
use rustls_jls::sign::{CertifiedKey, SingleCertAndKey};
use rustls_jls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error, RootCertStore, SignatureScheme,
};

use crate::ca::{
    CaError, ClientAuthMode, default_crypto_provider, ephemeral_keypair, parse_pem_keypair,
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

    let roots = || client_trust_roots(&options.custom_ca_pems);
    let verifier = custom_certificate_verifier_with_roots(
        options,
        options.certificate_name.as_deref(),
        default_crypto_provider(),
        || Ok(roots()),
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
            roots: roots().roots,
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
