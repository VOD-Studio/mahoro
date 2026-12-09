//! TLS 1.3 configuration for standard QUIC connections using the JLS-capable provider.

use std::sync::Arc;

use rustls_jls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls_jls::client::{EchConfig, EchMode};
use rustls_jls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls_jls::pki_types::{CertificateDer, EchConfigListBytes, ServerName, UnixTime};
use rustls_jls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};

use crate::ca::{CaError, default_crypto_provider, parse_pem_keypair};
use crate::client::{
    EchSource, TlsClientError, TlsClientOptions, custom_certificate_verifier_with_roots,
};
use crate::jls::client_trust_roots;
use crate::time::NtpTime;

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
