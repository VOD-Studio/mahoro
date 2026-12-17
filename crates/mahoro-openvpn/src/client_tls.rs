//! TLS policy for the OpenVPN inline install profile.

use std::io;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, verify_server_cert_signed_by_trust_anchor};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
};

#[derive(Clone)]
pub struct ClientTls(Arc<ClientConfig>);

impl ClientTls {
    pub(crate) fn new(
        ca: &[u8],
        identity: Option<(&[u8], &[u8])>,
        provider: Arc<CryptoProvider>,
    ) -> io::Result<Self> {
        let mut roots = RootCertStore::empty();
        let (accepted, _) = roots
            .add_parsable_certificates(CertificateDer::pem_slice_iter(ca).filter_map(Result::ok));
        if accepted == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "parse openvpn ca certificate",
            ));
        }
        let verifier = Arc::new(PrivateCa {
            roots,
            provider: provider.clone(),
        });
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        let mut config = if let Some((cert, key)) = identity {
            let chain = CertificateDer::pem_slice_iter(cert)
                .collect::<Result<Vec<_>, _>>()
                .map_err(identity_error)?;
            let key = PrivateKeyDer::from_pem_slice(key).map_err(identity_error)?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(identity_error)?
        } else {
            builder.with_no_client_auth()
        };
        config.enable_sni = false;
        config.resumption = Resumption::disabled();
        Ok(Self(Arc::new(config)))
    }

    pub fn connection(&self) -> io::Result<ClientConnection> {
        // rustls requires a name argument. The pinned profile authenticates the
        // configured private CA chain and uses no SNI.
        let name = ServerName::try_from("openvpn").expect("static DNS name");
        ClientConnection::new(self.0.clone(), name).map_err(io::Error::other)
    }
}

fn identity_error(cause: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("parse client certificate/key: {cause}"),
    )
}

#[derive(Debug)]
struct PrivateCa {
    roots: RootCertStore,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PrivateCa {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let leaf = ParsedCertificate::try_from(end_entity)?;
        verify_server_cert_signed_by_trust_anchor(
            &leaf,
            &self.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
