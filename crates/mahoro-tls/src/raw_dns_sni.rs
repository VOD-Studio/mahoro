//! Raw DNS SNI for pinned HTTPMask handshakes that must reject the certificate name.

use std::io;
use std::sync::Arc;

use rustls_shaped::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use rustls_shaped::client::{
    ClientHelloContext, ClientHelloCustomizer, ClientHelloExactExtension,
    ClientHelloExactExtensions, ClientHelloPlan, Resumption,
};
use rustls_shaped::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls_shaped::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls_shaped::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::record_tls::RecordTlsStream;

const PLACEHOLDER_NAME: &str = "sudoku.invalid";
const SNI_EXTENSION: u16 = 0;

pub(crate) async fn reject<IO: AsyncRead + AsyncWrite + Unpin>(
    stream: IO,
    raw_name: &str,
    alpn_protocols: &[Vec<u8>],
) -> io::Error {
    let connection = match connection(raw_name, alpn_protocols) {
        Ok(connection) => connection,
        Err(error) => return io::Error::new(io::ErrorKind::InvalidInput, error),
    };
    match RecordTlsStream::connect_shaped_connection(stream, connection).await {
        Err(error) => error,
        Ok(_) => io::Error::other("non-ASCII TLS certificate name unexpectedly verified"),
    }
}

fn connection(raw_name: &str, alpn_protocols: &[Vec<u8>]) -> Result<ClientConnection, Error> {
    if raw_name.is_ascii() {
        return Err(Error::General("expected a non-ASCII TLS DNS name".into()));
    }
    // Go omits trailing dots from ClientHello while verifying the original name.
    let name = raw_name.trim_end_matches('.').as_bytes();
    let length = u16::try_from(name.len())
        .ok()
        .filter(|length| *length <= u16::MAX - 5)
        .ok_or_else(|| Error::General("TLS server name is too long".into()))?;
    let mut sni = Vec::with_capacity(usize::from(length) + 5);
    sni.extend_from_slice(&(length + 3).to_be_bytes());
    sni.push(0);
    sni.extend_from_slice(&length.to_be_bytes());
    sni.extend_from_slice(name);
    let extensions = ClientHelloExactExtensions::try_from(vec![ClientHelloExactExtension::new(
        SNI_EXTENSION,
        sni,
    )?])?;

    let provider = Arc::new(rustls_shaped::crypto::ring::default_provider());
    let mut config =
        ClientConfig::builder_with_details(provider.clone(), Arc::new(crate::time::NtpTime))
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RejectName(provider)))
            .with_no_client_auth();
    config.resumption = Resumption::disabled();
    config.enable_sni = false;
    config.alpn_protocols = alpn_protocols.to_vec();
    config.client_hello_customizer = Some(Arc::new(RawSni(extensions)));
    let name = ServerName::try_from(PLACEHOLDER_NAME).expect("static internal TLS name");
    ClientConnection::new(Arc::new(config), name)
}

#[derive(Debug)]
struct RawSni(ClientHelloExactExtensions);

impl ClientHelloCustomizer for RawSni {
    fn build_client_hello_plan(
        &self,
        _: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        Ok(Some(
            ClientHelloPlan::new().with_exact_extensions(self.0.clone()),
        ))
    }
}

// Go verifies the original DNS name without IDNA mapping. Its parsed DNS SANs
// contain only IA5 bytes, so a non-ASCII DNS name cannot match.
#[derive(Debug)]
struct RejectName(Arc<CryptoProvider>);

impl ServerCertVerifier for RejectName {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Err(Error::InvalidCertificate(CertificateError::NotValidForName))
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
            &self.0.signature_verification_algorithms,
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
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_writes_raw_dns_name_and_no_placeholder() {
        let name = "Bücher.Fixture.test";
        let mut client = connection(&format!("{name}.."), &[b"h2".to_vec()]).unwrap();
        let mut record = Vec::new();
        client.write_tls(&mut record).unwrap();
        let name_len = u16::try_from(name.len()).unwrap();
        let mut sni = Vec::from(SNI_EXTENSION.to_be_bytes());
        sni.extend_from_slice(&(name_len + 5).to_be_bytes());
        sni.extend_from_slice(&(name_len + 3).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&name_len.to_be_bytes());
        sni.extend_from_slice(name.as_bytes());
        assert_eq!(
            record
                .windows(sni.len())
                .filter(|window| *window == sni)
                .count(),
            1
        );
        assert!(
            !record
                .windows(PLACEHOLDER_NAME.len())
                .any(|window| window == PLACEHOLDER_NAME.as_bytes())
        );
        assert!(connection("ascii.fixture.test", &[]).is_err());
    }
}
