//! Raw TLS names and Go hostname matching for Sudoku HTTPMask.

use std::io;
use std::sync::Arc;

use rustls_shaped::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use rustls_shaped::client::{
    ClientHelloContext, ClientHelloCustomizer, ClientHelloExactExtension,
    ClientHelloExactExtensions, ClientHelloPlan, Resumption,
    verify_server_cert_signed_by_trust_anchor_with_go_dns_constraints,
};
use rustls_shaped::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls_shaped::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls_shaped::server::ParsedCertificate;
use rustls_shaped::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error, OtherError,
    RootCertStore, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncWrite};
use x509_parser::extensions::GeneralName;

use crate::record_tls::RecordTlsStream;

const PLACEHOLDER_NAME: &str = "sudoku.invalid";
const SNI_EXTENSION: u16 = 0;

pub(crate) async fn connect<IO: AsyncRead + AsyncWrite + Unpin>(
    stream: IO,
    raw_name: &str,
    alpn_protocols: &[Vec<u8>],
    roots: &rustls::RootCertStore,
) -> io::Result<RecordTlsStream<IO>> {
    let connection = connection(raw_name, alpn_protocols, roots)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    RecordTlsStream::connect_shaped_connection(stream, connection).await
}

fn connection(
    raw_name: &str,
    alpn_protocols: &[Vec<u8>],
    roots: &rustls::RootCertStore,
) -> Result<ClientConnection, Error> {
    if ServerName::try_from(raw_name).is_ok()
        || raw_name
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(Error::General("invalid raw TLS DNS name".into()));
    }
    // Go omits trailing dots from ClientHello while verifying the original name.
    let name = raw_name.trim_end_matches('.').as_bytes();
    if name.is_empty() {
        return Err(Error::General("empty raw TLS DNS name".into()));
    }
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
    // Go parses DNS SANs as IA5 strings, so a non-ASCII name can never match.
    let identity = raw_name.is_ascii().then(|| RawIdentity {
        name: raw_name.to_owned(),
        roots: RootCertStore {
            roots: roots.roots.clone(),
        },
    });
    let mut config =
        ClientConfig::builder_with_details(provider.clone(), Arc::new(crate::time::NtpTime))
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RawNameVerifier { provider, identity }))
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

#[derive(Debug)]
struct RawIdentity {
    name: String,
    roots: RootCertStore,
}

#[derive(Debug)]
struct RawNameVerifier {
    provider: Arc<CryptoProvider>,
    identity: Option<RawIdentity>,
}

fn valid_hostname(name: &str, pattern: bool) -> bool {
    name != "*"
        && name.split('.').enumerate().all(|(index, label)| {
            if pattern && index == 0 && label == "*" {
                return true;
            }
            !label.is_empty()
                && !label.starts_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

fn matches_dns_san(name: &str, san: &str) -> bool {
    if matches!(san, "" | ".") {
        return false;
    }
    let trimmed_name = name.strip_suffix('.').unwrap_or(name);
    if valid_hostname(trimmed_name, false) && valid_hostname(san, true) {
        if let Some(suffix) = san.strip_prefix("*.") {
            return trimmed_name
                .split_once('.')
                .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(suffix));
        }
        trimmed_name.eq_ignore_ascii_case(san)
    } else {
        name.eq_ignore_ascii_case(san)
    }
}

fn verify_name(cert: &CertificateDer<'_>, name: &str) -> Result<(), Error> {
    let (rest, cert) = x509_parser::parse_x509_certificate(cert.as_ref())
        .map_err(|_| CertificateError::BadEncoding)?;
    if !rest.is_empty() {
        return Err(CertificateError::BadEncoding.into());
    }
    let san = cert
        .subject_alternative_name()
        .map_err(|_| CertificateError::BadEncoding)?
        .ok_or(CertificateError::NotValidForName)?;
    let mut matched = false;
    for general_name in &san.value.general_names {
        match general_name {
            GeneralName::DNSName(dns) if dns.is_ascii() => matched |= matches_dns_san(name, dns),
            GeneralName::DNSName(_) | GeneralName::Invalid(_, _) => {
                return Err(CertificateError::BadEncoding.into());
            }
            _ => {}
        }
    }
    matched
        .then_some(())
        .ok_or(CertificateError::NotValidForName.into())
}

impl ServerCertVerifier for RawNameVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let identity = self
            .identity
            .as_ref()
            .ok_or(CertificateError::NotValidForName)?;
        let parsed = ParsedCertificate::try_from(end_entity)?;
        verify_server_cert_signed_by_trust_anchor_with_go_dns_constraints(
            &parsed,
            &identity.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )
        .map_err(|error| CertificateError::VerificationFailed(OtherError(Arc::new(error))))?;
        verify_name(end_entity, &identity.name)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_writes_raw_dns_name_and_no_placeholder() {
        let name = "Bücher.Fixture.test";
        let roots = rustls::RootCertStore::empty();
        let mut client = connection(&format!("{name}.."), &[b"h2".to_vec()], &roots).unwrap();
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
        assert!(connection("ascii.fixture.test", &[], &roots).is_err());
    }

    #[test]
    fn raw_dns_names_follow_go_exact_and_wildcard_matching() {
        assert!(matches_dns_san("edge%.fixture.test", "EDGE%.fixture.test"));
        assert!(!matches_dns_san("edge%.fixture.test", "*.fixture.test"));
        assert!(!matches_dns_san(
            "edge%.fixture.test.",
            "edge%.fixture.test"
        ));
        assert!(matches_dns_san("edge-.fixture.test.", "*.fixture.test"));
        assert!(!matches_dns_san("one.two.fixture.test.", "*.fixture.test"));
        assert!(!matches_dns_san("edge%.fixture.test", ""));
    }

    #[test]
    fn unusual_ascii_names_require_a_trusted_chain_and_a_matching_dns_san() {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let issue = |name: &str| {
            rcgen::CertificateParams::new(vec![name.to_owned()])
                .unwrap()
                .signed_by(&leaf_key, &issuer)
                .unwrap()
        };
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let mut verifier = RawNameVerifier {
            provider: Arc::new(rustls_shaped::crypto::ring::default_provider()),
            identity: Some(RawIdentity {
                name: "edge%.fixture.test".to_owned(),
                roots,
            }),
        };
        let placeholder = ServerName::try_from(PLACEHOLDER_NAME).unwrap();
        for (san, accepted) in [
            ("EDGE%.fixture.test", true),
            ("*.fixture.test", false),
            ("wrong%.fixture.test", false),
        ] {
            let leaf = issue(san);
            assert_eq!(
                verifier
                    .verify_server_cert(leaf.der(), &[], &placeholder, &[], UnixTime::now())
                    .is_ok(),
                accepted,
                "{san}",
            );
        }
        verifier.identity.as_mut().unwrap().roots = RootCertStore::empty();
        let leaf = issue("edge%.fixture.test");
        assert!(
            verifier
                .verify_server_cert(leaf.der(), &[], &placeholder, &[], UnixTime::now())
                .is_err()
        );
    }
}
