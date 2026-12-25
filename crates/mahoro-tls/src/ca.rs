//! CA root store, SHA-256 certificate fingerprint pinning, and PEM/DER certificate loaders.
//!
//! Ported from `reference/mihomo/component/ca/{config.go,fingerprint.go,keypair.go}`.

use std::fmt;
use std::sync::Arc;

use rcgen::{CertificateParams, KeyPair, PKCS_RSA_SHA256};
use rsa::pkcs8::EncodePrivateKey;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{verify_server_cert_signed_by_trust_anchor, verify_server_name};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime, pem,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as TlsError, RootCertStore,
    ServerConfig, SignatureScheme,
    client::WebPkiServerVerifier,
    server::{ParsedCertificate, WebPkiClientVerifier},
};
use sha2::{Digest, Sha256};

const BROWSER_FINGERPRINT_HINT: &str = "`fingerprint` is used for TLS certificate pinning. If you need to specify the browser fingerprint, use `client-fingerprint`";

const BROWSER_FINGERPRINT_NAMES: &[&str] = &[
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
];

/// Error returned by CA store, certificate loader, or fingerprint validation.
#[derive(Debug)]
pub enum CaError {
    /// Empty or malformed certificate/key input.
    InvalidCertificate(String),
    /// Invalid SHA-256 fingerprint format or browser fingerprint misuse.
    InvalidFingerprint(String),
    /// Underlying `rustls` configuration error.
    Tls(String),
}

impl fmt::Display for CaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCertificate(msg) => write!(f, "invalid certificate: {msg}"),
            Self::InvalidFingerprint(msg) => write!(f, "invalid fingerprint: {msg}"),
            Self::Tls(msg) => write!(f, "TLS configuration error: {msg}"),
        }
    }
}

impl std::error::Error for CaError {}

/// Uses the chosen verification name while leaving the requested SNI in the handshake.
#[derive(Debug)]
pub(crate) struct NamedServerVerifier {
    pub server_name: ServerName<'static>,
    pub verifier: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for NamedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.verifier.verify_server_cert(
            end_entity,
            intermediates,
            &self.server_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.verifier
            .verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.verifier
            .verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}

/// Computes the lowercase hex SHA-256 fingerprint of a DER-encoded X.509 certificate.
#[must_use]
pub fn calculate_fingerprint(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    hex::encode(digest)
}

/// Validates a configured certificate pin before loading the client identity.
/// Go removes colon separators, then trims only surrounding whitespace.
pub fn configured_fingerprint(value: &str) -> Result<Option<String>, String> {
    if value.is_empty() {
        return Ok(None);
    }
    if BROWSER_FINGERPRINT_NAMES.contains(&value) {
        return Err(BROWSER_FINGERPRINT_HINT.to_owned());
    }
    let compact = value.replace(':', "");
    let pin = compact.trim();
    if let Some(byte) = pin.bytes().find(|byte| !byte.is_ascii_hexdigit()) {
        let ch = char::from(byte);
        let suffix = if ch.is_control() {
            String::new()
        } else {
            format!(" '{ch}'")
        };
        return Err(format!(
            "fingerprint string decode error: encoding/hex: invalid byte: U+{byte:04X}{suffix}"
        ));
    }
    if !pin.len().is_multiple_of(2) {
        return Err(
            "fingerprint string decode error: encoding/hex: odd length hex string".to_owned(),
        );
    }
    if pin.len() != 64 {
        return Err("fingerprint string length error,need sha256 fingerprint".to_owned());
    }
    Ok(Some(pin.to_owned()))
}

/// Parses a hex/colon-separated SHA-256 certificate fingerprint string into 32 bytes.
pub fn parse_fingerprint(fingerprint: &str) -> Result<[u8; 32], CaError> {
    let trimmed = fingerprint.trim();
    if BROWSER_FINGERPRINT_NAMES
        .iter()
        .any(|name| name.eq_ignore_ascii_case(trimmed))
    {
        return Err(CaError::InvalidFingerprint(
            BROWSER_FINGERPRINT_HINT.to_owned(),
        ));
    }

    let cleaned: String = trimmed
        .chars()
        .filter(|&c| c != ':' && !c.is_whitespace())
        .collect();
    let bytes = hex::decode(&cleaned)
        .map_err(|e| CaError::InvalidFingerprint(format!("fingerprint hex decode error: {e}")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        CaError::InvalidFingerprint(
            "fingerprint string length error, need 32-byte sha256 fingerprint".to_string(),
        )
    })?;
    Ok(arr)
}

/// Builds a `rustls::RootCertStore` initialized with Mozilla WebPKI roots plus any custom
/// PEM/DER certificates (`tls.custom-certifactes` / `tls.certificate`).
pub fn build_root_store(
    include_embed_ca: bool,
    custom_certs: &[String],
) -> Result<RootCertStore, CaError> {
    static EMBEDDED: std::sync::LazyLock<RootCertStore> = std::sync::LazyLock::new(|| {
        RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
    });
    let mut store = if include_embed_ca {
        EMBEDDED.clone()
    } else {
        RootCertStore::empty()
    };
    for raw in custom_certs {
        add_certificates_to_store(&mut store, raw.as_bytes())?;
    }
    Ok(store)
}

/// Loads the operating system's TLS trust anchors without the embedded certificate set.
pub fn system_trust_roots() -> RootCertStore {
    static ROOTS: std::sync::OnceLock<RootCertStore> = std::sync::OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            roots
        })
        .clone()
}

/// Includes the runtime's enabled system and embedded roots, plus configured certificates.
pub fn global_trust_roots(certificates: &[String]) -> RootCertStore {
    static ROOTS: std::sync::OnceLock<RootCertStore> = std::sync::OnceLock::new();
    let mut roots = ROOTS
        .get_or_init(|| {
            let disabled = |name| {
                std::env::var(name).is_ok_and(|value| {
                    matches!(value.as_str(), "1" | "t" | "T" | "true" | "TRUE" | "True")
                })
            };
            let mut roots = if disabled("DISABLE_SYSTEM_CA") {
                RootCertStore::empty()
            } else {
                system_trust_roots()
            };
            if !disabled("DISABLE_EMBED_CA") {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            roots
        })
        .clone();
    for certificate in certificates {
        let _ = add_certificates_to_store(&mut roots, certificate.as_bytes());
    }
    roots
}

/// Returns `true` if `data` contains at least one parsable PEM certificate.
#[must_use]
pub fn pem_has_certificates(data: &[u8]) -> bool {
    pem::ReadIter::<_, CertificateDer<'static>>::new(data)
        .flatten()
        .next()
        .is_some()
}

/// Appends one or more PEM certificates (or a single raw DER certificate) into `store`.
pub fn add_certificates_to_store(store: &mut RootCertStore, data: &[u8]) -> Result<(), CaError> {
    if data.is_empty() {
        return Err(CaError::InvalidCertificate(
            "certificate is empty".to_string(),
        ));
    }

    let mut parsed_any = false;
    for cert in pem::ReadIter::<_, CertificateDer<'static>>::new(data).flatten() {
        store
            .add(cert)
            .map_err(|e| CaError::InvalidCertificate(e.to_string()))?;
        parsed_any = true;
    }
    if parsed_any {
        return Ok(());
    }

    // Fallback: treat input as a single raw DER certificate (matches mihomo `ca.AddCertificate`).
    store
        .add(CertificateDer::from(data.to_vec()))
        .map_err(|e| CaError::InvalidCertificate(format!("add certificate failed: {e}")))
}

fn pem_error(context: &str, error: pem::Error) -> CaError {
    CaError::InvalidCertificate(match error {
        pem::Error::MissingSectionEnd { end_marker } => format!(
            "{context}: section end {:?} missing",
            String::from_utf8_lossy(&end_marker)
        ),
        pem::Error::IllegalSectionStart { line } => format!(
            "{context}: illegal section start: {:?}",
            String::from_utf8_lossy(&line)
        ),
        pem::Error::Base64Decode(message) => format!("{context}: {message}"),
        other => format!("{context}: {other:?}"),
    })
}

/// Parses PEM-encoded certificate chain and private key into `rustls` types.
pub fn parse_pem_keypair(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), CaError> {
    // ReadIter keeps the line terminator in malformed-header diagnostics.
    let certs: Vec<CertificateDer<'static>> = pem::ReadIter::new(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| pem_error("parse cert chain", e))?;
    if certs.is_empty() {
        return Err(CaError::InvalidCertificate(
            "no certificates found in PEM".to_string(),
        ));
    }

    let key = pem::ReadIter::new(key_pem)
        .next()
        .transpose()
        .map_err(|e| pem_error("parse private key", e))?
        .ok_or_else(|| CaError::InvalidCertificate("no private key found in PEM".to_string()))?;

    Ok((certs, key))
}

/// Returns the shared `rustls` crypto provider (portable `ring` backend).
/// Returns the standard rustls provider used by Mahoro clients and servers.
pub fn default_crypto_provider() -> Arc<CryptoProvider> {
    #[expect(
        deprecated,
        reason = "ring backend keeps cross-compilation portable without CMake; PQ/uTLS handled by optional features"
    )]
    let mut provider = rustls::crypto::ring::default_provider();
    // Prefer TLS_AES_128_GCM_SHA256 over TLS_AES_256_GCM_SHA384 to match Go crypto/tls (Mihomo)
    // and modern browsers (10 vs 14 AES-NI rounds per block).
    if let (Some(i128), Some(i256)) = (
        provider
            .cipher_suites
            .iter()
            .position(|s| s.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256),
        provider
            .cipher_suites
            .iter()
            .position(|s| s.suite() == rustls::CipherSuite::TLS13_AES_256_GCM_SHA384),
    ) && i256 < i128
    {
        provider.cipher_suites.swap(i128, i256);
    }
    Arc::new(provider)
}

/// Builds a `rustls::ServerConfig` from PEM certificate chain, private key, and ALPN list.
pub fn build_server_config(
    cert_pem: &[u8],
    key_pem: &[u8],
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>, CaError> {
    build_server_config_with_auth(cert_pem, key_pem, alpn, ClientAuthMode::None, &[])
}

/// TLS client-certificate policy used by the External Controller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientAuthMode {
    None,
    Request,
    RequireAny,
    VerifyIfGiven,
    RequireAndVerify,
}

impl ClientAuthMode {
    /// Maps the controller's named mode and implicit policy when a CA is configured.
    pub fn from_config(name: &str, has_ca: bool) -> Self {
        match name {
            "request" => Self::Request,
            "require-any" => Self::RequireAny,
            "verify-if-given" => Self::VerifyIfGiven,
            "require-and-verify" => Self::RequireAndVerify,
            _ if has_ca => Self::RequireAndVerify,
            _ => Self::None,
        }
    }

    /// Whether the presented certificate must chain to a configured root.
    pub fn verifies_chain(self) -> bool {
        matches!(self, Self::VerifyIfGiven | Self::RequireAndVerify)
    }

    fn requires_certificate(self) -> bool {
        matches!(self, Self::RequireAny | Self::RequireAndVerify)
    }

    pub(crate) fn verifier(
        self,
        pem: &[u8],
        provider: Arc<CryptoProvider>,
    ) -> Result<Arc<dyn ClientCertVerifier>, CaError> {
        if self == Self::None {
            return Ok(WebPkiClientVerifier::no_client_auth());
        }
        let mut roots = RootCertStore::empty();
        if self.verifies_chain() {
            roots.add_parsable_certificates(pem::ReadIter::new(pem).flatten());
        }
        if roots.is_empty() {
            return Ok(Arc::new(OfferedClientCertificate {
                mode: self,
                provider,
            }));
        }
        let mut builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
        if !self.requires_certificate() {
            builder = builder.allow_unauthenticated();
        }
        builder
            .build()
            .map_err(|error| CaError::Tls(error.to_string()))
    }
}

/// Builds the server TLS configuration and its client-certificate verifier.
pub fn build_server_config_with_auth(
    cert_pem: &[u8],
    key_pem: &[u8],
    alpn: Vec<Vec<u8>>,
    mode: ClientAuthMode,
    client_ca_pem: &[u8],
) -> Result<Arc<ServerConfig>, CaError> {
    let (certs, key) = parse_pem_keypair(cert_pem, key_pem)?;
    server_config(certs, key, alpn, mode, client_ca_pem)
}

/// Generates the controller's ephemeral, self-signed RSA identity.
pub fn build_ephemeral_server_config(
    alpn: Vec<Vec<u8>>,
    mode: ClientAuthMode,
    client_ca_pem: &[u8],
) -> Result<Arc<ServerConfig>, CaError> {
    let (certs, key) = ephemeral_keypair()?;
    server_config(certs, key, alpn, mode, client_ca_pem)
}

pub(crate) fn ephemeral_keypair()
-> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), CaError> {
    let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048)
        .map_err(|error| CaError::Tls(format!("generate RSA key: {error}")))?;
    let pkcs8 = key
        .to_pkcs8_der()
        .map_err(|error| CaError::Tls(format!("encode RSA key: {error}")))?;
    let pkcs8 = PrivatePkcs8KeyDer::from(pkcs8.as_bytes());
    let signer = KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &PKCS_RSA_SHA256)
        .map_err(|error| CaError::Tls(format!("load generated RSA key: {error}")))?;
    let now = time::OffsetDateTime::now_utc();
    let year = time::Duration::days(365);
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.serial_number = Some(1u64.into());
    params.not_before = now - year;
    params.not_after = now + year;
    let cert = params
        .self_signed(&signer)
        .map_err(|error| CaError::Tls(format!("generate self-signed certificate: {error}")))?;
    Ok((vec![cert.der().clone()], pkcs8.clone_key().into()))
}

fn server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn: Vec<Vec<u8>>,
    mode: ClientAuthMode,
    client_ca_pem: &[u8],
) -> Result<Arc<ServerConfig>, CaError> {
    let provider = default_crypto_provider();
    let verifier = mode.verifier(client_ca_pem, provider.clone())?;
    let mut cfg = ServerConfig::builder_with_details(provider, Arc::new(crate::time::NtpTime))
        .with_safe_default_protocol_versions()
        .map_err(|e| CaError::Tls(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| CaError::Tls(e.to_string()))?;
    cfg.alpn_protocols = alpn;
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct OfferedClientCertificate {
    mode: ClientAuthMode,
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for OfferedClientCertificate {
    fn client_auth_mandatory(&self) -> bool {
        self.mode.requires_certificate()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        certificate: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        if self.mode.verifies_chain() {
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        for certificate in std::iter::once(certificate).chain(chain) {
            ParsedCertificate::try_from(certificate)?;
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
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
    ) -> Result<HandshakeSignatureValid, TlsError> {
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

/// Custom `rustls` certificate verifier supporting SHA-256 certificate pinning
/// (`component/ca/fingerprint.go`).
#[derive(Debug)]
pub(crate) struct FingerprintVerifier {
    expected_sha256: [u8; 32],
    certificate_name: Option<String>,
    provider: Arc<CryptoProvider>,
}

impl FingerprintVerifier {
    pub(crate) fn new(
        fingerprint: &str,
        certificate_name: Option<&str>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, CaError> {
        Ok(Self {
            expected_sha256: parse_fingerprint(fingerprint)?,
            certificate_name: certificate_name
                .filter(|name| !name.is_empty())
                .map(str::to_owned),
            provider,
        })
    }
}

impl ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let matches_pin = |cert: &CertificateDer<'_>| {
            Sha256::digest(cert.as_ref()).as_slice() == self.expected_sha256
        };
        if matches_pin(end_entity) {
            return Ok(ServerCertVerified::assertion());
        }
        let Some(index) = intermediates.iter().position(matches_pin) else {
            return Err(TlsError::General(
                "certificate fingerprints do not match".to_owned(),
            ));
        };

        let mut roots = RootCertStore::empty();
        roots.add(intermediates[index].clone())?;
        let leaf = ParsedCertificate::try_from(end_entity)?;
        verify_server_cert_signed_by_trust_anchor(
            &leaf,
            &roots,
            &intermediates[..index],
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        if let Some(name) = &self.certificate_name {
            let name = ServerName::try_from(name.as_str())
                .map_err(|_| TlsError::General("invalid TLS certificate name".to_owned()))?;
            verify_server_name(&leaf, &name)?;
        } else if matches!(server_name, ServerName::DnsName(_)) {
            verify_server_name(&leaf, server_name)?;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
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
    ) -> Result<HandshakeSignatureValid, TlsError> {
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

#[cfg(test)]
mod fingerprint_tests {
    use super::*;
    use rcgen::{BasicConstraints, CertifiedIssuer, IsCa};

    #[test]
    fn configured_pins_check_byte_order_and_whitespace_before_use() {
        assert_eq!(configured_fingerprint("").unwrap(), None);
        assert_eq!(
            configured_fingerprint("chrome").unwrap_err(),
            BROWSER_FINGERPRINT_HINT
        );
        for (input, expected) in [
            ("Chrome", "invalid byte: U+0068 'h'"),
            ("q", "invalid byte: U+0071 'q'"),
            ("001", "odd length hex string"),
            ("A1 B2", "invalid byte: U+0020 ' '"),
            ("AA:\tAB", "invalid byte: U+0009"),
            ("é1", "invalid byte: U+00C3 'Ã'"),
        ] {
            assert!(
                configured_fingerprint(input)
                    .unwrap_err()
                    .ends_with(expected),
                "{input:?}"
            );
        }
        assert_eq!(
            configured_fingerprint("::::").unwrap_err(),
            "fingerprint string length error,need sha256 fingerprint"
        );
        assert_eq!(
            configured_fingerprint(&format!(": {} :", "8a:".repeat(32))).unwrap(),
            Some("8a".repeat(32))
        );
    }

    #[test]
    fn pinned_issuer_checks_the_chain_and_certificate_name() {
        let mut params = CertificateParams::new(vec!["issuer.test".to_owned()]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
        let leaf = CertificateParams::new(vec!["origin.test".to_owned()]).unwrap();
        let key = KeyPair::generate().unwrap();
        let issued = leaf.signed_by(&key, &issuer).unwrap();
        let unrelated = leaf.self_signed(&key).unwrap();
        let fingerprint = calculate_fingerprint(issuer.der().as_ref());
        let verifier =
            FingerprintVerifier::new(&fingerprint, Some("origin.test"), default_crypto_provider())
                .unwrap();
        let sni = ServerName::try_from("cover.test").unwrap();
        let chain = [issuer.der().clone()];
        let now = UnixTime::now();
        assert!(
            verifier
                .verify_server_cert(issued.der(), &chain, &sni, &[], now)
                .is_ok()
        );
        assert!(
            verifier
                .verify_server_cert(unrelated.der(), &chain, &sni, &[], now)
                .is_err()
        );
        let verifier =
            FingerprintVerifier::new(&fingerprint, None, default_crypto_provider()).unwrap();
        assert!(
            verifier
                .verify_server_cert(issued.der(), &chain, &sni, &[], now)
                .is_err()
        );
    }
}

/// Custom `rustls` verifier for `skip-cert-verify: true`.
#[derive(Debug)]
pub(crate) struct InsecureSkipVerify {
    provider: Arc<CryptoProvider>,
}

impl InsecureSkipVerify {
    pub(crate) fn new(provider: Arc<CryptoProvider>) -> Self {
        Self { provider }
    }
}

impl ServerCertVerifier for InsecureSkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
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
    ) -> Result<HandshakeSignatureValid, TlsError> {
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
