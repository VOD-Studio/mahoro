//! Async TLS client connector built on `rustls` + `tokio-rustls` (ADR-007).
//!
//! Ported from `reference/mihomo/component/tls/`.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::{Arc, LazyLock, Mutex};

const MAX_CACHED_CLIENTS: usize = 64;
const TLS_WRITE_BUFFER_LIMIT: usize = 128 * 1024;

static CLIENT_CACHE: LazyLock<Mutex<HashMap<TlsClientOptions, TlsClient>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{EchConfigListBytes, ServerName};
use rustls::{
    ClientConfig,
    client::{EchConfig, EchMode, WebPkiServerVerifier},
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector as TokioTlsConnector;
pub use tokio_rustls::client::TlsStream;

use crate::ca::{
    CaError, FingerprintVerifier, InsecureSkipVerify, NamedServerVerifier, build_root_store,
    default_crypto_provider, parse_pem_keypair,
};

pub use crate::client_hello::{connect_with_finalized_hello, shaped_client_config};

/// Options configuring an outbound TLS connection (`component/tls`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct TlsClientOptions {
    /// Override SNI hostname (falls back to dial target host).
    pub server_name: Option<String>,
    /// Optional certificate name distinct from SNI.
    pub certificate_name: Option<String>,
    /// ALPN protocol list (e.g. `["h2", "http/1.1"]`).
    pub alpn: Vec<String>,
    /// Skip X.509 certificate verification (`skip-cert-verify: true`).
    pub skip_cert_verify: bool,
    /// Optional SHA-256 certificate pin (`fingerprint:`).
    pub fingerprint: Option<String>,
    /// Additional PEM/DER CA certificates to trust.
    pub custom_ca_pems: Vec<String>,
    /// Whether to include bundled WebPKI root CAs (defaults to `true`).
    pub disable_embed_ca: bool,
    /// Optional client mTLS certificate PEM.
    pub client_cert_pem: Option<String>,
    /// Optional client mTLS private key PEM.
    pub client_key_pem: Option<String>,
    /// Optional uTLS browser fingerprint label (`client-fingerprint`, e.g. `chrome`).
    pub client_fingerprint: Option<String>,
    /// ECH configuration bytes or the DNS name to query before connecting.
    pub ech: Option<EchSource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EchSource {
    Config(Vec<u8>),
    Dns(Option<String>),
}

/// Error returned when building a TLS connector or performing a TLS handshake.
#[derive(Debug)]
pub enum TlsClientError {
    Ca(CaError),
    InvalidServerName(String),
    Io(io::Error),
}

impl fmt::Display for TlsClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ca(e) => write!(f, "{e}"),
            Self::InvalidServerName(name) => write!(f, "invalid TLS server name: {name}"),
            Self::Io(e) => write!(f, "TLS handshake I/O error: {e}"),
        }
    }
}

impl std::error::Error for TlsClientError {}

impl From<CaError> for TlsClientError {
    fn from(err: CaError) -> Self {
        Self::Ca(err)
    }
}

impl From<io::Error> for TlsClientError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Reusable async TLS client connector wrapping `rustls::ClientConfig`.
#[derive(Clone)]
pub struct TlsClient {
    connector: TokioTlsConnector,
    default_server_name: Option<String>,
    httpmask_roots: Option<Arc<rustls::RootCertStore>>,
}

impl fmt::Debug for TlsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsClient")
            .field("default_server_name", &self.default_server_name)
            .finish()
    }
}

impl TlsClient {
    /// Builds a new [`TlsClient`] from [`TlsClientOptions`].
    pub fn new(opts: &TlsClientOptions) -> Result<Self, TlsClientError> {
        let config = Self::rustls_config(opts, opts.certificate_name.as_deref())?;
        Ok(Self::from_rustls_config(config, opts.server_name.clone()))
    }

    /// Returns a cached [`TlsClient`] for `opts`, reusing the underlying `ClientConfig`,
    /// trust store, and TLS 1.3 session resumption cache across dials.
    pub fn cached(opts: &TlsClientOptions) -> Result<Self, TlsClientError> {
        if let Ok(cache) = CLIENT_CACHE.lock()
            && let Some(client) = cache.get(opts)
        {
            return Ok(client.clone());
        }
        let client = Self::new(opts)?;
        if let Ok(mut cache) = CLIENT_CACHE.lock() {
            if cache.len() >= MAX_CACHED_CLIENTS {
                cache.clear();
            }
            cache.insert(opts.clone(), client.clone());
        }
        Ok(client)
    }

    /// Builds a default TLS client using caller-selected trust anchors.
    pub fn new_with_trust_roots(roots: rustls::RootCertStore) -> Result<Self, TlsClientError> {
        Ok(Self::from_rustls_config(
            Self::rustls_config_with_trust_roots(roots)?,
            None,
        ))
    }

    /// Builds a TLS configuration with caller-selected trust anchors.
    pub fn rustls_config_with_trust_roots(
        roots: impl Into<Arc<rustls::RootCertStore>>,
    ) -> Result<ClientConfig, TlsClientError> {
        Ok(ClientConfig::builder_with_details(
            default_crypto_provider(),
            Arc::new(crate::time::NtpTime),
        )
        .with_safe_default_protocol_versions()
        .map_err(|error| CaError::Tls(error.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth())
    }

    /// Builds a connector restricted to TLS 1.2.
    pub fn new_tls12(opts: &TlsClientOptions) -> Result<Self, TlsClientError> {
        let config = Self::rustls_config_for_version(
            opts,
            opts.certificate_name.as_deref(),
            true,
            default_crypto_provider(),
        )?;
        Ok(Self::from_rustls_config(config, opts.server_name.clone()))
    }

    /// Builds a connector with sequence-based explicit nonces for the TLS 1.2
    /// AES-GCM suites used by TLSMirror.
    pub fn new_with_tls12_sequence_nonces(opts: &TlsClientOptions) -> Result<Self, TlsClientError> {
        let config = Self::rustls_config_for_version(
            opts,
            opts.certificate_name.as_deref(),
            false,
            crate::tls12_sequence::provider(),
        )?;
        Ok(Self::from_rustls_config(config, opts.server_name.clone()))
    }

    /// Wraps an already configured rustls client with its optional SNI override.
    pub fn from_rustls_config(config: ClientConfig, default_server_name: Option<String>) -> Self {
        Self {
            connector: TokioTlsConnector::from(Arc::new(config)),
            default_server_name,
            httpmask_roots: None,
        }
    }

    /// Builds the HTTPMask TLS client, sharing trust anchors with its raw-name path.
    pub fn new_httpmask(roots: rustls::RootCertStore, http2: bool) -> Result<Self, TlsClientError> {
        let roots = Arc::new(roots);
        let mut config = Self::rustls_config_with_trust_roots(roots.clone())?;
        if http2 {
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }
        let mut client = Self::from_rustls_config(config, None);
        client.httpmask_roots = Some(roots);
        Ok(client)
    }

    /// Builds a shared TLS configuration, optionally verifying against a name distinct from SNI.
    pub fn rustls_config(
        opts: &TlsClientOptions,
        certificate_name: Option<&str>,
    ) -> Result<ClientConfig, TlsClientError> {
        Self::rustls_config_for_version(opts, certificate_name, false, default_crypto_provider())
    }

    fn rustls_config_for_version(
        opts: &TlsClientOptions,
        certificate_name: Option<&str>,
        tls12_only: bool,
        provider: Arc<CryptoProvider>,
    ) -> Result<ClientConfig, TlsClientError> {
        let builder = ClientConfig::builder_with_details(
            Arc::clone(&provider),
            Arc::new(crate::time::NtpTime),
        );
        let builder = match &opts.ech {
            Some(_) if tls12_only => {
                return Err(CaError::Tls("ECH requires TLS 1.3".to_owned()).into());
            }
            Some(EchSource::Config(bytes)) => {
                let configuration = EchConfig::new(
                    EchConfigListBytes::from(bytes.as_slice()),
                    crate::ech_hpke::all_suites(),
                )
                .map_err(|error| CaError::Tls(error.to_string()))?;
                builder.with_ech(EchMode::Enable(configuration))
            }
            Some(EchSource::Dns(_)) => {
                return Err(CaError::Tls("ECH configuration was not resolved".to_owned()).into());
            }
            None if tls12_only => builder.with_protocol_versions(&[&rustls::version::TLS12]),
            None => builder.with_safe_default_protocol_versions(),
        }
        .map_err(|error| CaError::Tls(error.to_string()))?;

        let wants_client_auth = if let Some(verifier) =
            custom_certificate_verifier(opts, certificate_name, provider)?
        {
            builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
        } else {
            let roots = build_root_store(!opts.disable_embed_ca, &opts.custom_ca_pems)?;
            builder.with_root_certificates(roots)
        };

        let mut config = match (&opts.client_cert_pem, &opts.client_key_pem) {
            (Some(cert), Some(key)) if !cert.is_empty() && !key.is_empty() => {
                let (certs, priv_key) = parse_pem_keypair(cert.as_bytes(), key.as_bytes())?;
                wants_client_auth
                    .with_client_auth_cert(certs, priv_key)
                    .map_err(|e| CaError::Tls(e.to_string()))?
            }
            _ => wants_client_auth.with_no_client_auth(),
        };

        config.alpn_protocols = opts.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();

        Ok(config)
    }

    /// Reports whether HTTPMask needs the raw ClientHello and certificate-name path.
    pub fn httpmask_uses_raw_name(name: &str) -> bool {
        ServerName::try_from(name).is_err()
    }

    /// Connects HTTPMask with a name that the standard server-name type cannot carry.
    pub async fn connect_httpmask_raw_name<IO>(
        &self,
        stream: IO,
        raw_name: &str,
    ) -> io::Result<crate::record_tls::RecordTlsStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let roots = self.httpmask_roots.as_deref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing HTTPMask trust anchors",
            )
        })?;
        crate::raw_dns_sni::connect(
            stream,
            raw_name,
            &self.connector.config().alpn_protocols,
            roots,
        )
        .await
    }

    /// Performs an async TLS handshake over `stream` using `server_name` (or the configured default SNI).
    pub async fn connect<IO>(
        &self,
        stream: IO,
        server_name: &str,
    ) -> Result<TlsStream<IO>, TlsClientError>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let sni_host = self
            .default_server_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(server_name);
        let sni = ServerName::try_from(sni_host.to_string())
            .map_err(|_| TlsClientError::InvalidServerName(sni_host.to_string()))?;
        let mut tls_stream = self.connector.connect(sni, stream).await?;
        tls_stream
            .get_mut()
            .1
            .set_buffer_limit(Some(TLS_WRITE_BUFFER_LIMIT));
        Ok(tls_stream)
    }
}

pub(crate) fn custom_certificate_verifier(
    opts: &TlsClientOptions,
    certificate_name: Option<&str>,
    provider: Arc<CryptoProvider>,
) -> Result<Option<Arc<dyn ServerCertVerifier>>, TlsClientError> {
    custom_certificate_verifier_with_roots(opts, certificate_name, provider, || {
        build_root_store(!opts.disable_embed_ca, &opts.custom_ca_pems)
    })
}

pub(crate) fn custom_certificate_verifier_with_roots(
    opts: &TlsClientOptions,
    certificate_name: Option<&str>,
    provider: Arc<CryptoProvider>,
    roots: impl FnOnce() -> Result<rustls::RootCertStore, CaError>,
) -> Result<Option<Arc<dyn ServerCertVerifier>>, TlsClientError> {
    let verifier: Arc<dyn ServerCertVerifier> = if let Some(fp) =
        opts.fingerprint.as_deref().filter(|s| !s.trim().is_empty())
    {
        Arc::new(FingerprintVerifier::new(fp, certificate_name, provider)?)
    } else if let Some(name) = certificate_name {
        let server_name = ServerName::try_from(name.to_owned())
            .map_err(|_| TlsClientError::InvalidServerName(name.to_owned()))?;
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots()?), provider)
            .build()
            .map_err(|error| CaError::Tls(error.to_string()))?;
        Arc::new(NamedServerVerifier {
            server_name,
            verifier,
        })
    } else if opts.skip_cert_verify {
        Arc::new(InsecureSkipVerify::new(provider))
    } else {
        return Ok(None);
    };
    Ok(Some(verifier))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsAcceptor;

    use crate::ca::{build_server_config, calculate_fingerprint, parse_fingerprint};
    use crate::client::{TlsClient, TlsClientOptions};

    #[test]
    fn fingerprint_rejects_browser_names_and_parses_colon_hex() {
        assert!(parse_fingerprint("chrome").is_err());
        assert!(parse_fingerprint("safari").is_err());
        let hex_fp = "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:\
                      00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff";
        let bytes = parse_fingerprint(hex_fp).expect("valid sha256 fingerprint");
        assert_eq!(bytes[0], 0x00);
        assert_eq!(bytes[15], 0xff);
    }

    #[tokio::test]
    async fn tls_handshake_with_custom_ca_fingerprint_pin_and_skip_verify() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.signing_key.serialize_pem();
        let fp = calculate_fingerprint(certified.cert.der().as_ref());

        let server_cfg = build_server_config(
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            vec![b"http/1.1".to_vec()],
        )
        .unwrap();
        let acceptor = TlsAcceptor::from(server_cfg);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            for _ in 0..4 {
                if let Ok((tcp, _)) = listener.accept().await {
                    let acc = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acc.accept(tcp).await {
                            let mut buf = [0u8; 4];
                            if tls.read_exact(&mut buf).await.is_ok() {
                                let _ = tls.write_all(b"pong").await;
                                let _ = tls.shutdown().await;
                            }
                        }
                    });
                }
            }
        });

        // 1. Custom CA succeeds
        let ca_client = TlsClient::new(&TlsClientOptions {
            custom_ca_pems: vec![cert_pem.clone()],
            alpn: vec!["http/1.1".to_string()],
            ..Default::default()
        })
        .unwrap();
        let mut s1 = ca_client
            .connect(TcpStream::connect(addr).await.unwrap(), "localhost")
            .await
            .unwrap();
        s1.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        s1.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");

        // 2. SHA-256 fingerprint pin succeeds
        let fp_client = TlsClient::new(&TlsClientOptions {
            fingerprint: Some(fp),
            ..Default::default()
        })
        .unwrap();
        let mut s2 = fp_client
            .connect(TcpStream::connect(addr).await.unwrap(), "localhost")
            .await
            .unwrap();
        s2.write_all(b"ping").await.unwrap();
        s2.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");

        // 3. Wrong fingerprint pin is rejected
        let bad_fp_client = TlsClient::new(&TlsClientOptions {
            fingerprint: Some("00".repeat(32)),
            ..Default::default()
        })
        .unwrap();
        let bad_res = bad_fp_client
            .connect(TcpStream::connect(addr).await.unwrap(), "localhost")
            .await;
        assert!(bad_res.is_err());

        // 4. skip-cert-verify succeeds
        let skip_client = TlsClient::new(&TlsClientOptions {
            skip_cert_verify: true,
            ..Default::default()
        })
        .unwrap();
        let mut s4 = skip_client
            .connect(TcpStream::connect(addr).await.unwrap(), "localhost")
            .await
            .unwrap();
        s4.write_all(b"ping").await.unwrap();
        s4.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");
    }

    #[test]
    fn cached_client_reuses_arc_config_for_identical_options() {
        let opts = TlsClientOptions {
            skip_cert_verify: true,
            server_name: Some("cached.example.test".to_owned()),
            ..Default::default()
        };
        let first = TlsClient::cached(&opts).unwrap();
        let second = TlsClient::cached(&opts).unwrap();
        assert!(std::sync::Arc::ptr_eq(
            first.connector.config(),
            second.connector.config()
        ));
    }
}
