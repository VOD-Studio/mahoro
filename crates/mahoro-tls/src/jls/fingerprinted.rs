use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use rand::RngExt;
use rustls_jls::jls::JlsUser;
use rustls_shaped::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use rustls_shaped::client::{
    CapturesServerHello, ClientHelloContext, ClientHelloCustomizer, ClientHelloPlan,
    FinalizesClientHello, WebPkiServerVerifier,
};
use rustls_shaped::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls_shaped::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls_shaped::{
    CertificateError, ClientConnection, DigitallySignedStruct, Error, ProtocolVersion,
    RootCertStore, SignatureScheme,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::ca::add_certificates_to_store;
use crate::client::TlsClientOptions;
use crate::fingerprint::{self, HelloEncoding};
use crate::shaped_stream::ShapedStream;

const RANDOM: std::ops::Range<usize> = 6..38;

pub struct FingerprintedJlsClient {
    server_name: ServerName<'static>,
    user: Arc<JlsUser>,
    alpn: Option<Vec<String>>,
    fingerprint: String,
}

impl fmt::Debug for FingerprintedJlsClient {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.debug_struct("FingerprintedJlsClient")
            .field("server_name", &self.server_name)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl FingerprintedJlsClient {
    pub fn new(
        server_name: &str,
        username: &str,
        password: &str,
        alpn: Option<Vec<String>>,
        fingerprint: String,
    ) -> Result<Self, String> {
        Ok(Self {
            server_name: super::validate_client(server_name, username, password)?,
            user: Arc::new(JlsUser::new(password, username)),
            alpn,
            fingerprint,
        })
    }

    pub async fn connect<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        carrier: IO,
        custom_trust_certificates: &[String],
    ) -> io::Result<ShapedStream<IO>> {
        let options = TlsClientOptions {
            alpn: self.alpn.clone().unwrap_or_default(),
            client_fingerprint: Some(self.fingerprint.clone()),
            skip_cert_verify: true,
            ..TlsClientOptions::default()
        };
        let mut config = fingerprint::client_config(
            &options,
            false,
            HelloEncoding::Jls {
                explicit_alpn: self.alpn.is_some(),
            },
        )
        .map_err(io::Error::other)?;
        let provider = config.crypto_provider().clone();
        let roots = fallback_roots(custom_trust_certificates);
        let fallback = if roots.roots.is_empty() {
            None
        } else {
            Some(
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .build()
                    .map_err(io::Error::other)?,
            )
        };
        let auth = Arc::new(Authentication {
            user: self.user.clone(),
            retried: AtomicBool::new(false),
            authenticated: AtomicBool::new(false),
        });
        config.client_hello_customizer = Some(Arc::new(Hello {
            preset: config
                .client_hello_customizer
                .take()
                .expect("JLS browser profile"),
            auth: auth.clone(),
        }));
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(Verifier {
                auth: auth.clone(),
                fallback,
                provider,
            }));
        let tls = ClientConnection::new(Arc::new(config), self.server_name.clone())
            .map_err(io::Error::other)?;
        let stream = ShapedStream::connect(carrier, tls)
            .await
            .map_err(|(error, _)| error)?;
        if auth.authenticated.load(Ordering::Relaxed) {
            if stream.protocol_version() == Some(ProtocolVersion::TLSv1_3) {
                return Ok(stream);
            }
        } else {
            let _ = http_fallback(
                stream,
                &self.server_name.to_str(),
                fingerprint::jls_user_agent(&self.fingerprint),
            )
            .await;
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "JLS authentication failed",
        ))
    }
}

fn fallback_roots(certificates: &[String]) -> RootCertStore {
    static ROOTS: OnceLock<rustls::RootCertStore> = OnceLock::new();
    let mut roots = ROOTS
        .get_or_init(|| {
            let disabled = |name| {
                std::env::var(name).is_ok_and(|value| {
                    matches!(value.as_str(), "1" | "t" | "T" | "true" | "TRUE" | "True")
                })
            };
            let mut roots = rustls::RootCertStore::empty();
            if !disabled("DISABLE_SYSTEM_CA") {
                roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            }
            if !disabled("DISABLE_EMBED_CA") {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            roots
        })
        .clone();
    for certificate in certificates {
        let _ = add_certificates_to_store(&mut roots, certificate.as_bytes());
    }
    RootCertStore { roots: roots.roots }
}

#[derive(Debug)]
struct Hello {
    preset: Arc<dyn ClientHelloCustomizer>,
    auth: Arc<Authentication>,
}

impl ClientHelloCustomizer for Hello {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        if !context
            .versions
            .iter()
            .any(|version| version.version == ProtocolVersion::TLSv1_3)
        {
            return Err(Error::General(
                "jls: uTLS fingerprint does not support TLS 1.3".into(),
            ));
        }
        let plan = self
            .preset
            .build_client_hello_plan(context)?
            .unwrap_or_default();
        Ok(Some(
            plan.with_finalizer(self.auth.clone())
                .with_server_hello_capture(self.auth.clone()),
        ))
    }
}

struct Authentication {
    user: Arc<JlsUser>,
    retried: AtomicBool,
    authenticated: AtomicBool,
}

impl fmt::Debug for Authentication {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.write_str("JLS handshake authentication")
    }
}

impl FinalizesClientHello for Authentication {
    fn edits_random(&self) -> bool {
        true
    }

    fn finalize_client_hello(&self, bytes: &mut Vec<u8>) -> Result<(), Error> {
        if self.retried.load(Ordering::Relaxed) {
            return Ok(());
        }
        let mut seed = [0; 16];
        seed.copy_from_slice(&bytes[RANDOM.start..RANDOM.start + 16]);
        bytes[RANDOM].fill(0);
        loop {
            let random = self.user.build_fake_random(&seed, bytes);
            let suffix = &random[24..];
            if suffix != b"DOWNGRD\x00"
                && suffix != b"DOWNGRD\x01"
                && suffix != b"\x07\x9e\x09\xe2\xc8\xa8\x33\x9c"
            {
                bytes[RANDOM].copy_from_slice(&random);
                return Ok(());
            }
            getrandom::fill(&mut seed).map_err(|error| Error::General(error.to_string()))?;
        }
    }
}

impl CapturesServerHello for Authentication {
    fn capture_server_hello(&self, bytes: &[u8], is_retry: bool) -> Result<(), Error> {
        if is_retry {
            self.retried.store(true, Ordering::Relaxed);
        } else if !self.retried.load(Ordering::Relaxed) {
            let mut auth_data = bytes.to_vec();
            let random: [u8; 32] = auth_data[RANDOM]
                .try_into()
                .expect("parsed ServerHello random");
            auth_data[RANDOM].fill(0);
            self.authenticated.store(
                self.user.check_fake_random(&random, &auth_data),
                Ordering::Relaxed,
            );
        }
        Ok(())
    }
}

#[derive(Debug)]
struct Verifier {
    auth: Arc<Authentication>,
    fallback: Option<Arc<WebPkiServerVerifier>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if self.auth.authenticated.load(Ordering::Relaxed) {
            Ok(ServerCertVerified::assertion())
        } else {
            self.fallback
                .as_ref()
                .ok_or(CertificateError::UnknownIssuer)?
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        }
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

async fn http_fallback<IO: AsyncRead + AsyncWrite + Unpin>(
    mut stream: ShapedStream<IO>,
    host: &str,
    user_agent: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let authority = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let padding = "0".repeat(rand::rng().random_range(30..62));
    if stream.alpn_protocol() == Some(b"h2") {
        let (mut client, connection) = h2::client::handshake(stream).await?;
        let request = http::Request::builder()
            .uri(format!("https://{authority}/"))
            .header(http::header::USER_AGENT, user_agent)
            .header(http::header::COOKIE, format!("padding={padding}"))
            .body(())?;
        let (response, _) = client.send_request(request, true)?;
        tokio::select! {
            _ = connection => {},
            _ = response => {},
        }
    } else {
        let request = format!(
            "GET / HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {user_agent}\r\nCookie: padding={padding}\r\nAccept-Encoding: gzip\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        let mut response = BufReader::new(&mut stream).take(16 * 1024);
        let mut line = Vec::new();
        while response.read_until(b'\n', &mut line).await? != 0 && line != b"\r\n" {
            line.clear();
        }
        stream.shutdown().await?;
    }
    Ok(())
}
