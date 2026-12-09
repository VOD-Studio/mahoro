//! JLS clients and servers over TLS.

mod fingerprinted;

use std::io;
use std::sync::{Arc, OnceLock};

use rustls_jls::client::Resumption;
use rustls_jls::jls::{JlsClientConfig, JlsServerConfig, JlsUser};
use rustls_jls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls_jls::server::Acceptor;
use rustls_jls::{ClientConfig, RootCertStore, ServerConfig, version::TLS13};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio_rustls_jls::server::StartHandshake;
use tokio_rustls_jls::{TlsConnector, client};

pub use self::fingerprinted::FingerprintedJlsClient;
pub use tokio_rustls_jls::server::TlsStream;

/// Trust roots used when a JLS peer presents ordinary TLS instead of authenticating.
pub fn client_trust_roots(certificates: &[String]) -> rustls::RootCertStore {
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
        let _ = crate::ca::add_certificates_to_store(&mut roots, certificate.as_bytes());
    }
    roots
}

pub struct JlsClient {
    connector: TlsConnector,
    server_name: ServerName<'static>,
}

impl std::fmt::Debug for JlsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JlsClient")
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}

impl JlsClient {
    pub fn new(
        server_name: String,
        username: &str,
        password: &str,
        alpn: Option<Vec<String>>,
    ) -> Result<Self, String> {
        let server_name = validate_client(&server_name, username, password)?;
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = ClientConfig::builder_with_details(
            Arc::new(rustls_jls::crypto::ring::default_provider()),
            Arc::new(crate::time::NtpTime),
        )
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.resumption = Resumption::disabled();
        config.jls_config = JlsClientConfig::new(password, username);
        config.alpn_protocols = alpn.map_or_else(
            || vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            |protocols| protocols.into_iter().map(String::into_bytes).collect(),
        );
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            server_name,
        })
    }

    pub async fn connect<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: IO,
    ) -> io::Result<client::TlsStream<IO>> {
        let stream = self
            .connector
            .connect(self.server_name.clone(), stream)
            .await?;
        if stream.get_ref().1.jls_chosen_user().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "JLS authentication failed",
            ));
        }
        Ok(stream)
    }
}

fn validate_client(
    server_name: &str,
    username: &str,
    password: &str,
) -> Result<ServerName<'static>, String> {
    for (field, value) in [
        ("server name", server_name),
        ("username", username),
        ("password", password),
    ] {
        if value.is_empty() {
            return Err(format!("jls: {field} is required"));
        }
    }
    ServerName::try_from(server_name.to_owned())
        .map_err(|error| format!("jls: invalid server name: {error}"))
}

pub struct JlsServer(Arc<ServerConfig>);

pub enum Accepted<IO> {
    Authenticated {
        stream: Box<TlsStream<IO>>,
        user: String,
    },
    Fallback {
        stream: IO,
        prefix: Vec<u8>,
    },
}

impl JlsServer {
    pub fn new(sni: &str, users: &[(String, String)], alpn: &[String]) -> io::Result<Self> {
        Self::tls_config(sni, users, alpn).map(|config| Self(Arc::new(config)))
    }

    /// Build the authenticated TLS 1.3 carrier used by both TCP and QUIC.
    pub fn tls_config(
        sni: &str,
        users: &[(String, String)],
        alpn: &[String],
    ) -> io::Result<ServerConfig> {
        Self::tls_config_with_provider(
            sni,
            users,
            alpn,
            Arc::new(rustls_jls::crypto::ring::default_provider()),
        )
    }

    /// Build the authenticated TLS 1.3 carrier with transport-specific cryptography.
    pub fn tls_config_with_provider(
        sni: &str,
        users: &[(String, String)],
        alpn: &[String],
        provider: Arc<rustls_jls::crypto::CryptoProvider>,
    ) -> io::Result<ServerConfig> {
        let key = rcgen::KeyPair::generate().map_err(io::Error::other)?;
        let certificate = rcgen::CertificateParams::default()
            .self_signed(&key)
            .map_err(io::Error::other)?;
        let mut config =
            ServerConfig::builder_with_details(provider, Arc::new(crate::time::NtpTime))
                .with_protocol_versions(&[&TLS13])
                .map_err(io::Error::other)?
                .with_no_client_auth()
                .with_single_cert(
                    vec![certificate.der().clone()],
                    PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                )
                .map_err(io::Error::other)?;
        config.alpn_protocols = alpn
            .iter()
            .map(|protocol| protocol.as_bytes().to_vec())
            .collect();
        config.jls_config = Arc::new(JlsServerConfig {
            enable: true,
            users: users
                .iter()
                .map(|(user, password)| JlsUser::new(password, user))
                .collect(),
            upstream_sni: (!sni.is_empty()).then(|| sni.to_owned()),
            ..JlsServerConfig::default()
        });
        Ok(config)
    }

    pub async fn accept<IO: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut stream: IO,
    ) -> io::Result<Accepted<IO>> {
        let mut acceptor = Acceptor::default();
        let mut prefix = Vec::new();
        let mut buffer = [0; 4096];
        let hello = loop {
            let size = stream.read(&mut buffer).await?;
            if size == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let mut received = &buffer[..size];
            prefix.extend_from_slice(received);
            while !received.is_empty() {
                if acceptor.read_tls(&mut received)? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            match acceptor.accept() {
                Ok(Some(hello)) => break hello,
                Ok(None) => {}
                Err(_) => return Ok(Accepted::Fallback { stream, prefix }),
            }
        };

        let mut start = StartHandshake::from_parts(hello, stream);
        // Mahoro owns the upstream dial, replay and rate limit.
        start.fallback_buf = Some(Vec::new());
        let handshake = start.into_stream(self.0.clone());
        let fallback = !handshake.is_jls();
        let stream = match handshake.into_fallible().await {
            Ok(stream) => stream,
            Err((_, stream)) if fallback => return Ok(Accepted::Fallback { stream, prefix }),
            Err((error, _)) => return Err(error),
        };
        let user = stream
            .get_ref()
            .1
            .jls_chosen_user()
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "JLS authentication failed")
            })?
            .user_iv
            .clone();
        Ok(Accepted::Authenticated {
            stream: Box::new(stream),
            user,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn jls_client_rejects_a_trusted_ordinary_tls_peer() {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let certificate = identity.cert.der().clone();
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let provider = Arc::new(rustls_jls::crypto::ring::default_provider());
        let mut server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate],
                PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()).into(),
            )
            .unwrap();
        server.send_tls13_tickets = 0;
        let mut client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.jls_config = JlsClientConfig::new("fixture-password", "fixture-user");
        let client = JlsClient {
            connector: TlsConnector::from(Arc::new(client)),
            server_name: ServerName::try_from("localhost").unwrap(),
        };
        let server = tokio_rustls_jls::TlsAcceptor::from(Arc::new(server));
        let (local, peer) = tokio::io::duplex(4096);
        let (result, incoming) = tokio::join!(client.connect(local), server.accept(peer));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(incoming.is_ok(), "{incoming:?}");
    }
}
