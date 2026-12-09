//! JLS authentication for incoming TLS connections.

use std::io;
use std::sync::Arc;

use rustls_jls::jls::{JlsServerConfig, JlsUser};
use rustls_jls::pki_types::PrivatePkcs8KeyDer;
use rustls_jls::server::Acceptor;
use rustls_jls::{ServerConfig, version::TLS13};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio_rustls_jls::server::StartHandshake;

pub use tokio_rustls_jls::server::TlsStream;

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
        let key = rcgen::KeyPair::generate().map_err(io::Error::other)?;
        let certificate = rcgen::CertificateParams::default()
            .self_signed(&key)
            .map_err(io::Error::other)?;
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            rustls_jls::crypto::ring::default_provider(),
        ))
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
        Ok(Self(Arc::new(config)))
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
