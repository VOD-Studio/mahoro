//! OpenSSL server handshakes over Quinn's CRYPTO streams.

use std::any::Any;
use std::io;
use std::sync::{Arc, RwLock};

use openssl::error::ErrorStack;
use openssl::ssl::SslContext;
use quinn_proto_jls::crypto::rustls::QuicServerConfig;
use quinn_proto_jls::crypto::{
    ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, ServerConfig, Session,
    UnsupportedVersion,
};
use quinn_proto_jls::transport_parameters::TransportParameters;
use quinn_proto_jls::{ConnectionId, QUIC_VERSION_2, Side, TransportError, TransportErrorCode};
use rustls_jls as rustls;

#[expect(unsafe_code, reason = "OpenSSL's QUIC TLS API requires C callbacks")]
mod ffi;
mod keys;

/// Replaces the TLS context for future QUIC handshakes, including ECH and certificate rotation.
pub struct OpenSslQuicServer {
    context: RwLock<SslContext>,
    initial: Arc<QuicServerConfig>,
}

impl OpenSslQuicServer {
    pub fn new(context: SslContext) -> io::Result<Self> {
        let initial = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
        let initial = QuicServerConfig::try_from(initial).map_err(io::Error::other)?;
        ffi::Tls::new(&context, Vec::new()).map_err(io::Error::other)?;
        Ok(Self {
            context: RwLock::new(context),
            initial: Arc::new(initial),
        })
    }

    pub fn replace_context(&self, context: SslContext) {
        *self.context.write().expect("QUIC TLS context lock") = context;
    }
}

impl ServerConfig for OpenSslQuicServer {
    fn initial_keys(&self, version: u32, cid: ConnectionId) -> Result<Keys, UnsupportedVersion> {
        if !matches!(version, 1 | QUIC_VERSION_2) {
            return Err(UnsupportedVersion);
        }
        self.initial.initial_keys(version, cid)
    }

    fn retry_tag(&self, version: u32, cid: ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.initial.retry_tag(version, cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        let mut parameters = Vec::new();
        params.write(&mut parameters);
        let tls = ffi::Tls::new(
            &self.context.read().expect("QUIC TLS context lock"),
            parameters,
        );
        Box::new(OpenSslSession {
            tls,
            initial: self.initial.clone(),
            version,
            level: 0,
            ready: false,
            application: None,
        })
    }
}

/// Negotiated TLS values available on an OpenSSL-backed QUIC connection.
pub struct HandshakeData {
    pub protocol: Option<Vec<u8>>,
    pub server_name: Option<String>,
}

struct OpenSslSession {
    tls: Result<ffi::Tls, ErrorStack>,
    initial: Arc<QuicServerConfig>,
    version: u32,
    level: usize,
    ready: bool,
    application: Option<keys::Secrets>,
}

impl Session for OpenSslSession {
    fn initial_keys(&self, cid: ConnectionId, side: Side) -> Keys {
        debug_assert_eq!(side, Side::Server);
        self.initial
            .initial_keys(self.version, cid)
            .expect("validated QUIC version")
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.ready {
            return None;
        }
        let tls = self.tls.as_ref().ok()?;
        Some(Box::new(HandshakeData {
            protocol: tls.ssl.selected_alpn_protocol().map(<[u8]>::to_vec),
            server_name: tls
                .ssl
                .servername(openssl::ssl::NameType::HOST_NAME)
                .map(str::to_owned),
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        let ssl = &self.tls.as_ref().ok()?.ssl;
        let leaf = ssl.peer_certificate()?;
        let mut certificates = vec![rustls::pki_types::CertificateDer::from(leaf.to_der().ok()?)];
        if let Some(chain) = ssl.peer_cert_chain() {
            for certificate in chain {
                certificates.push(rustls::pki_types::CertificateDer::from(
                    certificate.to_der().ok()?,
                ));
            }
        }
        Some(Box::new(certificates))
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        self.tls
            .as_ref()
            .is_ok_and(|tls| !tls.ssl.is_init_finished())
    }

    fn read_handshake(&mut self, bytes: &[u8]) -> Result<bool, TransportError> {
        let tls = self.tls.as_mut().map_err(|error| {
            TransportError::new(TransportErrorCode::INTERNAL_ERROR, error.to_string())
        })?;
        if let Err(error) = tls.read(bytes) {
            let code = tls.alert().map_or(
                TransportErrorCode::PROTOCOL_VIOLATION,
                TransportErrorCode::crypto,
            );
            let mut failure = TransportError::new(code, error.to_string());
            failure.crypto = Some(Arc::new(error));
            return Err(failure);
        }
        if !self.ready && (tls.ssl.selected_alpn_protocol().is_some() || tls.ssl.is_init_finished())
        {
            self.ready = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let Some(parameters) = self.tls.as_ref().ok().and_then(ffi::Tls::parameters) else {
            return Ok(None);
        };
        TransportParameters::read(Side::Server, &mut &parameters[..])
            .map(Some)
            .map_err(Into::into)
    }

    fn write_handshake(&mut self, bytes: &mut Vec<u8>) -> Option<Keys> {
        let tls = self.tls.as_mut().ok()?;
        tls.take_output(self.level, bytes);
        if self.level == 2 {
            return None;
        }
        let next = self.level + 1;
        let secrets = tls.take_secrets(next, self.version == QUIC_VERSION_2)?;
        let keys = secrets.keys();
        self.level = next;
        if self.level == 2 {
            self.application = Some(secrets);
        }
        Some(keys)
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.application
            .as_mut()
            .map(keys::Secrets::updated_packet_keys)
    }

    fn is_valid_retry(&self, _: ConnectionId, _: &[u8], _: &[u8]) -> bool {
        false
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        let label = std::str::from_utf8(label).map_err(|_| ExportKeyingMaterialError)?;
        self.tls
            .as_ref()
            .map_err(|_| ExportKeyingMaterialError)?
            .ssl
            .export_keying_material(output, label, Some(context))
            .map_err(|_| ExportKeyingMaterialError)
    }

    fn is_jls(&self) -> Option<bool> {
        Some(false)
    }
    fn is_jls_enabled(&self) -> bool {
        false
    }
    fn jls_upstream_addr(&self) -> Option<String> {
        None
    }
    fn jls_chosen_user(&self) -> Option<String> {
        None
    }
}
