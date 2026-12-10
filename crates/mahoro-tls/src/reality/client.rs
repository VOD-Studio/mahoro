//! REALITY TLS client built on shaped-rustls browser ClientHello profiles.

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey};
use ml_kem::{Decapsulate, Kem, KeyExport, MlKem768};
use rand::RngExt;
use rustls_shaped::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use rustls_shaped::client::{
    ClientHelloContext, ClientHelloCustomizer, ClientHelloPlan, FinalizesClientHello,
    StartsKeyExchange, WebPkiServerVerifier,
};
use rustls_shaped::crypto::{
    ActiveKeyExchange, CryptoProvider, SharedSecret, verify_tls12_signature, verify_tls13_signature,
};
use rustls_shaped::ffdhe_groups::FfdheGroup;
use rustls_shaped::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls_shaped::{
    CertificateError, ClientConnection, DigitallySignedStruct, Error, NamedGroup, PeerMisbehaved,
    ProtocolVersion, RootCertStore, SignatureScheme,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::client::TlsClientOptions;
use crate::fingerprint::{self, HelloEncoding};
use crate::record_tls::RecordTlsStream;
use crate::shaped_stream::ShapedStream;

use super::{
    REALITY_MAX_SHORT_ID_LEN, ShortIdError, build_client_plaintext, decode_raw_url_key,
    decode_short_id, derive_auth_key, seal_session_id, verify_cert_hmac,
};

const X25519_LEN: usize = 32;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
const INVALID_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// Parsed outbound `reality-opts` matching `adapter/outbound/reality.go`.
#[derive(Clone, PartialEq, Eq)]
pub struct RealityClientConfig {
    pub public_key: [u8; 32],
    pub short_id: [u8; REALITY_MAX_SHORT_ID_LEN],
    pub support_x25519mlkem768: bool,
}

impl fmt::Debug for RealityClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityClientConfig")
            .field("short_id", &hex::encode(self.short_id))
            .field("support_x25519mlkem768", &self.support_x25519mlkem768)
            .finish_non_exhaustive()
    }
}

impl RealityClientConfig {
    /// Parses `reality-opts` fields with exact pinned Mihomo validation and error strings.
    pub fn parse(
        public_key: &str,
        short_id: &str,
        support_x25519mlkem768: bool,
    ) -> Result<Option<Self>, String> {
        if public_key.is_empty() {
            return Ok(None);
        }
        let raw_key =
            decode_raw_url_key(public_key).map_err(|_| "invalid REALITY public key".to_owned())?;
        let public_key: [u8; 32] = raw_key
            .try_into()
            .map_err(|_| "invalid REALITY public key".to_owned())?;
        let short_id = decode_short_id(short_id).map_err(|error| match error {
            ShortIdError::TooLong => "invalid REALITY short id".to_owned(),
            ShortIdError::Hex(_) => "invalid REALITY short ID".to_owned(),
        })?;
        Ok(Some(Self {
            public_key,
            short_id,
            support_x25519mlkem768,
        }))
    }
}

/// REALITY TLS client.
#[derive(Clone, Debug)]
pub struct RealityClient {
    config: RealityClientConfig,
}

impl RealityClient {
    #[must_use]
    pub fn new(config: RealityClientConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn config(&self) -> &RealityClientConfig {
        &self.config
    }

    /// Connects a REALITY TLS client stream (`ShapedStream<IO>`).
    pub async fn connect<IO>(
        &self,
        carrier: IO,
        server_name: &str,
        client_fingerprint: Option<&str>,
        custom_trust_certificates: &[String],
    ) -> io::Result<ShapedStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (tls, auth, fingerprint, server_name_str) =
            self.prepare_connection(server_name, client_fingerprint, custom_trust_certificates)?;
        let stream = ShapedStream::connect(carrier, tls)
            .await
            .map_err(|(error, _)| error)?;
        if auth.verified.load(Ordering::Relaxed) {
            return Ok(stream);
        }
        let user_agent = fingerprint::jls_user_agent(&fingerprint);
        let alpn_h2 = stream.alpn_protocol() == Some(b"h2");
        tokio::spawn(async move {
            let _ = reality_client_fallback(stream, &server_name_str, user_agent, alpn_h2).await;
        });
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "REALITY authentication failed",
        ))
    }

    /// Connects a REALITY TLS client over a single-record-capable `RecordTlsStream<IO>`
    /// for zero-`unsafe` VLESS Vision (`xtls-rprx-vision`) direct copy.
    pub async fn connect_record_tls<IO>(
        &self,
        carrier: IO,
        server_name: &str,
        client_fingerprint: Option<&str>,
        custom_trust_certificates: &[String],
    ) -> io::Result<RecordTlsStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (tls, auth, fingerprint, server_name_str) =
            self.prepare_connection(server_name, client_fingerprint, custom_trust_certificates)?;
        let stream = RecordTlsStream::connect_shaped_connection(carrier, tls).await?;
        if auth.verified.load(Ordering::Relaxed) {
            return Ok(stream);
        }
        let user_agent = fingerprint::jls_user_agent(&fingerprint);
        let alpn_h2 = stream.alpn_protocol() == Some(b"h2");
        tokio::spawn(async move {
            let _ = reality_client_fallback(stream, &server_name_str, user_agent, alpn_h2).await;
        });
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "REALITY authentication failed",
        ))
    }

    fn prepare_connection(
        &self,
        server_name: &str,
        client_fingerprint: Option<&str>,
        custom_trust_certificates: &[String],
    ) -> io::Result<(ClientConnection, Arc<RealityAuthState>, String, String)> {
        let Some(fp) = client_fingerprint.filter(|name| fingerprint::supported(name)) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "REALITY is based on uTLS, please set a client-fingerprint",
            ));
        };
        let options = TlsClientOptions {
            client_fingerprint: Some(fp.to_owned()),
            skip_cert_verify: true,
            ..TlsClientOptions::default()
        };
        let mut config = fingerprint::client_config(
            &options,
            false,
            HelloEncoding::Reality {
                support_x25519mlkem768: self.config.support_x25519mlkem768,
            },
        )
        .map_err(io::Error::other)?;
        let provider = config.crypto_provider().clone();
        let roots = RootCertStore {
            roots: crate::jls::client_trust_roots(custom_trust_certificates).roots,
        };
        let fallback = if roots.roots.is_empty() {
            None
        } else {
            Some(
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .build()
                    .map_err(io::Error::other)?,
            )
        };
        let auth = Arc::new(RealityAuthState {
            server_public_key: self.config.public_key,
            short_id: self.config.short_id,
            reuse_hybrid_x25519: fingerprint::reuses_hybrid_x25519(fp),
            inner: Mutex::new(RealityAuthInner::default()),
            verified: AtomicBool::new(false),
        });
        let preset = config
            .client_hello_customizer
            .take()
            .ok_or_else(|| io::Error::other("REALITY browser profile customizer missing"))?;
        config.client_hello_customizer = Some(Arc::new(RealityHelloCustomizer {
            preset,
            auth: auth.clone(),
        }));
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(RealityVerifier {
                auth: auth.clone(),
                fallback,
                provider,
            }));
        let parsed_name = ServerName::try_from(server_name.to_owned()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid REALITY server name")
        })?;
        let tls = ClientConnection::new(Arc::new(config), parsed_name).map_err(io::Error::other)?;
        Ok((tls, auth, fp.to_owned(), server_name.to_owned()))
    }
}

#[derive(Default)]
struct RealityAuthInner {
    ecdhe_shared: Option<Zeroizing<[u8; 32]>>,
    mlkem_ecdhe_shared: Option<Zeroizing<[u8; 32]>>,
    auth_key: Option<Zeroizing<[u8; 32]>>,
}

struct RealityAuthState {
    server_public_key: [u8; 32],
    short_id: [u8; REALITY_MAX_SHORT_ID_LEN],
    reuse_hybrid_x25519: bool,
    inner: Mutex<RealityAuthInner>,
    verified: AtomicBool,
}

impl fmt::Debug for RealityAuthState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RealityAuthState")
    }
}

impl RealityAuthState {
    fn record_x25519_shared(
        &self,
        secret: &X25519StaticSecret,
        is_hybrid: bool,
    ) -> Result<(), Error> {
        let shared = secret.diffie_hellman(&X25519PublicKey::from(self.server_public_key));
        if !shared.was_contributory() {
            return Err(Error::General("invalid REALITY public key".into()));
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let bytes = Zeroizing::new(*shared.as_bytes());
        if is_hybrid {
            if self.reuse_hybrid_x25519 {
                guard.ecdhe_shared = Some(bytes.clone());
            }
            guard.mlkem_ecdhe_shared = Some(bytes);
        } else {
            guard.ecdhe_shared = Some(bytes);
        }
        Ok(())
    }
}

#[derive(Debug)]
struct RealityHelloCustomizer {
    preset: Arc<dyn ClientHelloCustomizer>,
    auth: Arc<RealityAuthState>,
}

impl ClientHelloCustomizer for RealityHelloCustomizer {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        if !context
            .versions
            .iter()
            .any(|version| version.version == ProtocolVersion::TLSv1_3)
        {
            return Err(Error::General("nil keyShareKeys".into()));
        }
        let plan = self
            .preset
            .build_client_hello_plan(context)?
            .unwrap_or_default();
        Ok(Some(
            plan.with_key_exchange_starter(self.auth.clone())
                .with_finalizer(self.auth.clone()),
        ))
    }
}

impl StartsKeyExchange for RealityAuthState {
    fn start_key_exchange(
        &self,
        group: NamedGroup,
    ) -> Result<Option<Box<dyn ActiveKeyExchange>>, Error> {
        match group {
            NamedGroup::X25519 => {
                let mut raw = Zeroizing::new([0u8; 32]);
                getrandom::fill(raw.as_mut()).map_err(|_| Error::FailedToGetRandomBytes)?;
                let secret = X25519StaticSecret::from(*raw);
                let pub_key = X25519PublicKey::from(&secret).to_bytes();
                self.record_x25519_shared(&secret, false)?;
                Ok(Some(Box::new(RealityX25519Exchange { secret, pub_key })))
            }
            NamedGroup::X25519MLKEM768 => {
                let mut raw = Zeroizing::new([0u8; 32]);
                getrandom::fill(raw.as_mut()).map_err(|_| Error::FailedToGetRandomBytes)?;
                let secret = X25519StaticSecret::from(*raw);
                let x25519_pub = X25519PublicKey::from(&secret).to_bytes();
                self.record_x25519_shared(&secret, true)?;
                let (ml_kem, encap_key) = MlKem768::generate_keypair();
                let mut share = Vec::with_capacity(1184 + X25519_LEN);
                share.extend_from_slice(encap_key.to_bytes().as_slice());
                share.extend_from_slice(&x25519_pub);
                Ok(Some(Box::new(RealityHybridExchange {
                    ml_kem,
                    secret,
                    share,
                    reuse_x25519: self.reuse_hybrid_x25519,
                })))
            }
            _ => Ok(None),
        }
    }
}

struct RealityX25519Exchange {
    secret: X25519StaticSecret,
    pub_key: [u8; 32],
}

impl ActiveKeyExchange for RealityX25519Exchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let peer: [u8; 32] = peer_pub_key.try_into().map_err(|_| INVALID_SHARE)?;
        let shared = self.secret.diffie_hellman(&X25519PublicKey::from(peer));
        if !shared.was_contributory() {
            return Err(INVALID_SHARE);
        }
        Ok(SharedSecret::from(shared.as_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }
}

struct RealityHybridExchange {
    ml_kem: DecapsulationKey,
    secret: X25519StaticSecret,
    share: Vec<u8>,
    reuse_x25519: bool,
}

impl ActiveKeyExchange for RealityHybridExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let peer: &[u8; MLKEM768_CIPHERTEXT_LEN + X25519_LEN] =
            peer_pub_key.try_into().map_err(|_| INVALID_SHARE)?;
        let (ciphertext_bytes, x25519_bytes) = peer.split_at(MLKEM768_CIPHERTEXT_LEN);
        let ciphertext: &Ciphertext = ciphertext_bytes.try_into().map_err(|_| INVALID_SHARE)?;
        let x25519_peer: [u8; 32] = x25519_bytes.try_into().map_err(|_| INVALID_SHARE)?;
        let classical = self
            .secret
            .diffie_hellman(&X25519PublicKey::from(x25519_peer));
        if !classical.was_contributory() {
            return Err(INVALID_SHARE);
        }
        let post_quantum = Zeroizing::new(self.ml_kem.decapsulate(ciphertext));
        let mut combined = Zeroizing::new(Vec::with_capacity(64));
        combined.extend_from_slice(post_quantum.as_slice());
        combined.extend_from_slice(classical.as_bytes());
        Ok(SharedSecret::from(combined.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.reuse_x25519.then(|| {
            (
                NamedGroup::X25519,
                &self.share[self.share.len() - X25519_LEN..],
            )
        })
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        let peer: [u8; 32] = peer_pub_key.try_into().map_err(|_| INVALID_SHARE)?;
        let shared = self.secret.diffie_hellman(&X25519PublicKey::from(peer));
        if !shared.was_contributory() {
            return Err(INVALID_SHARE);
        }
        Ok(SharedSecret::from(shared.as_bytes().as_slice()))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }
}

impl FinalizesClientHello for RealityAuthState {
    fn edits_random(&self) -> bool {
        false
    }

    fn finalize_client_hello(&self, bytes: &mut Vec<u8>) -> Result<(), Error> {
        if bytes.len() < 71 || bytes[0] != 0x01 || bytes[38] != 32 {
            return Err(Error::General(
                "REALITY ClientHello missing 32-byte legacy_session_id".into(),
            ));
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let shared = guard
            .ecdhe_shared
            .as_ref()
            .or(guard.mlkem_ecdhe_shared.as_ref())
            .ok_or_else(|| Error::General("nil ecdheKey".into()))?;
        let salt: [u8; 20] = bytes[6..26]
            .try_into()
            .map_err(|_| Error::General("ClientHello random truncated".into()))?;
        let nonce: [u8; 12] = bytes[26..38]
            .try_into()
            .map_err(|_| Error::General("ClientHello nonce truncated".into()))?;
        let auth_key = derive_auth_key(shared, &salt);
        let unix_secs = mahoro_common::ntp::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let plaintext = build_client_plaintext(unix_secs, self.short_id);
        bytes[39..71].fill(0);
        let session_id = seal_session_id(&auth_key, &nonce, &plaintext, bytes)
            .map_err(|msg| Error::General(msg.into()))?;
        bytes[39..71].copy_from_slice(&session_id);
        guard.auth_key = Some(auth_key);
        Ok(())
    }
}

#[derive(Debug)]
struct RealityVerifier {
    auth: Arc<RealityAuthState>,
    fallback: Option<Arc<WebPkiServerVerifier>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for RealityVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let auth_key = self
            .auth
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .auth_key
            .clone();
        if let Some(auth_key) = auth_key
            && verify_cert_hmac(&auth_key, end_entity.as_ref())
        {
            self.auth.verified.store(true, Ordering::Relaxed);
            return Ok(ServerCertVerified::assertion());
        }
        self.fallback
            .as_ref()
            .ok_or(CertificateError::UnknownIssuer)?
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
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

/// Active-probe client fallback matching `component/tls/reality.go:realityClientFallback`.
async fn reality_client_fallback<IO: AsyncRead + AsyncWrite + Unpin>(
    mut stream: IO,
    host: &str,
    user_agent: &str,
    alpn_h2: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let authority = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let padding_len = rand::rng().random_range(30..62);
    let delay_secs = rand::rng().random_range(5..15);
    let padding = "0".repeat(padding_len);
    if alpn_h2 {
        let (mut client, connection) = h2::client::handshake(stream).await?;
        let request = http::Request::builder()
            .uri(format!("https://{authority}/"))
            .header(http::header::USER_AGENT, user_agent)
            .header(http::header::COOKIE, format!("padding={padding}"))
            .body(())?;
        let (response, _) = client.send_request(request, true)?;
        tokio::select! {
            _ = connection => {},
            _ = async {
                let _ = response.await;
                tokio::time::sleep(Duration::from_secs(delay_secs)).await;
            } => {},
        }
    } else {
        let request = format!(
            "GET / HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {user_agent}\r\nCookie: padding={padding}\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        let mut response = BufReader::new(&mut stream).take(16 * 1024);
        let mut line = Vec::new();
        while response.read_until(b'\n', &mut line).await? != 0 && line != b"\r\n" {
            line.clear();
        }
        tokio::time::sleep(Duration::from_secs(delay_secs)).await;
        let _ = stream.shutdown().await;
    }
    Ok(())
}
