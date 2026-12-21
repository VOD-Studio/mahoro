//! Upstream dialing seam and browser-fingerprinted upstream TLS connector (ADR-018).

use std::any::Any;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use mahoro_tls::ca::global_trust_roots;
use mahoro_tls::client::{TlsClient, TlsClientOptions};
use mahoro_tls::fingerprint::{self, ShapedStream};
use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::client::TlsStream;

use crate::{BoxFuture, MitmError};

/// Default browser ClientHello fingerprint when neither `mitm.client-fingerprint`
/// nor `global-client-fingerprint` is configured.
pub const DEFAULT_CLIENT_FINGERPRINT: &str = "chrome";

/// Sentinel fingerprint value selecting standard `rustls` without ClientHello shaping.
pub const NONE_CLIENT_FINGERPRINT: &str = "none";

/// Object-safe async byte stream trait returned by [`UpstreamDialer`].
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Type-erased async stream returned by [`UpstreamDialer`].
pub type BoxedStream = Box<dyn AsyncStream>;

/// Opaque, type-erased inbound routing context carried from accepted connections
/// into [`UpstreamDialer::dial`] so proxy rules (such as `SRC-IP-CIDR`, `IN-TYPE`,
/// `PROCESS-NAME`, and forced listener proxies) remain intact across interception.
#[derive(Clone)]
pub struct RoutingContext(Arc<dyn Any + Send + Sync>);

impl RoutingContext {
    /// Wraps `value` in a clonable opaque routing context.
    #[must_use]
    pub fn new<T: Send + Sync + 'static>(value: T) -> Self {
        Self(Arc::new(value))
    }

    /// Downcasts the stored context to `T`, if the types match.
    #[must_use]
    pub fn downcast_ref<T: Send + Sync + 'static>(&self) -> Option<&T> {
        self.0.downcast_ref::<T>()
    }
}

impl fmt::Debug for RoutingContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RoutingContext(..)")
    }
}

impl PartialEq for RoutingContext {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for RoutingContext {}

/// Destination metadata passed to [`UpstreamDialer::dial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamTarget {
    /// Destination hostname or IP literal.
    pub host: String,
    /// Optional resolved destination IP address.
    pub dst_ip: Option<IpAddr>,
    /// Destination TCP port.
    pub port: u16,
    /// Whether the HTTP Engine will wrap the returned stream in TLS.
    pub is_tls: bool,
    /// Optional SNI hostname for TLS handshakes.
    pub sni: Option<String>,
    /// ALPN protocols the HTTP Engine intends to advertise.
    pub alpn: Vec<String>,
    /// Optional caller-defined inbound routing metadata preserved across interception.
    pub routing_context: Option<RoutingContext>,
}

/// Per-request decision, made once after request hooks and before any pool lookup.
pub enum RequestRoute<'a> {
    /// No routing extension; keep the connection's ordinary upstream pool.
    Default,
    /// Use this dialer for the request, including a possible WebSocket upgrade.
    Forward {
        dialer: &'a dyn UpstreamDialer,
        /// Stable policy and chain identity within this engine. `None` requires
        /// a fresh dial (e.g. when a group can select a different member).
        pool_id: Option<std::num::NonZeroUsize>,
    },
    /// Return HTTP 403 locally.
    Reject,
    /// Close the HTTP/1 connection or reset just this HTTP/2 stream.
    Drop,
}

/// Dyn-compatible seam for dialing upstream transport connections.
///
/// Implementations in `mahoro-core` must attach an internal MITM-bypass flag so
/// upstream connections are never re-intercepted recursively (ADR-017).
pub trait UpstreamDialer: Send + Sync {
    /// Selects a route for intercepted HTTP requests only. Raw TLS fallback,
    /// replay and other internal dials never enter this hook.
    fn route_request(
        &self,
        _inbound: Option<&RoutingContext>,
        _ctx: &crate::interceptor::RequestContext,
        _request: &http::Request<()>,
    ) -> RequestRoute<'_> {
        RequestRoute::Default
    }

    /// Opens a raw stream to `target`.
    fn dial<'a>(
        &'a self,
        target: &'a UpstreamTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, MitmError>>;
}

/// Resolves the effective upstream `client-fingerprint` in priority order:
/// `mitm.client-fingerprint` -> `global-client-fingerprint` -> `"chrome"`.
///
/// Returns a trimmed, lowercase identifier.
#[must_use]
pub fn resolve_client_fingerprint(
    mitm_fingerprint: Option<&str>,
    global_fingerprint: Option<&str>,
) -> String {
    for candidate in [mitm_fingerprint, global_fingerprint] {
        if let Some(value) = candidate.map(str::trim).filter(|s| !s.is_empty()) {
            return value.to_ascii_lowercase();
        }
    }
    DEFAULT_CLIENT_FINGERPRINT.to_owned()
}

/// Validates the effective fingerprint without initializing a TLS trust store.
pub fn checked_client_fingerprint(
    mitm_fingerprint: Option<&str>,
    global_fingerprint: Option<&str>,
) -> Result<String, MitmError> {
    let resolved = resolve_client_fingerprint(mitm_fingerprint, global_fingerprint);
    if resolved != NONE_CLIENT_FINGERPRINT && !fingerprint::supported(&resolved) {
        return Err(MitmError::InvalidConfig(format!(
            "unsupported upstream TLS client-fingerprint {resolved:?}"
        )));
    }
    Ok(resolved)
}

/// Configuration for [`UpstreamTlsConnector`].
#[derive(Clone, Debug)]
pub struct UpstreamTlsConfig {
    /// Disable upstream origin X.509 certificate verification (`skip-cert-verify`).
    pub skip_cert_verify: bool,
    /// Optional `mitm.client-fingerprint` override.
    pub client_fingerprint: Option<String>,
    /// Optional `global-client-fingerprint` fallback.
    pub global_client_fingerprint: Option<String>,
    /// Default ALPN protocol list offered to upstream origins (defaults to `["http/1.1"]`).
    pub alpn: Vec<String>,
    /// Additional PEM/DER CA certificates merged on top of `mahoro_tls::ca::global_trust_roots`.
    pub custom_ca_pems: Vec<String>,
}

impl Default for UpstreamTlsConfig {
    fn default() -> Self {
        Self {
            skip_cert_verify: false,
            client_fingerprint: None,
            global_client_fingerprint: None,
            alpn: vec!["http/1.1".to_owned()],
            custom_ca_pems: Vec::new(),
        }
    }
}

impl UpstreamTlsConfig {
    /// Configures the default ALPN protocol list for HTTP/2 (`["h2", "http/1.1"]`)
    /// when `enabled` is `true`, or HTTP/1.1-only (`["http/1.1"]`) when `false`.
    #[must_use]
    pub fn with_h2(mut self, enabled: bool) -> Self {
        self.alpn = if enabled {
            vec!["h2".to_owned(), "http/1.1".to_owned()]
        } else {
            vec!["http/1.1".to_owned()]
        };
        self
    }
}

/// Connected upstream TLS stream backed by either standard `rustls` or `shaped-rustls`.
pub enum UpstreamTlsStream<IO = BoxedStream> {
    /// Standard `tokio-rustls` client stream (`client-fingerprint: none`).
    Standard(Box<TlsStream<IO>>),
    /// Browser-fingerprinted `shaped-rustls` client stream.
    Shaped(Box<ShapedStream<IO>>),
}

impl<IO: fmt::Debug> fmt::Debug for UpstreamTlsStream<IO> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Standard(_) => f.write_str("UpstreamTlsStream::Standard(..)"),
            Self::Shaped(_) => f.write_str("UpstreamTlsStream::Shaped(..)"),
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> UpstreamTlsStream<IO> {
    /// Returns the ALPN protocol negotiated with the upstream server, if any.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            Self::Standard(stream) => stream.get_ref().1.alpn_protocol(),
            Self::Shaped(stream) => stream.alpn_protocol(),
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for UpstreamTlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Standard(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
            Self::Shaped(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for UpstreamTlsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Standard(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
            Self::Shaped(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Standard(stream) => Pin::new(&mut **stream).poll_flush(cx),
            Self::Shaped(stream) => Pin::new(&mut **stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Standard(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
            Self::Shaped(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
        }
    }
}

/// Reusable upstream TLS connector supporting strict verification and ClientHello shaping.
#[derive(Clone)]
pub struct UpstreamTlsConnector {
    fingerprint: String,
    skip_cert_verify: bool,
    alpn: Vec<String>,
    roots: Arc<RootCertStore>,
}

impl fmt::Debug for UpstreamTlsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamTlsConnector")
            .field("fingerprint", &self.fingerprint)
            .field("skip_cert_verify", &self.skip_cert_verify)
            .field("alpn", &self.alpn)
            .finish_non_exhaustive()
    }
}

impl UpstreamTlsConnector {
    /// Builds a connector from [`UpstreamTlsConfig`], validating the resolved fingerprint
    /// and loading `mahoro_tls::ca::global_trust_roots` merged with any custom CA PEMs.
    pub fn new(config: UpstreamTlsConfig) -> Result<Self, MitmError> {
        let resolved = checked_client_fingerprint(
            config.client_fingerprint.as_deref(),
            config.global_client_fingerprint.as_deref(),
        )?;
        let roots = Arc::new(global_trust_roots(&config.custom_ca_pems));
        Ok(Self {
            fingerprint: resolved,
            skip_cert_verify: config.skip_cert_verify,
            alpn: config.alpn,
            roots,
        })
    }

    /// Returns the resolved, normalized client fingerprint (e.g. `"chrome"` or `"none"`).
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Returns the default ALPN protocols configured on this connector.
    #[must_use]
    pub fn alpn(&self) -> &[String] {
        &self.alpn
    }

    /// Performs an upstream TLS handshake over `stream` using the connector's default ALPN list.
    pub async fn connect<IO>(
        &self,
        stream: IO,
        server_name: &str,
    ) -> Result<UpstreamTlsStream<IO>, MitmError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.connect_with_alpn(stream, server_name, &self.alpn)
            .await
    }

    /// Performs an upstream TLS handshake over `stream` with an explicit ALPN list.
    pub async fn connect_with_alpn<IO>(
        &self,
        stream: IO,
        server_name: &str,
        alpn: &[String],
    ) -> Result<UpstreamTlsStream<IO>, MitmError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let server_name = server_name.trim();
        let sni = server_name
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .unwrap_or(server_name);

        if self.fingerprint == NONE_CLIENT_FINGERPRINT {
            let client = self.build_standard_client(alpn)?;
            let tls = client.connect(stream, sni).await.map_err(|error| {
                MitmError::Tls(format!("upstream TLS handshake failed: {error}"))
            })?;
            return Ok(UpstreamTlsStream::Standard(Box::new(tls)));
        }

        let opts = TlsClientOptions {
            server_name: Some(sni.to_owned()),
            alpn: alpn.to_vec(),
            skip_cert_verify: self.skip_cert_verify,
            client_fingerprint: Some(self.fingerprint.clone()),
            ..Default::default()
        };
        let tls = fingerprint::connect_with_roots(stream, &opts, sni, (*self.roots).clone(), true)
            .await
            .map_err(|(error, _carrier)| {
                MitmError::Tls(format!("upstream shaped TLS handshake failed: {error}"))
            })?;
        Ok(UpstreamTlsStream::Shaped(Box::new(tls)))
    }

    fn build_standard_client(&self, alpn: &[String]) -> Result<TlsClient, MitmError> {
        if self.skip_cert_verify {
            let opts = TlsClientOptions {
                alpn: alpn.to_vec(),
                skip_cert_verify: true,
                disable_embed_ca: true,
                ..Default::default()
            };
            return TlsClient::new(&opts).map_err(|error| {
                MitmError::Tls(format!("build insecure upstream TLS client: {error}"))
            });
        }
        let mut config = TlsClient::rustls_config_with_trust_roots(Arc::clone(&self.roots))
            .map_err(|error| MitmError::Tls(format!("build upstream TLS config: {error}")))?;
        config.alpn_protocols = alpn.iter().map(|proto| proto.as_bytes().to_vec()).collect();
        Ok(TlsClient::from_rustls_config(config, None))
    }
}
