//! Async TLS MITM Interception acceptor bridging [`CertIssuer`] and [`HttpEngine`] (ADR-017, ADR-018).

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use mahoro_tls::ca::default_crypto_provider;
use rustls::server::Acceptor;
use rustls::sign::SingleCertAndKey;
use rustls::{AlertDescription, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, copy_bidirectional};
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;

use crate::MitmError;
use crate::cert::{CertIdentity, CertIssuer};
use crate::http_engine::{ConnectionContext, HttpEngine};
use crate::interceptor::{Interceptor, MitmEvent};
use crate::upstream::UpstreamTarget;

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Maximum number of leading bytes needed to classify any standard HTTP/1.x request
/// method prefix (`"PROPPATCH "`).
pub const MAX_HTTP1_METHOD_PREFIX_LEN: usize = 10;

/// Standard HTTP/1.x (RFC 9110, RFC 5789, RFC 4918) request method prefixes.
const HTTP1_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
    b"PROPFIND ",
    b"PROPPATCH ",
    b"MKCOL ",
    b"COPY ",
    b"MOVE ",
    b"LOCK ",
    b"UNLOCK ",
];

/// Classification of initial plaintext TCP bytes against standard HTTP/1.x request methods.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Http1PrefixMatch {
    /// Leading bytes begin with a recognized HTTP/1.x method token followed by SP (`0x20`).
    Match,
    /// Leading bytes are a valid prefix of at least one HTTP/1.x method; more bytes are needed.
    NeedMore,
    /// Leading bytes cannot start a valid HTTP/1.x request (for example raw TLS or binary TCP).
    NotHttp1,
}

/// Classifies `prefix` against standard HTTP/1.x request method prefixes.
#[must_use]
pub fn classify_http1_prefix(prefix: &[u8]) -> Http1PrefixMatch {
    let mut need_more = false;
    for method in HTTP1_METHODS {
        if prefix.starts_with(method) {
            return Http1PrefixMatch::Match;
        }
        if method.starts_with(prefix) {
            need_more = true;
        }
    }
    if need_more {
        Http1PrefixMatch::NeedMore
    } else {
        Http1PrefixMatch::NotHttp1
    }
}

/// Configuration for [`MitmEngine`].
#[derive(Clone, Debug, Default)]
pub struct MitmEngineConfig {
    /// Whether to advertise `h2` ahead of `http/1.1` in downstream ALPN
    /// (and enable HTTP/2 negotiation upstream). Defaults to `false`.
    pub h2_enabled: bool,
}

/// Decrypted downstream TLS stream returned by [`MitmEngine::accept_tls`].
///
/// Exposed separately from [`MitmEngine::handle_tls`] so downstream callers can
/// inspect negotiated ALPN or peek initial plaintext bytes for Raw TLS Fallback (#13).
pub struct AcceptedTls<IO> {
    /// Completed server-side TLS stream.
    pub stream: TlsStream<IO>,
    /// Leaf Certificate identity presented to the client.
    pub identity: CertIdentity,
    /// ALPN protocol negotiated with the client, if any.
    pub alpn: Option<Vec<u8>>,
}

impl<IO> fmt::Debug for AcceptedTls<IO> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptedTls")
            .field("identity", &self.identity)
            .field("alpn", &self.alpn)
            .finish_non_exhaustive()
    }
}

/// Core TLS MITM Interception engine.
///
/// Inspects the client's `ClientHello` asynchronously via [`LazyConfigAcceptor`],
/// issues a Leaf Certificate for the SNI (or destination IP), completes the TLS
/// handshake, and forwards the decrypted stream to [`HttpEngine`].
pub struct MitmEngine {
    cert_issuer: Arc<dyn CertIssuer>,
    http_engine: Arc<HttpEngine>,
    interceptor: Arc<dyn Interceptor>,
    config: MitmEngineConfig,
    next_conn_id: AtomicU64,
}

impl fmt::Debug for MitmEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MitmEngine")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl MitmEngine {
    /// Creates a new [`MitmEngine`].
    #[must_use]
    pub fn new(
        cert_issuer: Arc<dyn CertIssuer>,
        http_engine: Arc<HttpEngine>,
        interceptor: Arc<dyn Interceptor>,
        config: MitmEngineConfig,
    ) -> Self {
        Self {
            cert_issuer,
            http_engine,
            interceptor,
            config,
            next_conn_id: AtomicU64::new(1),
        }
    }

    /// Allocates a fresh monotonic connection identifier.
    #[must_use]
    pub fn next_connection_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Returns the configured [`CertIssuer`].
    #[must_use]
    pub fn cert_issuer(&self) -> &Arc<dyn CertIssuer> {
        &self.cert_issuer
    }

    /// Returns the configured [`HttpEngine`].
    #[must_use]
    pub fn http_engine(&self) -> &Arc<HttpEngine> {
        &self.http_engine
    }

    /// Returns the active [`MitmEngineConfig`].
    #[must_use]
    pub fn config(&self) -> &MitmEngineConfig {
        &self.config
    }

    /// Performs the downstream TLS handshake using [`LazyConfigAcceptor`] and returns
    /// the decrypted stream along with the issued identity and negotiated ALPN.
    pub async fn accept_tls<IO>(
        &self,
        stream: IO,
        ctx: &ConnectionContext,
    ) -> Result<AcceptedTls<IO>, MitmError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let start = LazyConfigAcceptor::new(Acceptor::default(), stream)
            .await
            .map_err(|error| {
                let alert = extract_alert_description(&error);
                let message = format!("read client TLS ClientHello: {error}");
                self.interceptor.on_event(MitmEvent::HandshakeFailed {
                    connection_id: ctx.connection_id,
                    client_addr: ctx.client_addr,
                    identity: None,
                    alert,
                    error: message.clone(),
                });
                MitmError::ClientHandshake { message, alert }
            })?;

        let sni = start.client_hello().server_name().map(str::to_owned);
        let identity = CertIdentity::from_host_or_ip(sni.as_deref(), ctx.dst_ip)
            .or_else(|| CertIdentity::from_host_or_ip(Some(&ctx.target_host), None))
            .ok_or_else(|| {
                let message =
                    "cannot determine Leaf Certificate identity: missing SNI, destination IP, and target host"
                        .to_owned();
                self.interceptor.on_event(MitmEvent::HandshakeFailed {
                    connection_id: ctx.connection_id,
                    client_addr: ctx.client_addr,
                    identity: None,
                    alert: None,
                    error: message.clone(),
                });
                MitmError::ClientHandshake {
                    message,
                    alert: None,
                }
            })?;

        let certified_key = match self.cert_issuer.issue(&identity).await {
            Ok(key) => key,
            Err(error) => {
                self.interceptor.on_event(MitmEvent::HandshakeFailed {
                    connection_id: ctx.connection_id,
                    client_addr: ctx.client_addr,
                    identity: Some(identity),
                    alert: None,
                    error: error.to_string(),
                });
                return Err(error);
            }
        };

        let mut server_config = ServerConfig::builder_with_provider(default_crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|error| MitmError::Tls(format!("configure MITM server TLS: {error}")))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified_key)));
        server_config.alpn_protocols = if self.config.h2_enabled {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };

        let tls_stream = start
            .into_stream(Arc::new(server_config))
            .await
            .map_err(|error| {
                let alert = extract_alert_description(&error);
                let message = format!("client TLS handshake failed for {identity}: {error}");
                self.interceptor.on_event(MitmEvent::HandshakeFailed {
                    connection_id: ctx.connection_id,
                    client_addr: ctx.client_addr,
                    identity: Some(identity.clone()),
                    alert,
                    error: message.clone(),
                });
                MitmError::ClientHandshake { message, alert }
            })?;

        let alpn = tls_stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        self.interceptor.on_event(MitmEvent::HandshakeSucceeded {
            connection_id: ctx.connection_id,
            client_addr: ctx.client_addr,
            identity: identity.clone(),
            alpn: alpn.clone(),
        });

        Ok(AcceptedTls {
            stream: tls_stream,
            identity,
            alpn,
        })
    }

    /// Terminates downstream TLS, peeks initial decrypted plaintext bytes, and
    /// dispatches valid HTTP/1.x or HTTP/2 streams to [`HttpEngine`] while
    /// degrading non-HTTP protocols to transparent TLS-to-TLS Raw TLS Fallback.
    ///
    /// Note: this waits for enough client-sent plaintext to distinguish HTTP
    /// from non-HTTP without using a speculative timeout (avoiding spurious
    /// fallbacks on slow HTTP clients). Server-speaks-first TLS protocols (such
    /// as SMTPS or IMAPS) should be excluded with `-host` rules until a
    /// dedicated server-first peek path is added.
    pub async fn handle_tls<IO>(
        &self,
        stream: IO,
        mut ctx: ConnectionContext,
    ) -> Result<(), MitmError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if ctx.connection_id == 0 {
            ctx.connection_id = self.next_connection_id();
        }
        let mut accepted = self.accept_tls(stream, &ctx).await?;
        ctx.is_tls = true;
        if ctx.target_host.is_empty() {
            ctx.target_host = accepted.identity.as_display_string();
        }
        if let CertIdentity::Dns(ref sni) = accepted.identity
            && ctx.sni.is_none()
        {
            ctx.sni = Some(sni.clone());
        }
        let (decision, prefix) =
            peek_protocol(&mut accepted.stream, accepted.alpn.as_deref()).await?;
        match decision {
            PeekDecision::Eof => Ok(()),
            PeekDecision::Http1 => {
                let prefixed = PrefixedStream::new(prefix, accepted.stream);
                let alpn = accepted.alpn.as_deref().filter(|proto| *proto != b"h2");
                self.http_engine
                    .serve_connection_internal(prefixed, alpn, ctx, self.config.h2_enabled)
                    .await
            }
            PeekDecision::Http2 => {
                let prefixed = PrefixedStream::new(prefix, accepted.stream);
                self.http_engine
                    .serve_connection_internal(prefixed, Some(b"h2"), ctx, self.config.h2_enabled)
                    .await
            }
            PeekDecision::RawFallback => {
                self.raw_tls_fallback(accepted.stream, prefix, accepted.alpn, &ctx)
                    .await
            }
        }
    }

    async fn raw_tls_fallback<IO>(
        &self,
        mut client: TlsStream<IO>,
        prefix: Vec<u8>,
        alpn: Option<Vec<u8>>,
        ctx: &ConnectionContext,
    ) -> Result<(), MitmError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let alpn_list: Vec<String> = alpn
            .as_deref()
            .and_then(|proto| std::str::from_utf8(proto).ok())
            .map(|proto| vec![proto.to_owned()])
            .unwrap_or_default();
        let target = UpstreamTarget {
            host: ctx.target_host.clone(),
            dst_ip: ctx.dst_ip,
            port: ctx.target_port,
            is_tls: true,
            sni: ctx.sni.clone(),
            alpn: alpn_list.clone(),
        };
        let upstream_stream = self.http_engine.dialer().dial(&target).await?;
        let server_name = ctx.sni.as_deref().unwrap_or(&ctx.target_host);
        let mut upstream_tls = self
            .http_engine
            .upstream_tls()
            .connect_with_alpn(upstream_stream, server_name, &alpn_list)
            .await?;

        if !prefix.is_empty() {
            upstream_tls.write_all(&prefix).await.map_err(|error| {
                MitmError::Io(format!("write raw TLS fallback prefix: {error}"))
            })?;
            upstream_tls.flush().await.map_err(|error| {
                MitmError::Io(format!("flush raw TLS fallback prefix: {error}"))
            })?;
        }

        copy_bidirectional(&mut client, &mut upstream_tls)
            .await
            .map_err(|error| MitmError::Io(format!("raw TLS fallback copy: {error}")))?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeekDecision {
    Eof,
    Http1,
    Http2,
    RawFallback,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClassifyResult {
    Match(PeekDecision),
    NeedMore,
    Raw,
}

fn classify_prefix(prefix: &[u8], alpn: Option<&[u8]>) -> ClassifyResult {
    if alpn == Some(b"h2") {
        return if prefix.starts_with(H2_PREFACE) {
            ClassifyResult::Match(PeekDecision::Http2)
        } else if H2_PREFACE.starts_with(prefix) {
            ClassifyResult::NeedMore
        } else {
            ClassifyResult::Raw
        };
    }

    if prefix.starts_with(H2_PREFACE) {
        return ClassifyResult::Match(PeekDecision::Http2);
    }
    let mut need_more = H2_PREFACE.starts_with(prefix);

    for method in HTTP1_METHODS {
        if prefix.starts_with(method) {
            return ClassifyResult::Match(PeekDecision::Http1);
        }
        if method.starts_with(prefix) {
            need_more = true;
        }
    }

    if need_more {
        ClassifyResult::NeedMore
    } else {
        ClassifyResult::Raw
    }
}

async fn peek_protocol<IO>(
    stream: &mut IO,
    alpn: Option<&[u8]>,
) -> Result<(PeekDecision, Vec<u8>), MitmError>
where
    IO: AsyncRead + Unpin,
{
    let mut prefix = Vec::with_capacity(H2_PREFACE.len());
    let mut buf = [0u8; H2_PREFACE.len()];

    loop {
        let remaining = H2_PREFACE.len() - prefix.len();
        if remaining == 0 {
            return Ok((PeekDecision::RawFallback, prefix));
        }
        let read = stream
            .read(&mut buf[..remaining])
            .await
            .map_err(|error| MitmError::Io(format!("peek decrypted client stream: {error}")))?;
        if read == 0 {
            let decision = if prefix.is_empty() {
                PeekDecision::Eof
            } else {
                PeekDecision::RawFallback
            };
            return Ok((decision, prefix));
        }
        prefix.extend_from_slice(&buf[..read]);
        match classify_prefix(&prefix, alpn) {
            ClassifyResult::Match(decision) => return Ok((decision, prefix)),
            ClassifyResult::Raw => return Ok((PeekDecision::RawFallback, prefix)),
            ClassifyResult::NeedMore => {}
        }
    }
}

/// Extracts a `rustls::AlertDescription` from a `tokio-rustls` I/O error, if present.
#[must_use]
pub fn extract_alert_description(error: &io::Error) -> Option<AlertDescription> {
    let mut current: Option<&(dyn std::error::Error + 'static)> = error
        .get_ref()
        .map(|e| e as &(dyn std::error::Error + 'static));
    while let Some(err) = current {
        if let Some(rustls::Error::AlertReceived(desc)) = err.downcast_ref::<rustls::Error>() {
            return Some(*desc);
        }
        current = err.source();
    }
    None
}

/// Async stream wrapper that replays already-read prefix bytes ahead of `inner`.
#[derive(Debug)]
pub struct PrefixedStream<IO> {
    prefix: Vec<u8>,
    offset: usize,
    inner: IO,
}

impl<IO> PrefixedStream<IO> {
    /// Creates a stream that yields `prefix` before reading from `inner`.
    #[must_use]
    pub fn new(prefix: Vec<u8>, inner: IO) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }

    /// Consumes the wrapper and returns `(remaining_prefix, inner)`.
    #[must_use]
    pub fn into_parts(self) -> (Vec<u8>, IO) {
        (self.prefix[self.offset..].to_vec(), self.inner)
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for PrefixedStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.prefix.len() {
            let remaining = &this.prefix[this.offset..];
            let count = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..count]);
            this.offset += count;
            if this.offset == this.prefix.len() {
                this.prefix = Vec::new();
                this.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
