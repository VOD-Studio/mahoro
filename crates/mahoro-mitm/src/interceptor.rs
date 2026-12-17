//! Narrow, streaming-by-default [`Interceptor`] seam for the HTTP Engine (ADR-017).

use std::net::{IpAddr, SocketAddr};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};

use crate::cert::CertIdentity;
use crate::{BoxFuture, MitmError};

/// Type-erased, streaming HTTP message body shared by the HTTP Engine and interceptors.
pub type BoxBody = http_body_util::combinators::BoxBody<Bytes, MitmError>;

/// Constructs an empty streaming [`BoxBody`].
#[must_use]
pub fn empty_body() -> BoxBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

/// Constructs a single-chunk [`BoxBody`] from `bytes`.
#[must_use]
pub fn full_body(bytes: impl Into<Bytes>) -> BoxBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

/// Per-request metadata passed to [`Interceptor::on_request`] and [`Interceptor::on_response`].
#[derive(Clone, Debug)]
pub struct RequestContext {
    /// Monotonic identifier of the enclosing client connection.
    pub connection_id: u64,
    /// Monotonic identifier of this request within the connection.
    pub request_id: u64,
    /// Peer address of the downstream client, when known.
    pub client_addr: Option<SocketAddr>,
    /// Target hostname or IP literal for the connection.
    pub host: String,
    /// Optional resolved destination IP address.
    pub dst_ip: Option<IpAddr>,
    /// Target TCP port.
    pub port: u16,
    /// Whether the connection arrived over TLS MITM Interception.
    pub is_tls: bool,
    /// Client SNI hostname, when present.
    pub sni: Option<String>,
}

/// Decision returned by [`Interceptor::on_request`] before any upstream dial occurs.
#[derive(Debug)]
#[non_exhaustive]
pub enum RequestAction {
    /// Forward the request upstream without buffering its body.
    Continue,
    /// Return a local HTTP response immediately without calling [`crate::upstream::UpstreamDialer`].
    ShortCircuit(http::Response<BoxBody>),
}

/// Decision returned by [`Interceptor::on_response`] after receiving upstream response headers.
#[derive(Debug)]
#[non_exhaustive]
pub enum ResponseAction {
    /// Stream the upstream response body to the client unchanged.
    Continue,
    /// Replace the upstream response with a synthetic one.
    Replace(http::Response<BoxBody>),
}

/// Lifecycle events emitted by [`crate::engine::MitmEngine`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum MitmEvent {
    /// Downstream client TLS handshake completed with the issued Leaf Certificate.
    HandshakeSucceeded {
        connection_id: u64,
        client_addr: Option<SocketAddr>,
        identity: CertIdentity,
        alpn: Option<Vec<u8>>,
    },
    /// Downstream client TLS handshake failed (for example, SSL pinning alert).
    HandshakeFailed {
        connection_id: u64,
        client_addr: Option<SocketAddr>,
        identity: Option<CertIdentity>,
        alert: Option<rustls::AlertDescription>,
        error: String,
    },
}

/// Dyn-compatible hook invoked by the HTTP Engine and MITM Engine.
///
/// All methods have non-intrusive defaults so callers only implement what they need.
pub trait Interceptor: Send + Sync {
    /// Inspects or mutates request headers prior to upstream dialing.
    ///
    /// Returning [`RequestAction::ShortCircuit`] answers the client locally with
    /// zero [`crate::upstream::UpstreamDialer`] invocations.
    fn on_request<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _req: &'a mut http::Request<()>,
    ) -> BoxFuture<'a, RequestAction> {
        Box::pin(std::future::ready(RequestAction::Continue))
    }

    /// Inspects or mutates response headers before the response body is streamed.
    fn on_response<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _resp: &'a mut http::Response<()>,
    ) -> BoxFuture<'a, ResponseAction> {
        Box::pin(std::future::ready(ResponseAction::Continue))
    }

    /// Observes connection-level lifecycle events synchronously.
    fn on_event(&self, _event: MitmEvent) {}
}

/// Default [`Interceptor`] that forwards all requests and responses untouched.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopInterceptor;

impl Interceptor for NoopInterceptor {}
