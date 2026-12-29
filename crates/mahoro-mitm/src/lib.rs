//! Opt-in TLS MITM Interception foundation (ADR-017, ADR-018).
//!
//! Provides Root CA generation, PEM loading, atomic persistence, reload-safe storage,
//! and hostname/port matching policies.

pub use http;

pub mod ca;
pub mod capture;
pub mod cert;
pub mod codec;
pub mod engine;
pub mod http_engine;
pub mod interceptor;
pub mod jq;
pub mod map_local;
pub mod matcher;
pub mod pinning;
pub mod replay;
pub mod rewrite;
pub mod upstream;

use std::fmt;
use std::future::Future;
use std::pin::Pin;

/// Heap-allocated, `Send` future alias used by dyn-compatible async MITM traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned by MITM configuration, certificate, TLS, upstream, or HTTP operations.
#[derive(Debug)]
pub enum MitmError {
    /// Invalid MITM configuration option or hostname/port pattern.
    InvalidConfig(String),
    /// Invalid, missing, or mismatched Root CA certificate or private key.
    Certificate(String),
    /// Filesystem or transport I/O error.
    Io(String),
    /// Cryptographic RNG or signing error.
    Crypto(String),
    /// Downstream client TLS handshake failure, carrying any received TLS alert.
    ClientHandshake {
        message: String,
        alert: Option<rustls::AlertDescription>,
    },
    /// Upstream TLS configuration or handshake error.
    Tls(String),
    /// Upstream dialer failure.
    Upstream(String),
    /// HTTP parsing or forwarding error.
    Http(String),
}

impl fmt::Display for MitmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg)
            | Self::Certificate(msg)
            | Self::Io(msg)
            | Self::Crypto(msg)
            | Self::Tls(msg)
            | Self::Upstream(msg)
            | Self::Http(msg)
            | Self::ClientHandshake { message: msg, .. } => f.write_str(msg),
        }
    }
}

impl std::error::Error for MitmError {}
