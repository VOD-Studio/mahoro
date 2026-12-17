//! Opt-in TLS MITM Interception foundation (ADR-017, ADR-018).
//!
//! Provides Root CA generation, PEM loading, atomic persistence, reload-safe storage,
//! and hostname/port matching policies.

pub mod ca;
pub mod cert;
pub mod matcher;

use std::fmt;
use std::future::Future;
use std::pin::Pin;

/// Heap-allocated, `Send` future alias used by dyn-compatible async MITM traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned by MITM configuration, certificate, or matching operations.
#[derive(Debug)]
pub enum MitmError {
    /// Invalid MITM configuration option or hostname/port pattern.
    InvalidConfig(String),
    /// Invalid, missing, or mismatched Root CA certificate or private key.
    Certificate(String),
    /// Filesystem I/O error while reading or persisting CA material.
    Io(String),
    /// Cryptographic RNG or signing error.
    Crypto(String),
}

impl fmt::Display for MitmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg)
            | Self::Certificate(msg)
            | Self::Io(msg)
            | Self::Crypto(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for MitmError {}
