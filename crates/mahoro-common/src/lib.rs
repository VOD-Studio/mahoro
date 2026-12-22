//! Core metadata, constants, config primitives, and shared utilities for Mahoro.

pub mod arc;
pub mod atomic;
pub mod backoff;
pub mod bandwidth;
pub mod batch;
pub mod buffer_pool;
pub mod conn_trace;
pub mod constant;
pub mod diagnostic;
pub mod go_url;
pub mod http_path;
pub mod integer_ranges;
pub mod ip_literal;
pub mod local_time;
pub mod lru;
pub mod metadata;
pub mod murmur3;
pub mod notes;
pub mod ntp;
#[cfg(feature = "embed")]
pub mod observer;
pub mod power;
pub mod regexp;
pub mod safe_path;
pub mod singledo;
pub mod structure;
pub mod trojan_ss;
pub mod yaml;

/// Crate identifier for workspace verification.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");
