//! Core metadata, constants, config primitives, and shared utilities for Mahoro.

pub mod constant;
pub mod metadata;
pub mod murmur3;

/// Crate identifier for workspace verification.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");
