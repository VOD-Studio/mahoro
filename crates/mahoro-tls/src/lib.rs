//! TLS abstraction (`rustls` default + optional `utls-boring`), custom CA & certificate
//! fingerprint pinning, and ECHConfigList parser.

pub mod ca;
pub mod client;
mod client_hello;
mod ecdsa_sha512;
pub mod fingerprint;
mod kem;
mod legacy_tls;
mod p521_kx;
mod shaped_stream;
mod tls12_cbc;
mod tls12_rc4;
mod tls12_rsa;
mod tls12_sequence;
pub use rustls_shaped as shaped;
pub mod ech;
mod ech_hpke;
pub mod jls;
pub mod masque;
#[cfg(feature = "openssl-ech")]
pub mod openssl_ech;
#[cfg(feature = "openssl-ech")]
pub mod openssl_quic;
pub mod quic;
mod raw_dns_sni;
pub mod reality;
pub mod record_tls;
pub mod server_ech;
pub mod time;

/// Compile-time feature tags exposed for `-v` and `/version`.
#[must_use]
pub fn feature_tags() -> Vec<&'static str> {
    #[cfg(feature = "utls-boring")]
    {
        vec!["with_utls_boring"]
    }
    #[cfg(not(feature = "utls-boring"))]
    {
        Vec::new()
    }
}
