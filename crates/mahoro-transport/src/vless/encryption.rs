//! VLESS Encryption (`mlkem768x25519plus`) post-quantum hybrid transport.
//!
//! Ported from `reference/mihomo/transport/vless/encryption/{factory,key,common,xor,client,server}.go`.

mod client;
mod factory;
mod kdf;
mod server;
mod stream;
#[cfg(test)]
mod tests;

pub use client::ClientInstance;
pub use factory::{XorMode, gen_mlkem768, gen_x25519, parse_client, parse_server};
pub use kdf::{
    ERR_INVALID_HEADER, MAX_NONCE, decode_header, decode_length, encode_header, encode_length,
    has_aes_gcm_hardware_support,
};
pub use server::ServerInstance;
pub use stream::EncryptionStream;

/// Length of an ML-KEM-768 decapsulation seed (`d || z`), in bytes.
pub const MLKEM768_SEED_LEN: usize = 64;
/// Length of an ML-KEM-768 encapsulation (public) key, in bytes.
pub const MLKEM768_CLIENT_LEN: usize = 1184;
/// Length of an ML-KEM-768 ciphertext, in bytes.
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
/// Length of an X25519 public key (client password), in bytes.
pub const X25519_PASSWORD_SIZE: usize = 32;
/// Length of an X25519 private key, in bytes.
pub const X25519_PRIVATE_KEY_SIZE: usize = 32;
