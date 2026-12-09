//! Method names and legacy key derivation for the embedded Shadowsocks core.

use std::borrow::Cow;

use md5::{Digest, Md5};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Plain,
    Aead,
    Stream,
}

#[derive(Clone, Copy, Debug)]
pub struct CipherSpec {
    pub family: Family,
    pub name: &'static str,
    pub key_len: usize,
    alias: Option<&'static str>,
}

const DUMMY: CipherSpec = CipherSpec {
    family: Family::Plain,
    name: "DUMMY",
    key_len: 0,
    alias: None,
};

const fn aead(name: &'static str, alias: &'static str, key_len: usize) -> CipherSpec {
    CipherSpec {
        family: Family::Aead,
        name,
        key_len,
        alias: Some(alias),
    }
}

const fn stream(name: &'static str, key_len: usize) -> CipherSpec {
    CipherSpec {
        family: Family::Stream,
        name,
        key_len,
        alias: None,
    }
}

// Canonical method names in the same order as the reference's ListCipher.
const CIPHERS: &[CipherSpec] = &[
    aead("AEAD_AES_128_CCM", "AES-128-CCM", 16),
    aead("AEAD_AES_128_GCM", "AES-128-GCM", 16),
    aead("AEAD_AES_192_CCM", "AES-192-CCM", 24),
    aead("AEAD_AES_192_GCM", "AES-192-GCM", 24),
    aead("AEAD_AES_256_CCM", "AES-256-CCM", 32),
    aead("AEAD_AES_256_GCM", "AES-256-GCM", 32),
    aead("AEAD_CHACHA20_POLY1305", "CHACHA20-IETF-POLY1305", 32),
    aead("AEAD_CHACHA8_POLY1305", "CHACHA8-IETF-POLY1305", 32),
    aead("AEAD_XCHACHA20_POLY1305", "XCHACHA20-IETF-POLY1305", 32),
    aead("AEAD_XCHACHA8_POLY1305", "XCHACHA8-IETF-POLY1305", 32),
    stream("AES-128-CFB", 16),
    stream("AES-128-CTR", 16),
    stream("AES-192-CFB", 24),
    stream("AES-192-CTR", 24),
    stream("AES-256-CFB", 32),
    stream("AES-256-CTR", 32),
    stream("CHACHA20", 32),
    stream("CHACHA20-IETF", 32),
    stream("RC4-MD5", 16),
    stream("XCHACHA20", 32),
];

pub fn list_cipher() -> impl Iterator<Item = &'static str> {
    CIPHERS.iter().map(|spec| spec.name)
}

pub fn cipher_by_name(name: &str) -> Option<CipherSpec> {
    let name = if name.is_ascii() {
        Cow::Borrowed(name)
    } else {
        // These are the non-ASCII runes that Go's simple uppercasing maps to ASCII.
        Cow::Owned(name.replace('\u{0131}', "I").replace('\u{017f}', "S"))
    };
    if name.eq_ignore_ascii_case(DUMMY.name) {
        return Some(DUMMY);
    }
    CIPHERS.iter().copied().find(|spec| {
        name.eq_ignore_ascii_case(spec.name)
            || spec
                .alias
                .is_some_and(|alias| name.eq_ignore_ascii_case(alias))
    })
}

/// OpenSSL EVP_BytesToKey using MD5, as used by legacy Shadowsocks.
pub fn evp_bytes_to_key_md5(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len);
    let mut digest = Md5::new();
    while out.len() < key_len {
        if !out.is_empty() {
            digest.update(&out[out.len() - 16..]);
        }
        digest.update(password);
        let block = digest.finalize_reset();
        let remaining = key_len - out.len();
        out.extend_from_slice(&block[..remaining.min(block.len())]);
    }
    out
}
