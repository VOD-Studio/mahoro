//! OpenVPN data cipher selection from local settings and the peer's push reply.

use std::borrow::Cow;
use std::io;

use crate::data_aead::Suite;
use crate::push::PushReply;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataCipher {
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    Aes128Cbc,
    Aes192Cbc,
    Aes256Cbc,
    ChaCha20Poly1305,
}

impl DataCipher {
    pub fn parse(name: &str) -> Option<Self> {
        Self::from_normalized(&normalize_name(name))
    }

    pub(crate) fn from_normalized(name: &str) -> Option<Self> {
        match name {
            "AES-128-GCM" => Some(Self::Aes128Gcm),
            "AES-192-GCM" => Some(Self::Aes192Gcm),
            "AES-256-GCM" => Some(Self::Aes256Gcm),
            "AES-128-CBC" => Some(Self::Aes128Cbc),
            "AES-192-CBC" => Some(Self::Aes192Cbc),
            "AES-256-CBC" => Some(Self::Aes256Cbc),
            "CHACHA20-POLY1305" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "AES-128-GCM",
            Self::Aes192Gcm => "AES-192-GCM",
            Self::Aes256Gcm => "AES-256-GCM",
            Self::Aes128Cbc => "AES-128-CBC",
            Self::Aes192Cbc => "AES-192-CBC",
            Self::Aes256Cbc => "AES-256-CBC",
            Self::ChaCha20Poly1305 => "CHACHA20-POLY1305",
        }
    }

    pub fn key_length(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes128Cbc => 16,
            Self::Aes192Gcm | Self::Aes192Cbc => 24,
            Self::Aes256Gcm | Self::Aes256Cbc | Self::ChaCha20Poly1305 => 32,
        }
    }

    pub fn aead_suite(self) -> Option<Suite> {
        match self {
            Self::Aes128Gcm => Some(Suite::Aes128Gcm),
            Self::Aes192Gcm => Some(Suite::Aes192Gcm),
            Self::Aes256Gcm => Some(Suite::Aes256Gcm),
            Self::ChaCha20Poly1305 => Some(Suite::ChaCha20Poly1305),
            Self::Aes128Cbc | Self::Aes192Cbc | Self::Aes256Cbc => None,
        }
    }
}

impl AsRef<str> for DataCipher {
    fn as_ref(&self) -> &str {
        self.name()
    }
}

pub(crate) fn normalize_name(name: &str) -> Cow<'_, str> {
    let name = name.trim();
    if name.is_empty() {
        return Cow::Borrowed(DataCipher::Aes128Gcm.name());
    }
    let uppercase = if name.is_ascii() {
        if name.bytes().any(|byte| byte.is_ascii_lowercase()) {
            Cow::Owned(name.to_ascii_uppercase())
        } else {
            Cow::Borrowed(name)
        }
    } else {
        Cow::Owned(name.chars().map(simple_uppercase).collect())
    };
    if uppercase == "AES-CBC" {
        Cow::Borrowed(DataCipher::Aes128Cbc.name())
    } else {
        uppercase
    }
}

fn simple_uppercase(value: char) -> char {
    // Go uses a single uppercase code point per input code point. Rust's full
    // mapping expands these Greek letters, which also have single-code-point forms.
    match value {
        // The pinned Go Unicode 17 tables leave these newer mappings unchanged.
        '\u{0277}' | '\u{027c}' | '\u{ab4b}' | '\u{ab4c}' | '\u{1df40}'..='\u{1df7f}' => value,
        '\u{1f80}'..='\u{1f87}' | '\u{1f90}'..='\u{1f97}' | '\u{1fa0}'..='\u{1fa7}' => {
            char::from_u32(u32::from(value) + 8).expect("Greek uppercase code point")
        }
        '\u{1fb3}' => '\u{1fbc}',
        '\u{1fc3}' => '\u{1fcc}',
        '\u{1ff3}' => '\u{1ffc}',
        _ => {
            let mut uppercase = value.to_uppercase();
            let first = uppercase.next().unwrap_or(value);
            if uppercase.next().is_some() {
                value
            } else {
                first
            }
        }
    }
}

pub struct CipherPolicy<'a, Name = DataCipher> {
    pub primary: DataCipher,
    pub preferred: &'a [Name],
    pub fallback: Option<Name>,
}

impl<Name: AsRef<str>> CipherPolicy<'_, Name> {
    pub fn negotiate(&self, peer: &PushReply) -> io::Result<DataCipher> {
        if peer.cipher.is_empty() && peer.data_ciphers.is_empty() {
            return Ok(self.primary);
        }
        let fallback = self
            .fallback
            .as_ref()
            .map(AsRef::as_ref)
            .filter(|name| !name.is_empty());
        if self.preferred.is_empty() {
            return self.without_preferred(peer, fallback);
        }
        let server = if peer.data_ciphers.is_empty() {
            std::slice::from_ref(&peer.cipher)
        } else {
            &peer.data_ciphers
        };
        let local: Vec<_> = self.preferred.iter().map(AsRef::as_ref).collect();
        let preferred: Vec<_> = local.iter().map(|name| normalize_name(name)).collect();
        for name in server {
            let name = normalize_name(name);
            if preferred.contains(&name) {
                return selected(&name);
            }
        }
        if let Some(name) = fallback {
            return selected(&normalize_name(name));
        }
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "negotiate data cipher: no common data cipher between client [{}] and server [{}]",
                local.join(" "),
                server.join(" "),
            ),
        ))
    }

    fn without_preferred(
        &self,
        peer: &PushReply,
        fallback: Option<&str>,
    ) -> io::Result<DataCipher> {
        if !peer.cipher.is_empty() {
            let cipher = DataCipher::parse(&peer.cipher);
            if cipher == Some(self.primary) {
                return Ok(self.primary);
            }
            if let Some(name) = fallback {
                return selected(&normalize_name(name));
            }
            return cipher.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "negotiate data cipher: server pushed unsupported cipher {:?}",
                        peer.cipher
                    ),
                )
            });
        }
        let cipher = peer
            .data_ciphers
            .iter()
            .find_map(|name| DataCipher::parse(name));
        match (cipher, fallback) {
            (None, _) => Ok(self.primary),
            (Some(cipher), None) => Ok(cipher),
            (Some(_), Some(name)) => selected(&normalize_name(name)),
        }
    }
}

fn selected(name: &str) -> io::Result<DataCipher> {
    DataCipher::from_normalized(name).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("create send cipher: unsupported openvpn cipher {name:?}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::simple_uppercase;

    #[test]
    fn simple_uppercase_matches_pinned_go_for_all_scalars() {
        let mut digest = Sha256::new();
        for value in (0..=u32::from(char::MAX)).filter_map(char::from_u32) {
            let mapped = simple_uppercase(value);
            if mapped != value {
                digest.update(u32::from(value).to_be_bytes());
                digest.update(u32::from(mapped).to_be_bytes());
            }
        }
        // Generated by tests/cipher-uppercase-reference.go using Go Unicode 17.0.0.
        assert_eq!(
            hex::encode(digest.finalize()),
            "730f222c1aeee4b9e07671338e7ed109c94b4e8d2667a4181c4e6acb9a1d1588",
        );
    }
}
