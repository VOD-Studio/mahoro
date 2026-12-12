//! OpenVPN data cipher selection from local settings and the peer's push reply.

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
        match name.trim().to_ascii_uppercase().as_str() {
            "" | "AES-128-GCM" => Some(Self::Aes128Gcm),
            "AES-192-GCM" => Some(Self::Aes192Gcm),
            "AES-256-GCM" => Some(Self::Aes256Gcm),
            "AES-CBC" | "AES-128-CBC" => Some(Self::Aes128Cbc),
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

pub struct CipherPolicy<'a> {
    pub primary: DataCipher,
    pub preferred: &'a [DataCipher],
    pub fallback: Option<DataCipher>,
}

impl CipherPolicy<'_> {
    pub fn negotiate(&self, peer: &PushReply) -> io::Result<DataCipher> {
        let pushed = (!peer.cipher.is_empty()).then_some(peer.cipher.as_str());
        let mut list = peer
            .data_ciphers
            .iter()
            .filter_map(|name| DataCipher::parse(name));
        if pushed.is_none() && peer.data_ciphers.is_empty() {
            return Ok(self.primary);
        }
        if !self.preferred.is_empty() {
            let preferred = if peer.data_ciphers.is_empty() {
                pushed
                    .and_then(DataCipher::parse)
                    .filter(|cipher| self.preferred.contains(cipher))
            } else {
                list.find(|cipher| self.preferred.contains(cipher))
            };
            return preferred.or(self.fallback).ok_or_else(no_common_cipher);
        }
        if let Some(pushed) = pushed {
            let cipher = DataCipher::parse(pushed);
            if cipher == Some(self.primary) {
                return Ok(self.primary);
            }
            return self.fallback.or(cipher).ok_or_else(no_common_cipher);
        }
        Ok(list
            .next()
            .map_or(self.primary, |cipher| self.fallback.unwrap_or(cipher)))
    }
}

fn no_common_cipher() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "no common OpenVPN data cipher")
}
