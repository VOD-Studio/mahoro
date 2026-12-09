//! Cipher selection for Mihomo's embedded Shadowsocks implementation.

use std::fmt;

use mahoro_crypto::shadowsocks::{Family, cipher_by_name, evp_bytes_to_key_md5};

use super::SsCipherKind;
use super::shadowstream::LegacyCipher;

pub enum EmbeddedCipher {
    Plain,
    Aead(SsCipherKind, Vec<u8>),
    Legacy(LegacyCipher),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmbeddedCipherError {
    Unsupported,
    KeySize(usize),
}

impl fmt::Display for EmbeddedCipherError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => formatter.write_str("cipher not supported"),
            Self::KeySize(needed) => write!(formatter, "key size error: need {needed} bytes"),
        }
    }
}

impl std::error::Error for EmbeddedCipherError {}

impl EmbeddedCipher {
    pub fn supports(name: &str) -> bool {
        cipher_by_name(name).is_some()
    }

    /// Selects a cipher, deriving its key from the password when the supplied key is empty.
    pub fn pick(name: &str, key: &[u8], password: &[u8]) -> Result<Self, EmbeddedCipherError> {
        let spec = cipher_by_name(name).ok_or(EmbeddedCipherError::Unsupported)?;
        let key = || match key.len() {
            0 => Ok(evp_bytes_to_key_md5(password, spec.key_len)),
            length if length == spec.key_len => Ok(key.to_vec()),
            _ => Err(EmbeddedCipherError::KeySize(spec.key_len)),
        };
        match spec.family {
            Family::Plain => Ok(Self::Plain),
            Family::Aead => {
                let cipher = SsCipherKind::from_embedded_name(spec.name)
                    .ok_or(EmbeddedCipherError::Unsupported)?;
                Ok(Self::Aead(cipher, key()?))
            }
            Family::Stream => LegacyCipher::with_key(spec.name, key()?)
                .map(Self::Legacy)
                .ok_or(EmbeddedCipherError::Unsupported),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_the_same_methods_and_keys_as_the_go_core() {
        const VECTORS: &str =
            include_str!("../../../../rust/app-cases/fixtures/shadowsocks-core-vectors.txt");
        let mut count = 0;
        for line in VECTORS.lines() {
            let fields: Vec<_> = line.split('\t').collect();
            let name = String::from_utf8(hex::decode(fields[0]).unwrap()).unwrap();
            let supplied = hex::decode(fields[1]).unwrap();
            let password = hex::decode(fields[2]).unwrap();
            let selected = EmbeddedCipher::pick(&name, &supplied, &password);
            match selected {
                Ok(EmbeddedCipher::Plain) => assert_eq!(fields[3..], ["plain"], "{name}"),
                Ok(EmbeddedCipher::Aead(cipher, key)) => {
                    assert_eq!(fields[3], "aead", "{name}");
                    assert_eq!(hex::encode(key), fields[4], "{name}");
                    assert_eq!(
                        cipher.key_len(),
                        fields[5].parse::<usize>().unwrap(),
                        "{name}"
                    );
                }
                Ok(EmbeddedCipher::Legacy(cipher)) => {
                    assert_eq!(fields[3], "stream", "{name}");
                    assert_eq!(hex::encode(cipher.key()), fields[4], "{name}");
                    assert_eq!(
                        cipher.iv_len(),
                        fields[5].parse::<usize>().unwrap(),
                        "{name}"
                    );
                }
                Err(error) => {
                    assert_eq!(fields[3], "error", "{name}");
                    assert_eq!(error.to_string(), fields[4], "{name}");
                }
            }
            count += 1;
        }
        assert_eq!(count, 224);
    }
}
