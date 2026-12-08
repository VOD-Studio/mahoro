//! Encrypted Client Hello (`ECHConfig` / `ECHConfigList`) wire parser.
//!
//! Ported from `reference/mihomo/component/ech/echparser/echparser.go` (RFC 9460 / draft-ietf-tls-esni-18).

use std::fmt;

/// ECH draft-13+ / RFC 9460 config version (`0xfe0d`).
pub const EXTENSION_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

/// HPKE symmetric cipher suite pair inside an [`EchConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EchCipher {
    pub kdf_id: u16,
    pub aead_id: u16,
}

/// Extension entry inside an [`EchConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchExtension {
    pub ext_type: u16,
    pub data: Vec<u8>,
}

/// Parsed single `ECHConfig` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchConfig {
    pub raw: Vec<u8>,
    pub version: u16,
    pub length: u16,
    pub config_id: u8,
    pub kem_id: u16,
    pub public_key: Vec<u8>,
    pub symmetric_cipher_suites: Vec<EchCipher>,
    pub max_name_length: u8,
    pub public_name: String,
    pub extensions: Vec<EchExtension>,
}

/// Error returned when decoding an `ECHConfig` or `ECHConfigList`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchParseError {
    pub field: &'static str,
}

impl fmt::Display for EchParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.field.is_empty() {
            f.write_str("tls: malformed ECHConfig")
        } else if self.field == "list" {
            f.write_str("tls: malformed ECHConfigList")
        } else {
            write!(f, "tls: malformed ECHConfig, invalid {} field", self.field)
        }
    }
}

impl std::error::Error for EchParseError {}

/// Parses a single `ECHConfig`. Returns `Ok(None)` if the entry has an unsupported version
/// and should be skipped per RFC 9460.
pub fn parse_ech_config(enc: &[u8]) -> Result<(Option<EchConfig>, usize), EchParseError> {
    if enc.len() < 4 {
        return Err(EchParseError { field: "version" });
    }
    let version = u16::from_be_bytes([enc[0], enc[1]]);
    let length = u16::from_be_bytes([enc[2], enc[3]]);
    let total_len = 4 + usize::from(length);
    if enc.len() < total_len {
        return Err(EchParseError { field: "length" });
    }
    let raw = enc[..total_len].to_vec();
    if version != EXTENSION_ENCRYPTED_CLIENT_HELLO {
        return Ok((None, total_len));
    }

    let mut s = &enc[4..total_len];
    let config_id = read_u8(&mut s, "config_id")?;
    let kem_id = read_u16(&mut s, "kem_id")?;
    let public_key = read_u16_vec(&mut s, "public_key")?.to_vec();

    let mut suites_slice = read_u16_vec(&mut s, "cipher_suites")?;
    let mut symmetric_cipher_suites = Vec::new();
    while !suites_slice.is_empty() {
        let kdf_id = read_u16(&mut suites_slice, "cipher_suites kdf_id")?;
        let aead_id = read_u16(&mut suites_slice, "cipher_suites aead_id")?;
        symmetric_cipher_suites.push(EchCipher { kdf_id, aead_id });
    }

    let max_name_length = read_u8(&mut s, "maximum_name_length")?;
    let public_name_bytes = read_u8_vec(&mut s, "public_name")?;
    let public_name = String::from_utf8_lossy(public_name_bytes).into_owned();

    let mut ext_slice = read_u16_vec(&mut s, "extensions")?;
    let mut extensions = Vec::new();
    while !ext_slice.is_empty() {
        let ext_type = read_u16(&mut ext_slice, "extensions type")?;
        let data = read_u16_vec(&mut ext_slice, "extensions data")?.to_vec();
        extensions.push(EchExtension { ext_type, data });
    }

    Ok((
        Some(EchConfig {
            raw,
            version,
            length,
            config_id,
            kem_id,
            public_key,
            symmetric_cipher_suites,
            max_name_length,
            public_name,
            extensions,
        }),
        total_len,
    ))
}

/// Parses a length-prefixed `ECHConfigList`, returning all supported `0xfe0d` configs in order.
pub fn parse_ech_config_list(data: &[u8]) -> Result<Vec<EchConfig>, EchParseError> {
    if data.len() < 2 {
        return Err(EchParseError { field: "list" });
    }
    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    if list_len != data.len() - 2 {
        return Err(EchParseError { field: "list" });
    }

    let mut rest = &data[2..];
    let mut configs = Vec::new();
    while !rest.is_empty() {
        let (maybe_cfg, consumed) = parse_ech_config(rest)?;
        rest = &rest[consumed..];
        if let Some(cfg) = maybe_cfg {
            configs.push(cfg);
        }
    }
    Ok(configs)
}

fn read_u8(s: &mut &[u8], field: &'static str) -> Result<u8, EchParseError> {
    if s.is_empty() {
        return Err(EchParseError { field });
    }
    let v = s[0];
    *s = &s[1..];
    Ok(v)
}

fn read_u16(s: &mut &[u8], field: &'static str) -> Result<u16, EchParseError> {
    if s.len() < 2 {
        return Err(EchParseError { field });
    }
    let v = u16::from_be_bytes([s[0], s[1]]);
    *s = &s[2..];
    Ok(v)
}

fn read_u8_vec<'a>(s: &mut &'a [u8], field: &'static str) -> Result<&'a [u8], EchParseError> {
    let len = usize::from(read_u8(s, field)?);
    if s.len() < len {
        return Err(EchParseError { field });
    }
    let out = &s[..len];
    *s = &s[len..];
    Ok(out)
}

fn read_u16_vec<'a>(s: &mut &'a [u8], field: &'static str) -> Result<&'a [u8], EchParseError> {
    let len = usize::from(read_u16(s, field)?);
    if s.len() < len {
        return Err(EchParseError { field });
    }
    let out = &s[..len];
    *s = &s[len..];
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{EXTENSION_ENCRYPTED_CLIENT_HELLO, EchCipher, parse_ech_config_list};

    #[test]
    fn parses_valid_ech_config_list_and_skips_unknown_versions() {
        // Build one valid 0xfe0d ECHConfig for cloudflare-ech.com
        let mut body = Vec::new();
        body.push(7); // config_id
        body.extend_from_slice(&0x0020u16.to_be_bytes()); // X25519 KEM
        body.extend_from_slice(&32u16.to_be_bytes());
        body.extend_from_slice(&[0x42u8; 32]); // public_key
        body.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites len (1 pair)
        body.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
        body.extend_from_slice(&0x0001u16.to_be_bytes()); // AES-128-GCM
        body.push(64); // max_name_length
        let pub_name = b"cloudflare-ech.com";
        body.push(pub_name.len() as u8);
        body.extend_from_slice(pub_name);
        body.extend_from_slice(&0u16.to_be_bytes()); // extensions len = 0

        let mut cfg1 = Vec::new();
        cfg1.extend_from_slice(&EXTENSION_ENCRYPTED_CLIENT_HELLO.to_be_bytes());
        cfg1.extend_from_slice(&(body.len() as u16).to_be_bytes());
        cfg1.extend_from_slice(&body);

        // Build one unknown version config (0xfe0c) that must be skipped
        let mut cfg_unknown = Vec::new();
        cfg_unknown.extend_from_slice(&0xfe0cu16.to_be_bytes());
        cfg_unknown.extend_from_slice(&3u16.to_be_bytes());
        cfg_unknown.extend_from_slice(&[1, 2, 3]);

        let mut list = Vec::new();
        let total = (cfg1.len() + cfg_unknown.len()) as u16;
        list.extend_from_slice(&total.to_be_bytes());
        list.extend_from_slice(&cfg_unknown);
        list.extend_from_slice(&cfg1);

        let parsed = parse_ech_config_list(&list).expect("valid ECHConfigList");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].config_id, 7);
        assert_eq!(parsed[0].kem_id, 0x0020);
        assert_eq!(parsed[0].public_key, vec![0x42u8; 32]);
        assert_eq!(
            parsed[0].symmetric_cipher_suites,
            vec![EchCipher {
                kdf_id: 1,
                aead_id: 1
            }]
        );
        assert_eq!(parsed[0].public_name, "cloudflare-ech.com");
    }
}
