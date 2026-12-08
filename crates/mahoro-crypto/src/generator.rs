//! Cryptographic key, password, and UUID generators (`generate` CLI subcommand).
//!
//! Ported from `reference/mihomo/component/generator/` (`cmd.go`, `ss.go`, `x25519.go`).

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_RAW_URL};
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

/// X25519 key size in bytes.
pub const X25519_KEY_SIZE: usize = 32;

/// Outcome of dispatching a `generate` CLI subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerateDispatch {
    /// Handled natively in Rust.
    Handled,
    /// Deferred to a later-wave protocol module (e.g. `ech-keypair`, `vless-*`, `sudoku-keypair`).
    Deferred,
}

/// Errors produced by [`crate::generator`].
#[derive(Debug)]
pub enum GeneratorError {
    /// Invalid argument or usage.
    InvalidArg(String),
    /// OS CSPRNG failure.
    Rng(String),
}

impl fmt::Display for GeneratorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArg(msg) | Self::Rng(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for GeneratorError {}

/// Generates a random RFC 4122 UUIDv4 string.
#[must_use]
pub fn gen_uuid_v4() -> String {
    Uuid::new_v4().to_string()
}

/// Generates a base64-encoded Shadowsocks password of `bits` bits (must be a multiple of 8).
///
/// Mirrors `component/generator.GenShadowsocksPassword` (`ss.go:9`).
pub fn gen_shadowsocks_password(bits: usize) -> Result<String, GeneratorError> {
    if bits == 0 || !bits.is_multiple_of(8) {
        return Err(GeneratorError::InvalidArg(
            "bits must be multiple of 8".to_owned(),
        ));
    }
    let mut password = vec![0u8; bits / 8];
    getrandom::fill(&mut password).map_err(|e| GeneratorError::Rng(e.to_string()))?;
    Ok(BASE64_STD.encode(&password))
}

/// Generates a clamped X25519 `(private_key, public_key)` byte pair.
///
/// Clamping follows `https://cr.yp.to/ecdh.html` (and Xray-core#1747) to avoid equivalent
/// private keys, matching `component/generator.GenX25519PrivateKey` (`x25519.go:10`).
pub fn gen_x25519_keypair() -> Result<([u8; X25519_KEY_SIZE], [u8; X25519_KEY_SIZE]), GeneratorError>
{
    let mut raw = [0u8; X25519_KEY_SIZE];
    getrandom::fill(&mut raw).map_err(|e| GeneratorError::Rng(e.to_string()))?;
    clamp_x25519(&mut raw);
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    Ok((raw, public.to_bytes()))
}

#[inline]
fn clamp_x25519(key: &mut [u8; X25519_KEY_SIZE]) {
    key[0] &= 248;
    key[31] &= 127;
    key[31] |= 64;
}

/// Generates a Reality X25519 keypair encoded with unpadded URL-safe Base64.
pub fn gen_reality_keypair() -> Result<(String, String), GeneratorError> {
    let (priv_bytes, pub_bytes) = gen_x25519_keypair()?;
    Ok((
        BASE64_RAW_URL.encode(priv_bytes),
        BASE64_RAW_URL.encode(pub_bytes),
    ))
}

/// Generates a WireGuard X25519 keypair encoded with standard Base64.
pub fn gen_wg_keypair() -> Result<(String, String), GeneratorError> {
    let (priv_bytes, pub_bytes) = gen_x25519_keypair()?;
    Ok((BASE64_STD.encode(priv_bytes), BASE64_STD.encode(pub_bytes)))
}

/// Executes the `generate` CLI subcommand.
///
/// Returns [`GenerateDispatch::Deferred`] for subcommands that depend on later-wave protocol
/// modules (`ech-keypair`, `vless-mlkem768`, `vless-x25519`, `sudoku-keypair`).
pub fn run_cli(args: &[String]) -> Result<GenerateDispatch, GeneratorError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(GeneratorError::InvalidArg(
            "Using: generate uuid/ss-password/reality-keypair/wg-keypair/ech-keypair/vless-mlkem768/vless-x25519/sudoku-keypair".to_owned(),
        ));
    };

    match sub {
        "uuid" => {
            println!("{}", gen_uuid_v4());
            Ok(GenerateDispatch::Handled)
        }
        "ss-password" => {
            if args.len() != 2 {
                return Err(GeneratorError::InvalidArg(
                    "Using: generate ss-password <128|256|512>".to_owned(),
                ));
            }
            let bits: usize = args[1].parse().map_err(|_| {
                GeneratorError::InvalidArg("Using: generate ss-password <128|256|512>".to_owned())
            })?;
            if !matches!(bits, 128 | 256 | 512) {
                return Err(GeneratorError::InvalidArg(
                    "Using: generate ss-password <128|256|512>".to_owned(),
                ));
            }
            let password = gen_shadowsocks_password(bits)?;
            println!("{password}");
            Ok(GenerateDispatch::Handled)
        }
        "reality-keypair" => {
            let (private_key, public_key) = gen_reality_keypair()?;
            println!("PrivateKey: {private_key}");
            println!("PublicKey: {public_key}");
            Ok(GenerateDispatch::Handled)
        }
        "wg-keypair" => {
            let (private_key, public_key) = gen_wg_keypair()?;
            println!("PrivateKey: {private_key}");
            println!("PublicKey: {public_key}");
            Ok(GenerateDispatch::Handled)
        }
        "ech-keypair" | "vless-mlkem768" | "vless-x25519" | "sudoku-keypair" => {
            Ok(GenerateDispatch::Deferred)
        }
        _ => Ok(GenerateDispatch::Handled),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        gen_reality_keypair, gen_shadowsocks_password, gen_uuid_v4, gen_wg_keypair,
        gen_x25519_keypair,
    };
    use base64::Engine;
    use base64::engine::general_purpose::{
        STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_RAW_URL,
    };
    use uuid::Uuid;

    #[test]
    fn uuid_v4_is_valid() {
        let s = gen_uuid_v4();
        let parsed = Uuid::parse_str(&s).unwrap();
        assert_eq!(parsed.get_version_num(), 4);
    }

    #[test]
    fn ss_password_lengths_and_validation() {
        for (bits, expected_bytes) in [(128, 16), (256, 32), (512, 64)] {
            let pw = gen_shadowsocks_password(bits).unwrap();
            let decoded = BASE64_STD.decode(&pw).unwrap();
            assert_eq!(decoded.len(), expected_bytes);
        }
        assert!(gen_shadowsocks_password(7).is_err());
        assert!(gen_shadowsocks_password(0).is_err());
    }

    #[test]
    fn x25519_clamping_and_encodings() {
        let (priv_bytes, pub_bytes) = gen_x25519_keypair().unwrap();
        assert_eq!(priv_bytes[0] & 7, 0);
        assert_eq!(priv_bytes[31] & 128, 0);
        assert_eq!(priv_bytes[31] & 64, 64);
        assert_ne!(pub_bytes, [0u8; 32]);

        let (r_priv, r_pub) = gen_reality_keypair().unwrap();
        assert_eq!(BASE64_RAW_URL.decode(r_priv).unwrap().len(), 32);
        assert_eq!(BASE64_RAW_URL.decode(r_pub).unwrap().len(), 32);

        let (w_priv, w_pub) = gen_wg_keypair().unwrap();
        assert_eq!(BASE64_STD.decode(w_priv).unwrap().len(), 32);
        assert_eq!(BASE64_STD.decode(w_pub).unwrap().len(), 32);
    }
}
