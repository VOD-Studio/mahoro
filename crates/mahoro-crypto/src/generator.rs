//! Cryptographic key, password, and UUID generators (`generate` CLI subcommand).
//!
//! Ported from `reference/mihomo/component/generator/` (`cmd.go`, `ss.go`, `x25519.go`).

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_RAW_URL};
use curve25519_dalek::{edwards::EdwardsPoint, scalar::Scalar};
use ml_kem::{DecapsulationKey, KeyExport, MlKem768};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

/// X25519 key size in bytes.
pub const X25519_KEY_SIZE: usize = 32;

/// Outcome of dispatching a `generate` CLI subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerateDispatch {
    /// Handled natively in Rust.
    Handled,
    /// The requested generator is handled by another build of the kernel.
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

fn key_material<const N: usize>(input: &str, label: &str) -> Result<[u8; N], GeneratorError> {
    if input.is_empty() {
        let mut random = [0; N];
        getrandom::fill(&mut random).map_err(|error| GeneratorError::Rng(error.to_string()))?;
        return Ok(random);
    }
    let input = input.replace(['\r', '\n'], "");
    BASE64_RAW_URL
        .decode(input)
        .ok()
        .and_then(|data| data.try_into().ok())
        .ok_or_else(|| GeneratorError::InvalidArg(format!("invalid length of {label}")))
}

fn print_vless_keys(secret: &[u8], public: &[u8], secret_label: &str, public_label: &str) {
    let secret = BASE64_RAW_URL.encode(secret);
    let public_key = BASE64_RAW_URL.encode(public);
    let hash = BASE64_RAW_URL.encode(blake3::hash(public).as_bytes());
    println!("{secret_label}: {secret}");
    println!("{public_label}: {public_key}");
    println!("Hash32: {hash}");
    println!("-----------------------");
    println!("      Lazy-Config      ");
    println!("-----------------------");
    println!("[Server] decryption: \"mlkem768x25519plus.native.600s.{secret}\"");
    println!("[Client] encryption: \"mlkem768x25519plus.native.0rtt.{public_key}\"");
}

fn append_vector(target: &mut Vec<u8>, data: &[u8]) {
    target.extend_from_slice(&(data.len() as u16).to_be_bytes());
    target.extend_from_slice(data);
}

fn gen_ech_config(name: &str) -> Result<(String, String), GeneratorError> {
    let len = u8::try_from(name.len())
        .map_err(|_| GeneratorError::InvalidArg("ECH public name exceeds 255 bytes".to_owned()))?;
    let secret = key_material::<32>("", "ECH private key")?;
    let public = PublicKey::from(&StaticSecret::from(secret)).to_bytes();
    let mut contents = vec![0, 0, 0x20];
    append_vector(&mut contents, &public);
    append_vector(&mut contents, &[0, 1, 0, 1, 0, 1, 0, 2, 0, 1, 0, 3]);
    contents.extend_from_slice(&[0, len]);
    contents.extend_from_slice(name.as_bytes());
    contents.extend_from_slice(&[0, 0]);

    let mut config = vec![0xfe, 0x0d];
    append_vector(&mut config, &contents);
    let mut list = Vec::new();
    append_vector(&mut list, &config);

    let mut keys = Vec::new();
    append_vector(&mut keys, &secret);
    append_vector(&mut keys, &config);
    let mut pem = String::from("-----BEGIN ECH KEYS-----\n");
    let encoded = BASE64_STD.encode(keys);
    for offset in (0..encoded.len()).step_by(64) {
        pem.push_str(&encoded[offset..(offset + 64).min(encoded.len())]);
        pem.push('\n');
    }
    pem.push_str("-----END ECH KEYS-----\n");
    Ok((BASE64_STD.encode(list), pem))
}

fn gen_sudoku_keypair() -> Result<([u8; 64], [u8; 32]), GeneratorError> {
    let secret = Scalar::from_bytes_mod_order_wide(&key_material::<64>("", "Sudoku private key")?);
    let left = Scalar::from_bytes_mod_order_wide(&key_material::<64>("", "Sudoku split key")?);
    let right = secret - left;
    let mut private = [0; 64];
    private[..32].copy_from_slice(&left.to_bytes());
    private[32..].copy_from_slice(&right.to_bytes());
    let public = EdwardsPoint::mul_base(&secret).compress().to_bytes();
    Ok((private, public))
}

/// Generates an X25519 keypair encoded with unpadded URL-safe Base64 for Sudoku v2.
pub fn gen_sudoku_v2_keypair() -> Result<(String, String), GeneratorError> {
    let mut raw = [0u8; X25519_KEY_SIZE];
    getrandom::fill(&mut raw).map_err(|e| GeneratorError::Rng(e.to_string()))?;
    let public = PublicKey::from(&StaticSecret::from(raw));
    Ok((
        BASE64_RAW_URL.encode(raw),
        BASE64_RAW_URL.encode(public.to_bytes()),
    ))
}

/// Derives a Sudoku v2 server-side user credential (`base64url(uid || public_key)`)
/// from the user's encoded private key.
pub fn sudoku_v2_credential(private_key: &str) -> Result<String, GeneratorError> {
    let raw: [u8; X25519_KEY_SIZE] = BASE64_RAW_URL
        .decode(private_key)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| GeneratorError::InvalidArg("session: malformed key".to_owned()))?;
    let uid = Sha256::digest(raw);
    let public = PublicKey::from(&StaticSecret::from(raw));
    let mut cred = [0u8; 8 + X25519_KEY_SIZE];
    cred[..8].copy_from_slice(&uid[..8]);
    cred[8..].copy_from_slice(public.as_bytes());
    Ok(BASE64_RAW_URL.encode(cred))
}

/// Generates a Sudoku v2 user `(private_key, credential)` pair.
pub fn gen_sudoku_v2_user() -> Result<(String, String), GeneratorError> {
    let (private_key, _) = gen_sudoku_v2_keypair()?;
    let credential = sudoku_v2_credential(&private_key)?;
    Ok((private_key, credential))
}

/// Executes the generate CLI subcommand.
pub fn run_cli(args: &[String]) -> Result<GenerateDispatch, GeneratorError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(GeneratorError::InvalidArg(
            "Using: generate uuid/ss-password/reality-keypair/wg-keypair/ech-keypair/vless-mlkem768/vless-x25519/sudoku-keypair/sudoku-v2-keypair/sudoku-v2-user".to_owned(),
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
        "ech-keypair" => {
            let name = args.get(1).ok_or_else(|| {
                GeneratorError::InvalidArg(
                    "Using: generate ech-keypair <plain_server_name>".to_owned(),
                )
            })?;
            let (config, key) = gen_ech_config(name)?;
            println!("Config: {config}");
            println!("Key: {key}");
            Ok(GenerateDispatch::Handled)
        }
        "vless-mlkem768" => {
            let input = args.get(1).map(String::as_str).unwrap_or_default();
            let seed = key_material::<64>(input, "ML-KEM-768 seed")?;
            let key = DecapsulationKey::<MlKem768>::from_seed(seed.into());
            print_vless_keys(&seed, &key.encapsulation_key().to_bytes(), "Seed", "Client");
            Ok(GenerateDispatch::Handled)
        }
        "vless-x25519" => {
            let input = args.get(1).map(String::as_str).unwrap_or_default();
            let mut secret = key_material::<32>(input, "X25519 private key")?;
            clamp_x25519(&mut secret);
            let public = PublicKey::from(&StaticSecret::from(secret));
            print_vless_keys(&secret, public.as_bytes(), "PrivateKey", "Password");
            Ok(GenerateDispatch::Handled)
        }
        "sudoku-keypair" => {
            let (private, public) = gen_sudoku_keypair()?;
            println!("PrivateKey: {}", hex::encode(private));
            println!("PublicKey: {}", hex::encode(public));
            Ok(GenerateDispatch::Handled)
        }
        "sudoku-v2-keypair" => {
            let (private_key, public_key) = gen_sudoku_v2_keypair()?;
            println!("PrivateKey: {private_key}");
            println!("PublicKey: {public_key}");
            println!("-----------------------");
            println!("      Lazy-Config      ");
            println!("-----------------------");
            println!("[Server] key: \"{private_key}\"");
            println!("[Client] server-key: \"{public_key}\"");
            Ok(GenerateDispatch::Handled)
        }
        "sudoku-v2-user" => {
            let (private_key, credential) = gen_sudoku_v2_user()?;
            println!("PrivateKey: {private_key}");
            println!("Credential: {credential}");
            println!("-----------------------");
            println!("      Lazy-Config      ");
            println!("-----------------------");
            println!("[Server] users: [{{key: \"{credential}\"}}]");
            println!("[Client] key: \"{private_key}\"");
            Ok(GenerateDispatch::Handled)
        }
        _ => Ok(GenerateDispatch::Handled),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        gen_reality_keypair, gen_shadowsocks_password, gen_sudoku_keypair, gen_sudoku_v2_keypair,
        gen_sudoku_v2_user, gen_uuid_v4, gen_wg_keypair, gen_x25519_keypair, sudoku_v2_credential,
    };
    use base64::Engine;
    use base64::engine::general_purpose::{
        STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_RAW_URL,
    };
    use sha2::{Digest, Sha256};
    use uuid::Uuid;
    use x25519_dalek::{PublicKey, StaticSecret};

    use crate::sudoku::canonical_key_seed;

    #[test]
    fn sudoku_split_key_recovers_public_point() {
        let (private, public) = gen_sudoku_keypair().unwrap();
        assert_eq!(
            canonical_key_seed(&hex::encode(private)),
            hex::encode(public)
        );
    }

    #[test]
    fn sudoku_v2_keypair_and_user_credential_match_x25519_and_uid() {
        let (priv_key, pub_key) = gen_sudoku_v2_keypair().unwrap();
        let raw_priv: [u8; 32] = BASE64_RAW_URL
            .decode(&priv_key)
            .unwrap()
            .try_into()
            .unwrap();
        let raw_pub: [u8; 32] = BASE64_RAW_URL.decode(&pub_key).unwrap().try_into().unwrap();
        assert_eq!(
            raw_pub,
            PublicKey::from(&StaticSecret::from(raw_priv)).to_bytes()
        );

        let (user_priv, user_cred) = gen_sudoku_v2_user().unwrap();
        assert_eq!(sudoku_v2_credential(&user_priv).unwrap(), user_cred);
        let raw_user_priv: [u8; 32] = BASE64_RAW_URL
            .decode(&user_priv)
            .unwrap()
            .try_into()
            .unwrap();
        let raw_cred = BASE64_RAW_URL.decode(&user_cred).unwrap();
        assert_eq!(raw_cred.len(), 40);
        assert_eq!(&raw_cred[..8], &Sha256::digest(raw_user_priv)[..8]);
        assert_eq!(
            &raw_cred[8..],
            PublicKey::from(&StaticSecret::from(raw_user_priv)).as_bytes()
        );
    }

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
