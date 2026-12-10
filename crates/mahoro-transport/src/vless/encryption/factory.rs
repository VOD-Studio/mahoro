use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_RAW_URL;
use ml_kem::KeyExport;
use ml_kem::ml_kem_768::DecapsulationKey;
use rand::RngExt;
use x25519_dalek::{PublicKey, StaticSecret};

use super::{
    ClientInstance, MLKEM768_CLIENT_LEN, MLKEM768_SEED_LEN, ServerInstance, X25519_PASSWORD_SIZE,
    X25519_PRIVATE_KEY_SIZE,
};

/// Obfuscation mode for NFS key exchange and TLS-like record headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XorMode {
    Native = 0,
    XorPub = 1,
    Random = 2,
}

impl XorMode {
    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "native" => Some(Self::Native),
            "xorpub" => Some(Self::XorPub),
            "random" => Some(Self::Random),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PaddingSpec {
    pub(crate) lens: Vec<[i64; 3]>,
    pub(crate) gaps: Vec<[i64; 3]>,
}

impl PaddingSpec {
    pub(crate) fn parse(padding: &str) -> Result<Self, String> {
        if padding.is_empty() {
            return Ok(Self::default());
        }
        let mut lens = Vec::new();
        let mut gaps = Vec::new();
        let mut max_len: i64 = 0;
        for (i, segment) in padding.split('.').enumerate() {
            let parts: Vec<&str> = segment.split('-').collect();
            if parts.len() < 3 || parts[0].is_empty() || parts[1].is_empty() || parts[2].is_empty()
            {
                return Err(format!("invalid padding lenth/gap parameter: {segment}"));
            }
            let y = [
                parts[0]
                    .parse::<i64>()
                    .map_err(|err| format!("strconv.Atoi: parsing {:?}: {err}", parts[0]))?,
                parts[1]
                    .parse::<i64>()
                    .map_err(|err| format!("strconv.Atoi: parsing {:?}: {err}", parts[1]))?,
                parts[2]
                    .parse::<i64>()
                    .map_err(|err| format!("strconv.Atoi: parsing {:?}: {err}", parts[2]))?,
            ];
            if i == 0 && (y[0] < 100 || y[1] < 18 + 17 || y[2] < 18 + 17) {
                return Err("first padding length must not be smaller than 35".to_owned());
            }
            if i % 2 == 0 {
                lens.push(y);
                max_len = max_len.saturating_add(y[1].max(y[2]));
            } else {
                gaps.push(y);
            }
        }
        if max_len > 18 + 65535 {
            return Err("total padding length must not be larger than 65553".to_owned());
        }
        Ok(Self { lens, gaps })
    }

    pub(crate) fn create(&self) -> (usize, Vec<usize>, Vec<Duration>) {
        const DEFAULT_LENS: [[i64; 3]; 2] = [[100, 111, 1111], [50, 0, 3333]];
        const DEFAULT_GAPS: [[i64; 3]; 1] = [[75, 0, 111]];

        let (spec_lens, spec_gaps): (&[[i64; 3]], &[[i64; 3]]) = if self.lens.is_empty() {
            (&DEFAULT_LENS, &DEFAULT_GAPS)
        } else {
            (&self.lens, &self.gaps)
        };

        let mut total = 0usize;
        let mut lens = Vec::with_capacity(spec_lens.len());
        for y in spec_lens {
            let l = if y[0] >= rand_between(0, 100) {
                rand_between(y[1], y[2]).max(0) as usize
            } else {
                0
            };
            lens.push(l);
            total += l;
        }
        let mut gaps = Vec::with_capacity(spec_gaps.len());
        for y in spec_gaps {
            let g = if y[0] >= rand_between(0, 100) {
                rand_between(y[1], y[2]).max(0) as u64
            } else {
                0
            };
            gaps.push(Duration::from_millis(g));
        }
        (total, lens, gaps)
    }
}

pub(crate) fn rand_between(mut from: i64, mut to: i64) -> i64 {
    if from == to {
        return from;
    }
    if to < from {
        std::mem::swap(&mut from, &mut to);
    }
    let span = (to - from) as u64;
    let mut rng = rand::rng();
    from + (rng.random_range(0..span) as i64)
}

/// Parses a client `encryption` configuration string (matching `encryption.NewClient`).
///
/// Returns `Ok(None)` for `""` and `"none"`.
pub fn parse_client(encryption: &str) -> Result<Option<ClientInstance>, String> {
    if matches!(encryption, "" | "none") {
        return Ok(None);
    }
    let invalid = || format!("invaild vless encryption value: {encryption}");
    let parts: Vec<&str> = encryption.split('.').collect();
    if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
        return Err(invalid());
    }
    let xor_mode = XorMode::parse(parts[1]).ok_or_else(invalid)?;
    let seconds = match parts[2] {
        "1rtt" => 0,
        "0rtt" => 1,
        _ => return Err(invalid()),
    };
    let mut nfs_pkeys_bytes = Vec::new();
    let mut paddings = Vec::new();
    for segment in &parts[3..] {
        if segment.len() < 20 {
            paddings.push(*segment);
            continue;
        }
        let decoded = BASE64_RAW_URL.decode(segment).map_err(|_| invalid())?;
        if decoded.len() != X25519_PASSWORD_SIZE && decoded.len() != MLKEM768_CLIENT_LEN {
            return Err(invalid());
        }
        nfs_pkeys_bytes.push(decoded);
    }
    let padding = paddings.join(".");
    ClientInstance::init(nfs_pkeys_bytes, xor_mode, seconds, &padding)
        .map(Some)
        .map_err(|err| format!("failed to use encryption: {err}"))
}

/// Parses a server `decryption` configuration string (matching `encryption.NewServer`).
///
/// Returns `Ok(None)` for `""` and `"none"`.
pub fn parse_server(decryption: &str) -> Result<Option<ServerInstance>, String> {
    if matches!(decryption, "" | "none") {
        return Ok(None);
    }
    let invalid = || format!("invaild vless decryption value: {decryption}");
    let parts: Vec<&str> = decryption.split('.').collect();
    if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
        return Err(invalid());
    }
    let xor_mode = XorMode::parse(parts[1]).ok_or_else(invalid)?;
    let timing = parts[2].strip_suffix('s').unwrap_or(parts[2]);
    let (seconds_from, seconds_to) = match timing.split_once('-') {
        Some((from, to)) => (
            from.parse::<i64>().map_err(|_| invalid())?,
            to.parse::<i64>().map_err(|_| invalid())?,
        ),
        None => (timing.parse::<i64>().map_err(|_| invalid())?, 0),
    };
    let mut nfs_skeys_bytes = Vec::new();
    let mut paddings = Vec::new();
    for segment in &parts[3..] {
        if segment.len() < 20 {
            paddings.push(*segment);
            continue;
        }
        let decoded = BASE64_RAW_URL.decode(segment).map_err(|_| invalid())?;
        if decoded.len() != X25519_PRIVATE_KEY_SIZE && decoded.len() != MLKEM768_SEED_LEN {
            return Err(invalid());
        }
        nfs_skeys_bytes.push(decoded);
    }
    let padding = paddings.join(".");
    ServerInstance::init(
        nfs_skeys_bytes,
        xor_mode,
        seconds_from,
        seconds_to,
        &padding,
    )
    .map(Some)
    .map_err(|err| format!("failed to use decryption: {err}"))
}

/// Generates or derives `(seed_b64, client_b64, hash32_b64)` for ML-KEM-768 (matching `GenMLKEM768`).
pub fn gen_mlkem768(seed_str: &str) -> Result<(String, String, String), String> {
    let mut seed = [0u8; MLKEM768_SEED_LEN];
    if !seed_str.is_empty() {
        let decoded = BASE64_RAW_URL.decode(seed_str).unwrap_or_default();
        if decoded.len() != MLKEM768_SEED_LEN {
            return Err(format!("invalid length of ML-KEM-768 seed: {seed_str}"));
        }
        seed.copy_from_slice(&decoded);
    } else {
        getrandom::fill(&mut seed).map_err(|err| err.to_string())?;
    }
    let key = DecapsulationKey::from_seed(seed.into());
    let client = key.encapsulation_key().to_bytes();
    let hash32 = blake3::hash(client.as_slice());
    Ok((
        BASE64_RAW_URL.encode(seed),
        BASE64_RAW_URL.encode(client.as_slice()),
        BASE64_RAW_URL.encode(hash32.as_bytes()),
    ))
}

/// Generates or derives `(private_key_b64, password_b64, hash32_b64)` for X25519 (matching `GenX25519`).
pub fn gen_x25519(private_key_str: &str) -> Result<(String, String, String), String> {
    let mut private_key = [0u8; X25519_PRIVATE_KEY_SIZE];
    if !private_key_str.is_empty() {
        let decoded = BASE64_RAW_URL.decode(private_key_str).unwrap_or_default();
        if decoded.len() != X25519_PRIVATE_KEY_SIZE {
            return Err(format!(
                "invalid length of X25519 private key: {private_key_str}"
            ));
        }
        private_key.copy_from_slice(&decoded);
    } else {
        getrandom::fill(&mut private_key).map_err(|err| err.to_string())?;
    }
    private_key[0] &= 248;
    private_key[31] &= 127;
    private_key[31] |= 64;
    let secret = StaticSecret::from(private_key);
    let password = PublicKey::from(&secret).to_bytes();
    let hash32 = blake3::hash(&password);
    Ok((
        BASE64_RAW_URL.encode(private_key),
        BASE64_RAW_URL.encode(password),
        BASE64_RAW_URL.encode(hash32.as_bytes()),
    ))
}
