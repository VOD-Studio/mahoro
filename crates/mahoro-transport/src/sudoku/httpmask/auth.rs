use std::borrow::Cow;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::alphabet::URL_SAFE;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;

const WS_SIGNING_CONTEXT: &[u8] = b"ws\0GET\0/ws\0";
const KEY_CONTEXT: &[u8] = b"sudoku-httpmask-auth-v1:";
const MAX_CLOCK_SKEW: u64 = 60;
const GO_RAW_BASE64: GeneralPurpose =
    GeneralPurpose::new(&URL_SAFE, NO_PAD.with_decode_allow_trailing_bits(true));

pub(super) fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or_else(
        |error| {
            -(error.duration().as_secs() as i64) - i64::from(error.duration().subsec_nanos() != 0)
        },
        |duration| duration.as_secs() as i64,
    )
}

fn key(seed: &str) -> Option<[u8; 32]> {
    let seed = seed.trim();
    if seed.is_empty() {
        return None;
    }
    let digest = Sha256::new()
        .chain_update(KEY_CONTEXT)
        .chain_update(seed.as_bytes())
        .finalize();
    Some(digest.into())
}

fn sign(key: &[u8; 32], timestamp: &[u8; 8]) -> [u8; 16] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC supports any key length");
    mac.update(WS_SIGNING_CONTEXT);
    mac.update(timestamp);
    let digest = mac.finalize().into_bytes();
    let mut signature = [0; 16];
    signature.copy_from_slice(&digest[..16]);
    signature
}

pub(super) fn token(seed: &str, timestamp: i64) -> Option<String> {
    let key = key(seed)?;
    let timestamp = timestamp.to_be_bytes();
    let mut raw = [0; 24];
    raw[..8].copy_from_slice(&timestamp);
    raw[8..].copy_from_slice(&sign(&key, &timestamp));
    Some(URL_SAFE_NO_PAD.encode(raw))
}

pub(super) fn verify(seed: &str, value: &str, now: i64) -> bool {
    let Some(key) = key(seed) else {
        return true;
    };
    let value = value.trim();
    let value = match value.get(..7) {
        Some(prefix) if prefix.eq_ignore_ascii_case("Bearer ") => value[7..].trim(),
        _ => value,
    };
    let Ok(raw) = decode_base64(value) else {
        return false;
    };
    let Ok(raw): Result<[u8; 24], _> = raw.try_into() else {
        return false;
    };
    let mut timestamp = [0; 8];
    timestamp.copy_from_slice(&raw[..8]);
    now.abs_diff(i64::from_be_bytes(timestamp)) <= MAX_CLOCK_SKEW
        && bool::from(raw[8..].ct_eq(&sign(&key, &timestamp)))
}

pub(super) fn decode_base64(value: &str) -> io::Result<Vec<u8>> {
    let input = if value.contains(['\r', '\n']) {
        Cow::Owned(value.replace(['\r', '\n'], ""))
    } else {
        Cow::Borrowed(value)
    };
    GO_RAW_BASE64.decode(input.as_bytes()).map_err(|_| {
        let offset = value
            .bytes()
            .position(|byte| {
                !byte.is_ascii_alphanumeric() && !matches!(byte, b'-' | b'_' | b'\r' | b'\n')
            })
            .unwrap_or_else(|| value.len().saturating_sub(1));
        super::invalid_http(format!("illegal base64 data at input byte {offset}"))
    })
}
