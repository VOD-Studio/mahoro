//! Encrypted, authenticated per-request URL tokens for `httpht`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_RAW_URL;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use shake::{ExtendableOutput, Shake256, XofReader};
use subtle::ConstantTimeEq;

pub const KIND_PUSH: u8 = 0;
pub const KIND_PULL: u8 = 1;

const NONCE_SIZE: usize = 12;
const FIELD_SIZE: usize = 16 + 1 + 4;
const TAG_SIZE: usize = 8;
const MAX_PAD: usize = 15;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token {
    pub sid: [u8; 16],
    pub kind: u8,
    pub seq: u32,
}

/// Derives the 32-byte `httpht` key: `SHA-256("tsudoku httpht" || server_public_key)`.
pub fn derive_key(server_key: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"tsudoku httpht");
    hasher.update(server_key.as_bytes());
    hasher.finalize().into()
}

fn xor_fields(k: &[u8; 32], nonce: &[u8], buf: &mut [u8]) {
    let mut xof = Shake256::default();
    shake::Update::update(&mut xof, k);
    shake::Update::update(&mut xof, nonce);
    let mut reader = xof.finalize_xof();
    let mut ks = [0u8; FIELD_SIZE];
    reader.read(&mut ks);
    for (b, m) in buf.iter_mut().zip(ks.iter()) {
        *b ^= *m;
    }
}

fn compute_tag(k: &[u8; 32], data: &[u8]) -> [u8; TAG_SIZE] {
    let mut mac = HmacSha256::new_from_slice(k).expect("HMAC key");
    mac.update(data);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; TAG_SIZE];
    out.copy_from_slice(&full[..TAG_SIZE]);
    out
}

impl Token {
    pub fn encode(&self, k: &[u8; 32]) -> String {
        let mut pad_byte = [0u8; 1];
        let _ = getrandom::fill(&mut pad_byte);
        let pad_len = usize::from(pad_byte[0]) & MAX_PAD;

        let mut buf = vec![0u8; NONCE_SIZE + FIELD_SIZE + TAG_SIZE + pad_len];
        let _ = getrandom::fill(&mut buf[..NONCE_SIZE]);
        buf[NONCE_SIZE..NONCE_SIZE + 16].copy_from_slice(&self.sid);
        buf[NONCE_SIZE + 16] = self.kind;
        buf[NONCE_SIZE + 17..NONCE_SIZE + 21].copy_from_slice(&self.seq.to_be_bytes());

        let (nonce, rest) = buf.split_at_mut(NONCE_SIZE);
        xor_fields(k, nonce, &mut rest[..FIELD_SIZE]);

        let tag = compute_tag(k, &buf[..NONCE_SIZE + FIELD_SIZE]);
        buf[NONCE_SIZE + FIELD_SIZE..NONCE_SIZE + FIELD_SIZE + TAG_SIZE].copy_from_slice(&tag);
        if pad_len > 0 {
            let _ = getrandom::fill(&mut buf[NONCE_SIZE + FIELD_SIZE + TAG_SIZE..]);
        }
        BASE64_RAW_URL.encode(&buf)
    }

    pub fn parse(k: &[u8; 32], encoded: &str) -> Option<Self> {
        let mut buf = BASE64_RAW_URL.decode(encoded).ok()?;
        let n = NONCE_SIZE + FIELD_SIZE;
        if buf.len() < n + TAG_SIZE || buf.len() > n + TAG_SIZE + MAX_PAD {
            return None;
        }
        let expected = compute_tag(k, &buf[..n]);
        if !bool::from(expected.ct_eq(&buf[n..n + TAG_SIZE])) {
            return None;
        }
        let (nonce, rest) = buf.split_at_mut(NONCE_SIZE);
        xor_fields(k, nonce, &mut rest[..FIELD_SIZE]);
        let fields = &buf[NONCE_SIZE..n];
        let mut sid = [0u8; 16];
        sid.copy_from_slice(&fields[..16]);
        let kind = fields[16];
        if kind > KIND_PULL {
            return None;
        }
        let seq = u32::from_be_bytes([fields[17], fields[18], fields[19], fields[20]]);
        Some(Self { sid, kind, seq })
    }
}

/// Mirrors Go `path.Base` for URL paths.
pub fn path_base(path: &str) -> &str {
    if path.is_empty() {
        return ".";
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/";
    }
    match trimmed.rfind('/') {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    }
}
