//! Credential decoding for Base64 userinfo in Shadowsocks share links.

use base64::Engine;
use base64::engine::general_purpose::GeneralPurpose;

use super::{SSR_STANDARD_PADDED, SSR_STANDARD_RAW, SSR_URL_RAW};

pub(super) fn decode(userinfo: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let encoded: Vec<_> = userinfo
        .iter()
        .copied()
        .filter(|byte| !matches!(byte, b'\r' | b'\n'))
        .collect();
    let decoded = SSR_URL_RAW
        .decode(&encoded)
        .unwrap_or_else(|_| decode_prefix(&SSR_STANDARD_PADDED, &encoded));
    let (method, password) = credentials(&decoded);
    let password = password?;
    if verify_method(method, password) {
        return Some((method.to_vec(), password.to_vec()));
    }

    // The reference tries unpadded Standard Base64 again when method verification fails.
    // Go's decoder retains complete output quanta preceding a malformed input byte.
    let decoded = decode_prefix(&SSR_STANDARD_RAW, &encoded);
    let (method, password) = credentials(&decoded);
    Some((method.to_vec(), password.unwrap_or_default().to_vec()))
}

fn credentials(decoded: &[u8]) -> (&[u8], Option<&[u8]>) {
    let mut fields = decoded.splitn(2, |byte| *byte == b':');
    (fields.next().unwrap_or_default(), fields.next())
}

fn decode_prefix(engine: &GeneralPurpose, encoded: &[u8]) -> Vec<u8> {
    if let Ok(decoded) = engine.decode(encoded) {
        return decoded;
    }
    let mut decoded = Vec::new();
    for quantum in encoded.chunks(4) {
        let mut bytes = [0u8; 3];
        let Ok(count) = engine.decode_slice(quantum, &mut bytes) else {
            break;
        };
        decoded.extend_from_slice(&bytes[..count]);
        if quantum.contains(&b'=') {
            break;
        }
    }
    decoded
}

fn verify_method(method: &[u8], password: &[u8]) -> bool {
    if matches!(method, b"none" | b"plain" | b"dummy") {
        return true;
    }
    if password.is_empty() {
        return false;
    }
    let key_size = match method {
        b"2022-blake3-aes-128-gcm" | b"2022-blake3-aes-128-ccm" => 16,
        b"2022-blake3-aes-256-gcm"
        | b"2022-blake3-aes-256-ccm"
        | b"2022-blake3-chacha20-poly1305"
        | b"2022-blake3-chacha8-poly1305" => 32,
        _ => return LEGACY_METHODS.contains(&method),
    };
    let mut keys = password.split(|byte| *byte == b':');
    if method.starts_with(b"2022-blake3-chacha") && password.contains(&b':') {
        return false;
    }
    keys.all(|key| {
        let encoded: Vec<_> = key
            .iter()
            .copied()
            .filter(|byte| !matches!(byte, b'\r' | b'\n'))
            .collect();
        SSR_STANDARD_PADDED
            .decode(encoded)
            .is_ok_and(|key| key.len() >= key_size)
    })
}

// The pinned sing-shadowsocks fetcher recognizes names case-sensitively.
const LEGACY_METHODS: &[&[u8]] = &[
    b"aes-128-ctr",
    b"aes-192-ctr",
    b"aes-256-ctr",
    b"aes-128-cfb",
    b"aes-192-cfb",
    b"aes-256-cfb",
    b"rc4-md5",
    b"chacha20-ietf",
    b"xchacha20",
    b"chacha20",
    b"aes-128-gcm",
    b"aes-192-gcm",
    b"aes-256-gcm",
    b"chacha20-ietf-poly1305",
    b"xchacha20-ietf-poly1305",
    b"chacha8-ietf-poly1305",
    b"xchacha8-ietf-poly1305",
    b"rabbit128-poly1305",
    b"aes-128-ccm",
    b"aes-192-ccm",
    b"aes-256-ccm",
    b"aes-128-gcm-siv",
    b"aes-256-gcm-siv",
    b"aegis-128l",
    b"aegis-256",
    b"aez-384",
    b"deoxys-ii-256-128",
    b"lea-128-gcm",
    b"lea-192-gcm",
    b"lea-256-gcm",
    b"ascon128",
    b"ascon128a",
];

#[cfg(test)]
mod tests {
    use super::decode;

    #[test]
    fn matches_mihomo_base64_fallbacks_and_preserves_password_bytes() {
        let cases: &[(&[u8], &[u8], &[u8])] = &[
            (b"YWVzLTEyOC1nY206YWJj/w==", b"aes-128-gcm", b"abc\xff"),
            (b"YWVzLTEyOC1nY206YWJj_w", b"aes-128-gcm", b"abc\xff"),
            (b"YWVzLTEyOC1nY206YWJj/w", b"aes-128-gcm", b"abc"),
            (b"YWVzLTEyOC1nY206YWJjZGVm!", b"aes-128-gcm", b"abcdef"),
            (b"YWVzLTEyOC1nY206YWJj/w==more", b"aes-128-gcm", b"abc\xff"),
            (b"YW\r\nVzLTEyOC1nY206c2VjdXJl", b"aes-128-gcm", b"secure"),
            (b"bm9uZTo", b"none", b""),
            (b"dW5rbm93bjphYmM", b"unknown", b"abc"),
            (b"dW5rbm93bjr_", b"unknow", b""),
        ];
        for &(encoded, method, password) in cases {
            assert_eq!(decode(encoded), Some((method.to_vec(), password.to_vec())));
        }
        assert_eq!(decode(b"bWlzc2luZw"), None);
    }
}
