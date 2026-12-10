//! Pure-Rust zero-`unsafe` REALITY TLS client and server compatible with pinned Mihomo/uTLS.

pub mod client;
pub mod server;
pub mod tls13;

#[cfg(test)]
mod tests;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub use self::client::{RealityClient, RealityClientConfig};
pub use self::server::{RealityLimitFallback, RealityServer, RealityServerConfig};
pub use self::tls13::RealityServerStream;

/// Maximum decoded short-id byte length (8 bytes = 16 hex chars).
pub const REALITY_MAX_SHORT_ID_LEN: usize = 8;

/// Client version bytes embedded in the REALITY session-id plaintext (`component/tls/reality.go`).
pub const REALITY_CLIENT_VER: [u8; 3] = [1, 8, 2];

const REALITY_HKDF_INFO: &[u8] = b"REALITY";
const ED25519_OID: &[u8] = &[0x2b, 0x65, 0x70];

const MINIMAL_ED25519_CERT_MID: [u8; 10] = [
    0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, // signatureAlgorithm = Ed25519
    0x03, 0x41, 0x00, // signatureValue BIT STRING (64 bytes follow)
];

/// Derives the 32-byte REALITY authentication key via `HKDF-SHA256(ikm=shared, salt=random[..20], info="REALITY")`.
pub(crate) fn derive_auth_key(
    shared_secret: &[u8; 32],
    random_salt: &[u8; 20],
) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(random_salt), shared_secret);
    let mut out = Zeroizing::new([0u8; 32]);
    let _ = hk.expand(REALITY_HKDF_INFO, out.as_mut());
    out
}

/// Builds the 16-byte plaintext sealed into the REALITY ClientHello `legacy_session_id`.
pub(crate) fn build_client_plaintext(unix_secs: u64, short_id: [u8; 8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&unix_secs.to_be_bytes());
    out[8..16].copy_from_slice(&short_id);
    out[0] = REALITY_CLIENT_VER[0];
    out[1] = REALITY_CLIENT_VER[1];
    out[2] = REALITY_CLIENT_VER[2];
    out
}

/// Seals the 16-byte REALITY plaintext into a 32-byte AES-256-GCM `legacy_session_id`.
pub(crate) fn seal_session_id(
    auth_key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8; 16],
    aad: &[u8],
) -> Result<[u8; 32], &'static str> {
    let cipher = Aes256Gcm::new(auth_key.into());
    let ciphertext = cipher
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext.as_slice(),
                aad,
            },
        )
        .map_err(|_| "REALITY AES-256-GCM seal failed")?;
    ciphertext
        .try_into()
        .map_err(|_| "REALITY sealed session_id length mismatch")
}

/// Opens a 32-byte REALITY `legacy_session_id` back into the 16-byte plaintext.
pub(crate) fn open_session_id(
    auth_key: &[u8; 32],
    nonce: &[u8; 12],
    session_id: &[u8; 32],
    aad: &[u8],
) -> Result<[u8; 16], &'static str> {
    let cipher = Aes256Gcm::new(auth_key.into());
    let plaintext = cipher
        .decrypt(
            nonce.into(),
            Payload {
                msg: session_id.as_slice(),
                aad,
            },
        )
        .map_err(|_| "REALITY AES-256-GCM authentication failed")?;
    plaintext
        .try_into()
        .map_err(|_| "REALITY decrypted session_id length mismatch")
}

/// Computes `HMAC-SHA512(auth_key, ed25519_pub)`.
pub(crate) fn compute_cert_hmac(auth_key: &[u8; 32], ed25519_pub: &[u8; 32]) -> [u8; 64] {
    let mut mac = <Hmac<Sha512> as hmac::KeyInit>::new_from_slice(auth_key)
        .expect("HMAC-SHA512 accepts any key size");
    mac.update(ed25519_pub);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 64];
    out.copy_from_slice(&tag);
    out
}

/// Builds the exact 178-byte minimal Ed25519 X.509 v3 DER certificate matching Go's `x509.CreateCertificate`.
pub(crate) fn build_minimal_ed25519_cert_bytes(
    ed25519_pub: &[u8; 32],
    signature: &[u8; 64],
) -> Vec<u8> {
    let mut der = Vec::with_capacity(178);
    der.extend_from_slice(&[
        0x30, 0x81, 0xaf, // SEQUENCE (175 bytes)
        0x30, 0x63, // TBSCertificate SEQUENCE (99 bytes)
        0xa0, 0x03, 0x02, 0x01, 0x02, // [0] version = v3
        0x02, 0x01, 0x00, // serialNumber = 0
        0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, // signature = Ed25519
        0x30, 0x00, // issuer = empty
        0x30, 0x22, // validity (34 bytes)
        0x18, 0x0f, b'0', b'0', b'0', b'1', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
        b'0', b'Z', // notBefore
        0x18, 0x0f, b'0', b'0', b'0', b'1', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
        b'0', b'Z', // notAfter
        0x30, 0x00, // subject = empty
        0x30, 0x2a, // SubjectPublicKeyInfo (42 bytes)
        0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, // algorithm = Ed25519
        0x03, 0x21, 0x00, // subjectPublicKey BIT STRING (0 unused bits + 32 bytes)
    ]);
    der.extend_from_slice(ed25519_pub);
    der.extend_from_slice(&MINIMAL_ED25519_CERT_MID);
    der.extend_from_slice(signature);
    der
}

/// Extracts `(ed25519_public_key, signature_bytes)` from a DER-encoded X.509 certificate
/// when its `SubjectPublicKeyInfo` uses the Ed25519 OID (`1.3.101.112`).
pub(crate) fn extract_ed25519_cert_key_and_sig(der: &[u8]) -> Option<([u8; 32], &[u8])> {
    let (cert_body, rest) = read_der_tlv(der, 0x30)?;
    if !rest.is_empty() {
        return None;
    }
    let (tbs, rest) = read_der_tlv(cert_body, 0x30)?;
    let (_sig_alg, rest) = read_der_tlv(rest, 0x30)?;
    let (sig_bits, rest) = read_der_tlv(rest, 0x03)?;
    if !rest.is_empty() || sig_bits.is_empty() || sig_bits[0] != 0 {
        return None;
    }
    let signature = &sig_bits[1..];

    // Walk TBSCertificate fields: optional [0] version, serialNumber, signature,
    // issuer, validity, subject, subjectPublicKeyInfo.
    let mut cursor = tbs;
    if cursor.first() == Some(&0xa0) {
        let (_, next) = read_der_tlv(cursor, 0xa0)?;
        cursor = next;
    }
    let (_, cursor) = read_der_tlv(cursor, 0x02)?; // serialNumber
    let (_, cursor) = read_der_tlv(cursor, 0x30)?; // signature
    let (_, cursor) = read_der_tlv(cursor, 0x30)?; // issuer
    let (_, cursor) = read_der_tlv(cursor, 0x30)?; // validity
    let (_, cursor) = read_der_tlv(cursor, 0x30)?; // subject
    let (spki, _) = read_der_tlv(cursor, 0x30)?; // subjectPublicKeyInfo

    let (alg_id, spki_rest) = read_der_tlv(spki, 0x30)?;
    let (oid, alg_rest) = read_der_tlv(alg_id, 0x06)?;
    if oid != ED25519_OID || !alg_rest.is_empty() {
        return None;
    }
    let (pub_bits, spki_tail) = read_der_tlv(spki_rest, 0x03)?;
    if !spki_tail.is_empty() || pub_bits.len() != 33 || pub_bits[0] != 0 {
        return None;
    }
    let pub_key: [u8; 32] = pub_bits[1..].try_into().ok()?;
    Some((pub_key, signature))
}

/// Verifies whether `der` is an Ed25519 certificate carrying a valid REALITY HMAC-SHA512 signature.
pub(crate) fn verify_cert_hmac(auth_key: &[u8; 32], der: &[u8]) -> bool {
    let Some((ed25519_pub, signature)) = extract_ed25519_cert_key_and_sig(der) else {
        return false;
    };
    if signature.len() != 64 {
        return false;
    }
    let expected = compute_cert_hmac(auth_key, &ed25519_pub);
    bool::from(expected.ct_eq(signature))
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag != expected_tag {
        return None;
    }
    let (&first_len, rest) = rest.split_first()?;
    let (len, rest) = if first_len & 0x80 == 0 {
        (usize::from(first_len), rest)
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (len_bytes, rest) = rest.split_at(count);
        let mut len = 0usize;
        for &byte in len_bytes {
            len = (len << 8) | usize::from(byte);
        }
        (len, rest)
    };
    if rest.len() < len {
        return None;
    }
    Some(rest.split_at(len))
}

/// Decodes a Base64 RawURL-encoded 32-byte X25519 key.
pub(crate) fn decode_raw_url_key(encoded: &str) -> Result<Vec<u8>, base64::DecodeError> {
    URL_SAFE_NO_PAD.decode(encoded.as_bytes())
}

/// Decodes a hex-encoded REALITY short ID (0..=8 bytes), right-padded with `0x00`.
pub(crate) fn decode_short_id(
    hex_str: &str,
) -> Result<[u8; REALITY_MAX_SHORT_ID_LEN], ShortIdError> {
    if hex_str.len() / 2 > REALITY_MAX_SHORT_ID_LEN {
        return Err(ShortIdError::TooLong);
    }
    let decoded = hex::decode(hex_str).map_err(ShortIdError::Hex)?;
    if decoded.len() > REALITY_MAX_SHORT_ID_LEN {
        return Err(ShortIdError::TooLong);
    }
    let mut out = [0u8; REALITY_MAX_SHORT_ID_LEN];
    out[..decoded.len()].copy_from_slice(&decoded);
    Ok(out)
}

#[derive(Debug)]
pub(crate) enum ShortIdError {
    TooLong,
    Hex(hex::FromHexError),
}
