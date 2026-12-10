//! Pure-Rust zero-`unsafe` RFC 8446 TLS 1.3 handshake and record stream for REALITY server.
//!
//! Designed so the REALITY server can:
//! - Mirror the destination server's chosen TLS 1.3 cipher suite, key-exchange group
//!   (`X25519` or `X25519MLKEM768`), record padding/coalescing profile, and optional
//!   post-Finished fake NST record;
//! - Present the cached minimal Ed25519 X.509 certificate with its signature overwritten
//!   by `HMAC-SHA512(authKey, ed25519_pub)` while signing `CertificateVerify` with Ed25519;
//! - Support single-record reading and independent read/write direct-copy handoff for
//!   zero-`unsafe` VLESS Vision (`xtls-rprx-vision`).

use std::io;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll, ready};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::ml_kem_768::EncapsulationKey;
use ml_kem::{Encapsulate, TryKeyInit};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256, Sha384};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use super::{build_minimal_ed25519_cert_bytes, compute_cert_hmac};

pub(crate) const GROUP_X25519: u16 = 0x001d;
pub(crate) const GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub(crate) const MLKEM768_ENCAP_KEY_LEN: usize = 1184;
pub(crate) const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
pub(crate) const RECORD_HEADER_LEN: usize = 5;
pub(crate) const MAX_TLS_PLAINTEXT: usize = 16384;
pub(crate) const MAX_TLS_RECORD_PAYLOAD: usize = 16384 + 256;

const RECORD_CHANGE_CIPHER_SPEC: u8 = 20;
const RECORD_ALERT: u8 = 21;
const RECORD_HANDSHAKE: u8 = 22;
const RECORD_APPLICATION_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;
const HS_KEY_UPDATE: u8 = 24;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_KEY_SHARE: u16 = 0x0033;

const TLS_VERSION_12: u16 = 0x0303;
const TLS_VERSION_13: u16 = 0x0304;
const AEAD_TAG_LEN: usize = 16;

const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tls13Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13Suite {
    pub(crate) fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    pub(crate) fn id(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => 0x1301,
            Self::Aes256GcmSha384 => 0x1302,
            Self::ChaCha20Poly1305Sha256 => 0x1303,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
            Self::Aes256GcmSha384 => 48,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn is_sha384(self) -> bool {
        matches!(self, Self::Aes256GcmSha384)
    }
}

#[derive(Clone)]
struct Transcript {
    suite: Tls13Suite,
    sha256: Sha256,
    sha384: Sha384,
}

impl Transcript {
    fn new(suite: Tls13Suite) -> Self {
        Self {
            suite,
            sha256: Sha256::new(),
            sha384: Sha384::new(),
        }
    }

    fn update(&mut self, data: &[u8]) {
        if self.suite.is_sha384() {
            self.sha384.update(data);
        } else {
            self.sha256.update(data);
        }
    }

    fn current_hash(&self) -> Vec<u8> {
        if self.suite.is_sha384() {
            self.sha384.clone().finalize().to_vec()
        } else {
            self.sha256.clone().finalize().to_vec()
        }
    }

    fn empty_hash(suite: Tls13Suite) -> Vec<u8> {
        if suite.is_sha384() {
            Sha384::digest([]).to_vec()
        } else {
            Sha256::digest([]).to_vec()
        }
    }
}

fn hkdf_extract(suite: Tls13Suite, salt: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    if suite.is_sha384() {
        let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
        Zeroizing::new(prk.to_vec())
    } else {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
        Zeroizing::new(prk.to_vec())
    }
}

fn hkdf_expand_label(
    suite: Tls13Suite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Zeroizing<Vec<u8>> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let mut out = Zeroizing::new(vec![0u8; out_len]);
    if suite.is_sha384() {
        let hk = Hkdf::<Sha384>::from_prk(secret).expect("valid SHA-384 PRK");
        let _ = hk.expand(&info, out.as_mut_slice());
    } else {
        let hk = Hkdf::<Sha256>::from_prk(secret).expect("valid SHA-256 PRK");
        let _ = hk.expand(&info, out.as_mut_slice());
    }
    out
}

fn derive_secret(
    suite: Tls13Suite,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Zeroizing<Vec<u8>> {
    hkdf_expand_label(suite, secret, label, transcript_hash, suite.hash_len())
}

fn finished_verify_data(
    suite: Tls13Suite,
    traffic_secret: &[u8],
    transcript_hash: &[u8],
) -> Vec<u8> {
    let finished_key = hkdf_expand_label(suite, traffic_secret, b"finished", b"", suite.hash_len());
    if suite.is_sha384() {
        let mut mac = <Hmac<Sha384> as hmac::KeyInit>::new_from_slice(&finished_key)
            .expect("HMAC-SHA384 accepts any key size");
        mac.update(transcript_hash);
        mac.finalize().into_bytes().to_vec()
    } else {
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&finished_key)
            .expect("HMAC-SHA256 accepts any key size");
        mac.update(transcript_hash);
        mac.finalize().into_bytes().to_vec()
    }
}

enum AeadEngine {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
}

struct TrafficState {
    suite: Tls13Suite,
    secret: Zeroizing<Vec<u8>>,
    engine: AeadEngine,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficState {
    fn from_secret(suite: Tls13Suite, secret: Zeroizing<Vec<u8>>) -> Self {
        let key = hkdf_expand_label(suite, &secret, b"key", b"", suite.key_len());
        let iv_vec = hkdf_expand_label(suite, &secret, b"iv", b"", 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        let engine = match suite {
            Tls13Suite::Aes128GcmSha256 => {
                let k: [u8; 16] = key.as_slice().try_into().expect("16-byte AES-128 key");
                AeadEngine::Aes128(Box::new(Aes128Gcm::new((&k).into())))
            }
            Tls13Suite::Aes256GcmSha384 => {
                let k: [u8; 32] = key.as_slice().try_into().expect("32-byte AES-256 key");
                AeadEngine::Aes256(Box::new(Aes256Gcm::new((&k).into())))
            }
            Tls13Suite::ChaCha20Poly1305Sha256 => {
                let k: [u8; 32] = key.as_slice().try_into().expect("32-byte ChaCha20 key");
                AeadEngine::ChaCha20(Box::new(ChaCha20Poly1305::new((&k).into())))
            }
        };
        Self {
            suite,
            secret,
            engine,
            iv,
            seq: 0,
        }
    }

    fn update_key(&mut self) {
        let next = hkdf_expand_label(
            self.suite,
            &self.secret,
            b"traffic upd",
            b"",
            self.suite.hash_len(),
        );
        *self = Self::from_secret(self.suite, next);
    }

    fn next_nonce(&mut self) -> io::Result<[u8; 12]> {
        if self.seq == u64::MAX {
            return Err(io::Error::other("TLS 1.3 sequence number overflow"));
        }
        let seq = self.seq;
        self.seq += 1;
        let mut nonce = self.iv;
        let seq_bytes = seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        Ok(nonce)
    }

    /// Seals `inner_plaintext` (payload + inner content type + optional zero padding) into a complete TLS 1.3 record.
    fn seal_record_raw(&mut self, inner_plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let ciphertext_len = inner_plaintext.len() + AEAD_TAG_LEN;
        if ciphertext_len > usize::from(u16::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS 1.3 record exceeds maximum length",
            ));
        }
        let header = [
            RECORD_APPLICATION_DATA,
            0x03,
            0x03,
            (ciphertext_len >> 8) as u8,
            ciphertext_len as u8,
        ];
        let nonce = self.next_nonce()?;
        let payload = Payload {
            msg: inner_plaintext,
            aad: &header,
        };
        let sealed = match &self.engine {
            AeadEngine::Aes128(c) => c.encrypt((&nonce).into(), payload),
            AeadEngine::Aes256(c) => c.encrypt((&nonce).into(), payload),
            AeadEngine::ChaCha20(c) => c.encrypt((&nonce).into(), payload),
        }
        .map_err(|_| io::Error::other("TLS 1.3 AEAD encrypt failed"))?;
        let mut record = Vec::with_capacity(RECORD_HEADER_LEN + sealed.len());
        record.extend_from_slice(&header);
        record.extend_from_slice(&sealed);
        Ok(record)
    }

    /// Seals a typed TLS 1.3 record with optional trailing zero padding to hit `target_wire_len`.
    fn seal_typed(
        &mut self,
        content_type: u8,
        payload: &[u8],
        target_wire_len: usize,
    ) -> io::Result<Vec<u8>> {
        let min_wire_len = RECORD_HEADER_LEN + payload.len() + 1 + AEAD_TAG_LEN;
        let padding = target_wire_len.saturating_sub(min_wire_len);
        let mut inner = Vec::with_capacity(payload.len() + 1 + padding);
        inner.extend_from_slice(payload);
        inner.push(content_type);
        inner.resize(inner.len() + padding, 0);
        self.seal_record_raw(&inner)
    }

    /// Opens a TLS 1.3 encrypted record and returns `(inner_content_type, plaintext)`.
    fn open_record(&mut self, header: &[u8; 5], ciphertext: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        let nonce = self.next_nonce()?;
        let payload = Payload {
            msg: ciphertext,
            aad: header,
        };
        let mut plain = match &self.engine {
            AeadEngine::Aes128(c) => c.decrypt((&nonce).into(), payload),
            AeadEngine::Aes256(c) => c.decrypt((&nonce).into(), payload),
            AeadEngine::ChaCha20(c) => c.decrypt((&nonce).into(), payload),
        }
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 bad record MAC"))?;
        while plain.last() == Some(&0) {
            plain.pop();
        }
        let content_type = plain.pop().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 empty inner plaintext")
        })?;
        Ok((content_type, plain))
    }
}

/// Process-wide cached Ed25519 signing key matching `utls`'s `realityServerCert`.
fn cached_ed25519_keypair() -> &'static Ed25519KeyPair {
    static KEY: OnceLock<Ed25519KeyPair> = OnceLock::new();
    KEY.get_or_init(|| {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("Ed25519 keygen");
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("valid Ed25519 PKCS#8")
    })
}

/// Parsed fields of a ClientHello handshake message needed by REALITY.
#[derive(Debug)]
pub(crate) struct ParsedClientHello {
    pub(crate) raw: Vec<u8>,
    pub(crate) random: [u8; 32],
    pub(crate) session_id: Vec<u8>,
    pub(crate) server_name: String,
    pub(crate) supports_tls13: bool,
    pub(crate) key_shares: Vec<(u16, Vec<u8>)>,
}

/// Parses a ClientHello handshake message (`raw` starts with `0x01 <len24>`).
pub(crate) fn parse_client_hello(raw: Vec<u8>) -> Option<ParsedClientHello> {
    if raw.len() < 4 || raw[0] != HS_CLIENT_HELLO {
        return None;
    }
    let body_len =
        ((usize::from(raw[1])) << 16) | ((usize::from(raw[2])) << 8) | usize::from(raw[3]);
    if raw.len() != 4 + body_len {
        return None;
    }
    let mut pos = 4;
    if raw.len() < pos + 2 + 32 + 1 {
        return None;
    }
    // legacy_version (2B)
    pos += 2;
    let random: [u8; 32] = raw[pos..pos + 32].try_into().ok()?;
    pos += 32;
    let sid_len = usize::from(raw[pos]);
    pos += 1;
    if raw.len() < pos + sid_len + 2 {
        return None;
    }
    let session_id = raw[pos..pos + sid_len].to_vec();
    pos += sid_len;
    let cs_len = usize::from(u16::from_be_bytes([raw[pos], raw[pos + 1]]));
    pos += 2;
    if cs_len == 0 || !cs_len.is_multiple_of(2) || raw.len() < pos + cs_len + 1 {
        return None;
    }
    pos += cs_len;
    let comp_len = usize::from(raw[pos]);
    pos += 1;
    if comp_len == 0 || raw.len() < pos + comp_len {
        return None;
    }
    pos += comp_len;
    let mut server_name = String::new();
    let mut supports_tls13 = false;
    let mut key_shares = Vec::new();
    if pos < raw.len() {
        if raw.len() < pos + 2 {
            return None;
        }
        let exts_len = usize::from(u16::from_be_bytes([raw[pos], raw[pos + 1]]));
        pos += 2;
        if raw.len() != pos + exts_len {
            return None;
        }
        while pos < raw.len() {
            if raw.len() < pos + 4 {
                return None;
            }
            let ext_type = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
            let ext_len = usize::from(u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]));
            pos += 4;
            if raw.len() < pos + ext_len {
                return None;
            }
            let ext = &raw[pos..pos + ext_len];
            pos += ext_len;
            match ext_type {
                EXT_SERVER_NAME => {
                    if ext.len() >= 5 {
                        let list_len = usize::from(u16::from_be_bytes([ext[0], ext[1]]));
                        if 2 + list_len == ext.len() {
                            let mut idx = 2;
                            while idx + 3 <= ext.len() {
                                let name_type = ext[idx];
                                let name_len =
                                    usize::from(u16::from_be_bytes([ext[idx + 1], ext[idx + 2]]));
                                idx += 3;
                                if idx + name_len > ext.len() {
                                    return None;
                                }
                                if name_type == 0 {
                                    if let Ok(host) = std::str::from_utf8(&ext[idx..idx + name_len])
                                    {
                                        server_name = host.to_owned();
                                    }
                                    break;
                                }
                                idx += name_len;
                            }
                        }
                    }
                }
                EXT_SUPPORTED_VERSIONS if !ext.is_empty() => {
                    let list_len = usize::from(ext[0]);
                    if 1 + list_len == ext.len() && list_len.is_multiple_of(2) {
                        for chunk in ext[1..].as_chunks::<2>().0 {
                            if u16::from_be_bytes(*chunk) == TLS_VERSION_13 {
                                supports_tls13 = true;
                            }
                        }
                    }
                }
                EXT_KEY_SHARE if ext.len() >= 2 => {
                    let list_len = usize::from(u16::from_be_bytes([ext[0], ext[1]]));
                    if 2 + list_len == ext.len() {
                        let mut idx = 2;
                        while idx + 4 <= ext.len() {
                            let group = u16::from_be_bytes([ext[idx], ext[idx + 1]]);
                            let key_len =
                                usize::from(u16::from_be_bytes([ext[idx + 2], ext[idx + 3]]));
                            idx += 4;
                            if idx + key_len > ext.len() {
                                return None;
                            }
                            key_shares.push((group, ext[idx..idx + key_len].to_vec()));
                            idx += key_len;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Some(ParsedClientHello {
        raw,
        random,
        session_id,
        server_name,
        supports_tls13,
        key_shares,
    })
}

/// Parsed fields of the destination server's TLS 1.3 `ServerHello`.
#[derive(Debug)]
pub(crate) struct ParsedDestServerHello {
    pub(crate) random: [u8; 32],
    pub(crate) suite: Tls13Suite,
    pub(crate) group: u16,
}

/// Validates and parses a TLS 1.3 `ServerHello` handshake message from `dest`.
pub(crate) fn parse_dest_server_hello(msg: &[u8]) -> Option<ParsedDestServerHello> {
    if msg.len() < 4 || msg[0] != HS_SERVER_HELLO {
        return None;
    }
    let body_len =
        ((usize::from(msg[1])) << 16) | ((usize::from(msg[2])) << 8) | usize::from(msg[3]);
    if msg.len() != 4 + body_len {
        return None;
    }
    let mut pos = 4;
    if msg.len() < pos + 2 + 32 + 1 {
        return None;
    }
    let legacy_vers = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
    if legacy_vers != TLS_VERSION_12 {
        return None;
    }
    pos += 2;
    let random: [u8; 32] = msg[pos..pos + 32].try_into().ok()?;
    if random == HRR_RANDOM {
        return None;
    }
    pos += 32;
    let sid_len = usize::from(msg[pos]);
    pos += 1;
    if msg.len() < pos + sid_len + 2 + 1 + 2 {
        return None;
    }
    pos += sid_len;
    let suite_id = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
    let suite = Tls13Suite::from_id(suite_id)?;
    pos += 2;
    if msg[pos] != 0 {
        return None;
    }
    pos += 1;
    let exts_len = usize::from(u16::from_be_bytes([msg[pos], msg[pos + 1]]));
    pos += 2;
    if msg.len() != pos + exts_len {
        return None;
    }
    let mut supported_tls13 = false;
    let mut server_share: Option<(u16, usize)> = None;
    while pos < msg.len() {
        if msg.len() < pos + 4 {
            return None;
        }
        let ext_type = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]));
        pos += 4;
        if msg.len() < pos + ext_len {
            return None;
        }
        let ext = &msg[pos..pos + ext_len];
        pos += ext_len;
        match ext_type {
            EXT_SUPPORTED_VERSIONS
                if ext.len() == 2 && u16::from_be_bytes([ext[0], ext[1]]) == TLS_VERSION_13 =>
            {
                supported_tls13 = true;
            }
            EXT_KEY_SHARE if ext.len() >= 4 => {
                let group = u16::from_be_bytes([ext[0], ext[1]]);
                let key_len = usize::from(u16::from_be_bytes([ext[2], ext[3]]));
                if 4 + key_len == ext.len() {
                    server_share = Some((group, key_len));
                }
            }
            _ => {}
        }
    }
    if !supported_tls13 {
        return None;
    }
    let (group, key_len) = server_share?;
    let valid_share = (group == GROUP_X25519 && key_len == 32)
        || (group == GROUP_X25519_MLKEM768 && key_len == MLKEM768_CIPHERTEXT_LEN + 32);
    if !valid_share {
        return None;
    }
    Some(ParsedDestServerHello {
        random,
        suite,
        group,
    })
}

/// Destination record-length profile captured from `dest`'s ServerHello flight.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DestHandshakeProfile {
    pub(crate) handshake_len: [u16; 7],
    pub(crate) coalesced: bool,
}

fn wrap_handshake_msg(hs_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(hs_type);
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.extend_from_slice(body);
    out
}

fn wrap_plaintext_record(content_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RECORD_HEADER_LEN + payload.len());
    out.push(content_type);
    out.push(0x03);
    out.push(0x03);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn build_server_hello(
    random: &[u8; 32],
    session_id: &[u8],
    suite: Tls13Suite,
    group: u16,
    server_share: &[u8],
) -> Vec<u8> {
    let mut exts = Vec::with_capacity(6 + 8 + server_share.len());
    // supported_versions = TLS 1.3
    exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&TLS_VERSION_13.to_be_bytes());
    // key_share
    exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
    exts.extend_from_slice(&((4 + server_share.len()) as u16).to_be_bytes());
    exts.extend_from_slice(&group.to_be_bytes());
    exts.extend_from_slice(&(server_share.len() as u16).to_be_bytes());
    exts.extend_from_slice(server_share);

    let mut body = Vec::with_capacity(2 + 32 + 1 + session_id.len() + 2 + 1 + 2 + exts.len());
    body.extend_from_slice(&TLS_VERSION_12.to_be_bytes());
    body.extend_from_slice(random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&suite.id().to_be_bytes());
    body.push(0x00); // legacy_compression_method
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    wrap_handshake_msg(HS_SERVER_HELLO, &body)
}

fn build_encrypted_extensions(ack_sni: bool) -> Vec<u8> {
    if ack_sni {
        // extensions_len = 4; server_name(0x0000) length 0
        wrap_handshake_msg(
            HS_ENCRYPTED_EXTENSIONS,
            &[0x00, 0x04, 0x00, 0x00, 0x00, 0x00],
        )
    } else {
        wrap_handshake_msg(HS_ENCRYPTED_EXTENSIONS, &[0x00, 0x00])
    }
}

fn build_certificate_msg(cert_der: &[u8]) -> Vec<u8> {
    let entry_len = 3 + cert_der.len() + 2;
    let mut body = Vec::with_capacity(1 + 3 + entry_len);
    body.push(0x00); // certificate_request_context len = 0
    body.push((entry_len >> 16) as u8);
    body.push((entry_len >> 8) as u8);
    body.push(entry_len as u8);
    body.push((cert_der.len() >> 16) as u8);
    body.push((cert_der.len() >> 8) as u8);
    body.push(cert_der.len() as u8);
    body.extend_from_slice(cert_der);
    body.extend_from_slice(&[0x00, 0x00]); // certificate extensions len = 0
    wrap_handshake_msg(HS_CERTIFICATE, &body)
}

fn build_certificate_verify_msg(keypair: &Ed25519KeyPair, transcript_hash: &[u8]) -> Vec<u8> {
    let mut to_sign = Vec::with_capacity(64 + 34 + transcript_hash.len());
    to_sign.extend_from_slice(&[0x20u8; 64]);
    to_sign.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    to_sign.extend_from_slice(transcript_hash);
    let sig = keypair.sign(&to_sign);
    let sig_bytes = sig.as_ref();
    let mut body = Vec::with_capacity(4 + sig_bytes.len());
    body.extend_from_slice(&0x0807u16.to_be_bytes()); // Ed25519
    body.extend_from_slice(&(sig_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(sig_bytes);
    wrap_handshake_msg(HS_CERTIFICATE_VERIFY, &body)
}

/// Runs the REALITY TLS 1.3 server handshake after `dest` has returned its ServerHello profile.
pub(crate) async fn complete_reality_server_handshake<IO: AsyncRead + AsyncWrite + Unpin>(
    mut client: IO,
    client_leftover: Vec<u8>,
    client_hello: &ParsedClientHello,
    dest_hello: &ParsedDestServerHello,
    profile: DestHandshakeProfile,
    auth_key: &[u8; 32],
) -> io::Result<RealityServerStream<IO>> {
    // 1. Key exchange matching dest's chosen group (X25519 or X25519MLKEM768)
    let client_share = client_hello
        .key_shares
        .iter()
        .find(|(group, _)| *group == dest_hello.group)
        .map(|(_, data)| data.as_slice())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "REALITY client did not offer dest's selected key share",
            )
        })?;

    let mut raw_priv = Zeroizing::new([0u8; 32]);
    getrandom::fill(raw_priv.as_mut()).map_err(io::Error::other)?;
    let server_x25519 = X25519StaticSecret::from(*raw_priv);
    let server_x25519_pub = X25519PublicKey::from(&server_x25519).to_bytes();

    let (server_share, shared_secret): (Vec<u8>, Zeroizing<Vec<u8>>) = if dest_hello.group
        == GROUP_X25519_MLKEM768
    {
        if client_share.len() != MLKEM768_ENCAP_KEY_LEN + 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid X25519MLKEM768 client key share length",
            ));
        }
        let (kem_bytes, x25519_bytes) = client_share.split_at(MLKEM768_ENCAP_KEY_LEN);
        let peer_x25519: [u8; 32] = x25519_bytes
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid x25519 share"))?;
        let classical = server_x25519.diffie_hellman(&X25519PublicKey::from(peer_x25519));
        if !classical.was_contributory() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-contributory X25519 key share",
            ));
        }
        let encap_key = EncapsulationKey::new_from_slice(kem_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-768 key"))?;
        let (ciphertext, pq_secret) = encap_key.encapsulate();
        let pq_secret = Zeroizing::new(pq_secret);
        let mut share = Vec::with_capacity(MLKEM768_CIPHERTEXT_LEN + 32);
        share.extend_from_slice(ciphertext.as_slice());
        share.extend_from_slice(&server_x25519_pub);
        let mut ss = Zeroizing::new(Vec::with_capacity(64));
        ss.extend_from_slice(pq_secret.as_slice());
        ss.extend_from_slice(classical.as_bytes());
        (share, ss)
    } else {
        let peer_x25519: [u8; 32] = client_share
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid x25519 share"))?;
        let classical = server_x25519.diffie_hellman(&X25519PublicKey::from(peer_x25519));
        if !classical.was_contributory() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-contributory X25519 key share",
            ));
        }
        (
            server_x25519_pub.to_vec(),
            Zeroizing::new(classical.as_bytes().to_vec()),
        )
    };

    // 2. Build ServerHello and derive handshake traffic secrets
    let suite = dest_hello.suite;
    let server_hello = build_server_hello(
        &dest_hello.random,
        &client_hello.session_id,
        suite,
        dest_hello.group,
        &server_share,
    );

    let mut transcript = Transcript::new(suite);
    transcript.update(&client_hello.raw);
    transcript.update(&server_hello);
    let ch_sh_hash = transcript.current_hash();

    let zeros = vec![0u8; suite.hash_len()];
    let empty_hash = Transcript::empty_hash(suite);
    let early_secret = hkdf_extract(suite, &zeros, &zeros);
    let derived1 = derive_secret(suite, &early_secret, b"derived", &empty_hash);
    let handshake_secret = hkdf_extract(suite, &derived1, &shared_secret);

    let client_hs_secret = derive_secret(suite, &handshake_secret, b"c hs traffic", &ch_sh_hash);
    let server_hs_secret = derive_secret(suite, &handshake_secret, b"s hs traffic", &ch_sh_hash);
    let mut write_state = TrafficState::from_secret(suite, server_hs_secret);
    let mut read_state = TrafficState::from_secret(suite, client_hs_secret);

    // 3. Assemble server flight: ServerHello + CCS + EE + Cert + CV + Finished (+ fake NST)
    let mut flight = Vec::with_capacity(2048);
    flight.extend_from_slice(&wrap_plaintext_record(RECORD_HANDSHAKE, &server_hello));
    flight.extend_from_slice(&wrap_plaintext_record(RECORD_CHANGE_CIPHER_SPEC, &[0x01]));

    // EncryptedExtensions: acknowledge SNI unless separate-record dest EE is too small (< 32B)
    let ee_target = usize::from(profile.handshake_len[2]);
    let ack_sni = !client_hello.server_name.is_empty() && (profile.coalesced || ee_target >= 32);
    let ee_msg = build_encrypted_extensions(ack_sni);
    transcript.update(&ee_msg);

    // Forged minimal Ed25519 certificate carrying HMAC-SHA512(authKey, ed25519_pub)
    let keypair = cached_ed25519_keypair();
    let ed_pub: [u8; 32] = keypair
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| io::Error::other("unexpected Ed25519 public key length"))?;
    let hmac_sig = compute_cert_hmac(auth_key, &ed_pub);
    let cert_der = build_minimal_ed25519_cert_bytes(&ed_pub, &hmac_sig);
    let cert_msg = build_certificate_msg(&cert_der);
    transcript.update(&cert_msg);

    let cv_hash = transcript.current_hash();
    let cv_msg = build_certificate_verify_msg(keypair, &cv_hash);
    transcript.update(&cv_msg);

    let sf_hash = transcript.current_hash();
    let sf_verify = finished_verify_data(suite, &write_state.secret, &sf_hash);
    let sf_msg = wrap_handshake_msg(HS_FINISHED, &sf_verify);
    transcript.update(&sf_msg);

    if profile.coalesced {
        let mut combined =
            Vec::with_capacity(ee_msg.len() + cert_msg.len() + cv_msg.len() + sf_msg.len());
        combined.extend_from_slice(&ee_msg);
        combined.extend_from_slice(&cert_msg);
        combined.extend_from_slice(&cv_msg);
        combined.extend_from_slice(&sf_msg);
        flight.extend_from_slice(&write_state.seal_typed(
            RECORD_HANDSHAKE,
            &combined,
            usize::from(profile.handshake_len[2]),
        )?);
    } else {
        flight.extend_from_slice(&write_state.seal_typed(
            RECORD_HANDSHAKE,
            &ee_msg,
            usize::from(profile.handshake_len[2]),
        )?);
        flight.extend_from_slice(&write_state.seal_typed(
            RECORD_HANDSHAKE,
            &cert_msg,
            usize::from(profile.handshake_len[3]),
        )?);
        flight.extend_from_slice(&write_state.seal_typed(
            RECORD_HANDSHAKE,
            &cv_msg,
            usize::from(profile.handshake_len[4]),
        )?);
        flight.extend_from_slice(&write_state.seal_typed(
            RECORD_HANDSHAKE,
            &sf_msg,
            usize::from(profile.handshake_len[5]),
        )?);
    }

    // 4. Derive application traffic secrets & switch write cipher
    let server_finished_hash = transcript.current_hash();
    let derived2 = derive_secret(suite, &handshake_secret, b"derived", &empty_hash);
    let master_secret = hkdf_extract(suite, &derived2, &zeros);
    let client_app_secret = derive_secret(
        suite,
        &master_secret,
        b"c ap traffic",
        &server_finished_hash,
    );
    let server_app_secret = derive_secret(
        suite,
        &master_secret,
        b"s ap traffic",
        &server_finished_hash,
    );
    let expected_client_finished =
        finished_verify_data(suite, &read_state.secret, &server_finished_hash);

    let mut app_write_state = TrafficState::from_secret(suite, server_app_secret);
    let app_read_state = TrafficState::from_secret(suite, client_app_secret);

    // Optional fake padded empty ApplicationData matching dest's NewSessionTicket length (conn.go:557-562)
    if profile.handshake_len[6] != 0 {
        let target_len = usize::from(profile.handshake_len[6]);
        let min_len = RECORD_HEADER_LEN + 1 + AEAD_TAG_LEN;
        let padding = target_len.saturating_sub(min_len);
        let mut inner = vec![0u8; 1 + padding];
        inner[0] = RECORD_APPLICATION_DATA;
        flight.extend_from_slice(&app_write_state.seal_record_raw(&inner)?);
    }

    client.write_all(&flight).await?;
    client.flush().await?;

    // 5. Read client's second flight strictly one TLS record at a time until Finished is verified
    let mut hs_buf = Vec::new();
    let mut leftover_pos = 0usize;
    loop {
        let (header, payload) =
            read_one_record_with_leftover(&mut client, &client_leftover, &mut leftover_pos).await?;
        match header[0] {
            RECORD_CHANGE_CIPHER_SPEC => {
                if payload != [0x01] {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid TLS 1.3 ChangeCipherSpec",
                    ));
                }
            }
            RECORD_ALERT => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "client sent plaintext TLS alert during handshake",
                ));
            }
            RECORD_APPLICATION_DATA => {
                let (inner_type, plain) = read_state.open_record(&header, &payload)?;
                match inner_type {
                    RECORD_HANDSHAKE => {
                        hs_buf.extend_from_slice(&plain);
                        if hs_buf.len() >= 4 {
                            let msg_type = hs_buf[0];
                            let msg_len = ((usize::from(hs_buf[1])) << 16)
                                | ((usize::from(hs_buf[2])) << 8)
                                | usize::from(hs_buf[3]);
                            if msg_type != HS_FINISHED || msg_len != expected_client_finished.len()
                            {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "unexpected client handshake message (expected Finished)",
                                ));
                            }
                            if hs_buf.len() > 4 + msg_len {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "trailing data after client Finished",
                                ));
                            }
                            if hs_buf.len() == 4 + msg_len {
                                let valid =
                                    bool::from(hs_buf[4..].ct_eq(&expected_client_finished));
                                if !valid {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "TLS 1.3 client Finished verify_data mismatch",
                                    ));
                                }
                                break;
                            }
                        }
                    }
                    RECORD_ALERT => {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "client sent encrypted TLS alert during handshake",
                        ));
                    }
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected TLS 1.3 record before client Finished",
                        ));
                    }
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected TLS record type before client Finished",
                ));
            }
        }
    }

    let remaining_leftover = if leftover_pos < client_leftover.len() {
        client_leftover[leftover_pos..].to_vec()
    } else {
        Vec::new()
    };

    Ok(RealityServerStream {
        io: client,
        read_state: app_read_state,
        write_state: app_write_state,
        read_mode: ReadMode::RecordGated,
        raw_leftover: remaining_leftover,
        raw_leftover_pos: 0,
        record_read: RecordReadState::Header {
            buf: [0; 5],
            filled: 0,
        },
        plaintext: Vec::new(),
        plaintext_pos: 0,
        read_eof: false,
        write_buf: Vec::new(),
        write_pos: 0,
        pending_plain_len: 0,
        write_direct: false,
        close_notify_sent: false,
    })
}

async fn read_one_record_with_leftover<IO: AsyncRead + Unpin>(
    io: &mut IO,
    leftover: &[u8],
    pos: &mut usize,
) -> io::Result<([u8; 5], Vec<u8>)> {
    let mut header = [0u8; 5];
    read_exact_with_leftover(io, leftover, pos, &mut header).await?;
    let payload_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if payload_len > MAX_TLS_RECORD_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS 1.3 record payload too large",
        ));
    }
    let mut payload = vec![0u8; payload_len];
    read_exact_with_leftover(io, leftover, pos, &mut payload).await?;
    Ok((header, payload))
}

async fn read_exact_with_leftover<IO: AsyncRead + Unpin>(
    io: &mut IO,
    leftover: &[u8],
    pos: &mut usize,
    mut dst: &mut [u8],
) -> io::Result<()> {
    if *pos < leftover.len() {
        let take = dst.len().min(leftover.len() - *pos);
        dst[..take].copy_from_slice(&leftover[*pos..*pos + take]);
        *pos += take;
        dst = &mut dst[take..];
    }
    if !dst.is_empty() {
        io.read_exact(dst).await?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadMode {
    RecordGated,
    BulkTls,
    Direct,
}

enum RecordReadState {
    Header {
        buf: [u8; 5],
        filled: usize,
    },
    Body {
        header: [u8; 5],
        buf: Vec<u8>,
        filled: usize,
    },
}

/// Authenticated REALITY TLS 1.3 server stream with single-record gating and
/// independent read/write direct-copy handoff for VLESS Vision.
pub struct RealityServerStream<IO> {
    io: IO,
    read_state: TrafficState,
    write_state: TrafficState,
    read_mode: ReadMode,
    raw_leftover: Vec<u8>,
    raw_leftover_pos: usize,
    record_read: RecordReadState,
    plaintext: Vec<u8>,
    plaintext_pos: usize,
    read_eof: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
    pending_plain_len: usize,
    write_direct: bool,
    close_notify_sent: bool,
}

impl<IO> RealityServerStream<IO> {
    #[must_use]
    pub fn is_tls13(&self) -> bool {
        true
    }

    #[must_use]
    pub fn get_ref(&self) -> &IO {
        &self.io
    }

    /// Disables strict 1-record-at-a-time gating when Vision is inactive or finished.
    pub fn enable_bulk_tls(&mut self) {
        if matches!(self.read_mode, ReadMode::RecordGated)
            && matches!(self.record_read, RecordReadState::Header { filled: 0, .. })
        {
            self.read_mode = ReadMode::BulkTls;
        }
    }

    /// Drains any already-decrypted TLS plaintext without reading from the underlying transport.
    pub fn drain_tls_plaintext(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() || matches!(self.read_mode, ReadMode::Direct) {
            return Ok(0);
        }
        let avail = self.plaintext.len().saturating_sub(self.plaintext_pos);
        if avail == 0 {
            return Ok(0);
        }
        let take = avail.min(dst.len());
        dst[..take].copy_from_slice(&self.plaintext[self.plaintext_pos..self.plaintext_pos + take]);
        self.plaintext_pos += take;
        if self.plaintext_pos == self.plaintext.len() {
            self.plaintext.clear();
            self.plaintext_pos = 0;
        }
        Ok(take)
    }

    /// Switches the read half directly to the underlying raw transport.
    pub fn enable_direct_read(&mut self) {
        self.read_mode = ReadMode::Direct;
    }
}

impl<IO: AsyncRead + Unpin> RealityServerStream<IO> {
    fn poll_read_raw_exact(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if self.raw_leftover_pos < self.raw_leftover.len() {
            let take = dst
                .len()
                .min(self.raw_leftover.len() - self.raw_leftover_pos);
            dst[..take].copy_from_slice(
                &self.raw_leftover[self.raw_leftover_pos..self.raw_leftover_pos + take],
            );
            self.raw_leftover_pos += take;
            if self.raw_leftover_pos == self.raw_leftover.len() {
                self.raw_leftover.clear();
                self.raw_leftover_pos = 0;
            }
            return Poll::Ready(Ok(take));
        }
        let mut rbuf = ReadBuf::new(dst);
        ready!(Pin::new(&mut self.io).poll_read(cx, &mut rbuf))?;
        Poll::Ready(Ok(rbuf.filled().len()))
    }

    fn poll_read_one_tls_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &self.record_read {
                RecordReadState::Header { filled, .. } => {
                    let rem = 5 - *filled;
                    let mut tmp = [0u8; 5];
                    let n = ready!(self.poll_read_raw_exact(cx, &mut tmp[..rem]))?;
                    if n == 0 {
                        if let RecordReadState::Header { filled: 0, .. } = self.record_read {
                            self.read_eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF reading TLS 1.3 record header",
                        )));
                    }
                    if let RecordReadState::Header { buf, filled } = &mut self.record_read {
                        buf[*filled..*filled + n].copy_from_slice(&tmp[..n]);
                        *filled += n;
                        if *filled == 5 {
                            let header = *buf;
                            let payload_len =
                                usize::from(u16::from_be_bytes([header[3], header[4]]));
                            if header[0] != RECORD_APPLICATION_DATA
                                && header[0] != RECORD_ALERT
                                && header[0] != RECORD_CHANGE_CIPHER_SPEC
                            {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "unexpected TLS 1.3 record content type",
                                )));
                            }
                            if payload_len > MAX_TLS_RECORD_PAYLOAD {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "TLS 1.3 record overflow",
                                )));
                            }
                            self.record_read = RecordReadState::Body {
                                header,
                                buf: vec![0u8; payload_len],
                                filled: 0,
                            };
                        }
                    }
                }
                RecordReadState::Body { .. } => {
                    let mut done = false;
                    let mut chunk_err = None;
                    let need = match &self.record_read {
                        RecordReadState::Body { buf, filled, .. } => buf.len() - *filled,
                        RecordReadState::Header { .. } => unreachable!(),
                    };
                    if need > 0 {
                        let mut tmp = vec![0u8; need];
                        let n = ready!(self.poll_read_raw_exact(cx, &mut tmp))?;
                        if n == 0 {
                            chunk_err = Some(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "unexpected EOF reading TLS 1.3 record body",
                            ));
                        } else if let RecordReadState::Body { buf, filled, .. } =
                            &mut self.record_read
                        {
                            buf[*filled..*filled + n].copy_from_slice(&tmp[..n]);
                            *filled += n;
                            done = *filled == buf.len();
                        }
                    } else {
                        done = true;
                    }
                    if let Some(err) = chunk_err {
                        return Poll::Ready(Err(err));
                    }
                    if done {
                        let old = std::mem::replace(
                            &mut self.record_read,
                            RecordReadState::Header {
                                buf: [0; 5],
                                filled: 0,
                            },
                        );
                        let RecordReadState::Body { header, buf, .. } = old else {
                            unreachable!();
                        };
                        match header[0] {
                            RECORD_ALERT => {
                                if buf.len() >= 2 && buf[1] == 0 {
                                    self.read_eof = true;
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::ConnectionAborted,
                                    "peer sent plaintext TLS alert",
                                )));
                            }
                            RECORD_CHANGE_CIPHER_SPEC => {
                                // Ignore stray middlebox CCS if valid, otherwise reject
                                if buf != [0x01] {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "invalid ChangeCipherSpec",
                                    )));
                                }
                                continue;
                            }
                            RECORD_APPLICATION_DATA => {
                                let (inner_type, plain) =
                                    self.read_state.open_record(&header, &buf)?;
                                match inner_type {
                                    RECORD_APPLICATION_DATA => {
                                        if plain.is_empty() {
                                            continue;
                                        }
                                        self.plaintext.extend_from_slice(&plain);
                                        return Poll::Ready(Ok(()));
                                    }
                                    RECORD_ALERT => {
                                        if plain.len() >= 2 && plain[1] == 0 {
                                            self.read_eof = true;
                                            return Poll::Ready(Ok(()));
                                        }
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::ConnectionAborted,
                                            "peer sent encrypted TLS alert",
                                        )));
                                    }
                                    RECORD_HANDSHAKE => {
                                        // Handle post-handshake KeyUpdate or ignore NewSessionTicket
                                        let mut idx = 0;
                                        while idx + 4 <= plain.len() {
                                            let hs_type = plain[idx];
                                            let hs_len = ((usize::from(plain[idx + 1])) << 16)
                                                | ((usize::from(plain[idx + 2])) << 8)
                                                | usize::from(plain[idx + 3]);
                                            idx += 4;
                                            if idx + hs_len > plain.len() {
                                                return Poll::Ready(Err(io::Error::new(
                                                    io::ErrorKind::InvalidData,
                                                    "malformed post-handshake TLS 1.3 message",
                                                )));
                                            }
                                            if hs_type == HS_KEY_UPDATE && hs_len == 1 {
                                                self.read_state.update_key();
                                                if plain[idx] == 1 && !self.write_direct {
                                                    let resp =
                                                        wrap_handshake_msg(HS_KEY_UPDATE, &[0]);
                                                    let rec = self.write_state.seal_typed(
                                                        RECORD_HANDSHAKE,
                                                        &resp,
                                                        0,
                                                    )?;
                                                    self.write_buf.extend_from_slice(&rec);
                                                    self.write_state.update_key();
                                                }
                                            } else if hs_type != HS_NEW_SESSION_TICKET {
                                                return Poll::Ready(Err(io::Error::new(
                                                    io::ErrorKind::InvalidData,
                                                    "unexpected post-handshake TLS 1.3 message",
                                                )));
                                            }
                                            idx += hs_len;
                                        }
                                        continue;
                                    }
                                    _ => {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "unknown TLS 1.3 inner content type",
                                        )));
                                    }
                                }
                            }
                            _ => unreachable!(),
                        }
                    }
                }
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> RealityServerStream<IO> {
    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let n =
                ready!(Pin::new(&mut self.io).poll_write(cx, &self.write_buf[self.write_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }

    /// Flushes all pending encrypted TLS records and switches the write half directly
    /// to the underlying raw transport.
    pub fn poll_enable_direct_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_direct {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_flush_write_buf(cx))?;
        ready!(Pin::new(&mut self.io).poll_flush(cx))?;
        self.write_direct = true;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for RealityServerStream<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if matches!(self.read_mode, ReadMode::Direct) {
            if self.raw_leftover_pos < self.raw_leftover.len() {
                let take = buf
                    .remaining()
                    .min(self.raw_leftover.len() - self.raw_leftover_pos);
                buf.put_slice(
                    &self.raw_leftover[self.raw_leftover_pos..self.raw_leftover_pos + take],
                );
                self.raw_leftover_pos += take;
                if self.raw_leftover_pos == self.raw_leftover.len() {
                    self.raw_leftover.clear();
                    self.raw_leftover_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut self.io).poll_read(cx, buf);
        }
        loop {
            let avail = self.plaintext.len().saturating_sub(self.plaintext_pos);
            if avail > 0 {
                let take = avail.min(buf.remaining());
                buf.put_slice(&self.plaintext[self.plaintext_pos..self.plaintext_pos + take]);
                self.plaintext_pos += take;
                if self.plaintext_pos == self.plaintext.len() {
                    self.plaintext.clear();
                    self.plaintext_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }
            ready!(self.poll_read_one_tls_record(cx))?;
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for RealityServerStream<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_direct {
            return Pin::new(&mut self.io).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.pending_plain_len > 0 {
            ready!(self.poll_flush_write_buf(cx))?;
            let committed = self.pending_plain_len;
            self.pending_plain_len = 0;
            return Poll::Ready(Ok(committed));
        }
        if !self.write_buf.is_empty() {
            ready!(self.poll_flush_write_buf(cx))?;
        }
        let chunk_len = buf.len().min(MAX_TLS_PLAINTEXT);
        let record = self
            .write_state
            .seal_typed(RECORD_APPLICATION_DATA, &buf[..chunk_len], 0)?;
        self.write_buf = record;
        self.write_pos = 0;
        self.pending_plain_len = chunk_len;
        ready!(self.poll_flush_write_buf(cx))?;
        self.pending_plain_len = 0;
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_direct {
            ready!(self.poll_flush_write_buf(cx))?;
            self.pending_plain_len = 0;
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_direct {
            ready!(self.poll_flush_write_buf(cx))?;
            self.pending_plain_len = 0;
            if !self.close_notify_sent {
                let alert = self.write_state.seal_typed(RECORD_ALERT, &[1, 0], 0)?;
                self.write_buf = alert;
                self.write_pos = 0;
                self.close_notify_sent = true;
            }
            ready!(self.poll_flush_write_buf(cx))?;
        }
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
