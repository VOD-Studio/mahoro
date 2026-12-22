//! Shadowsocks AEAD and Shadowsocks 2022 stream and packet framing.
//!
//! Ported from `reference/mihomo/transport/shadowsocks/{core,shadowaead}/`.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::UNIX_EPOCH;

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, typenum::Unsigned};
use aes_gcm::AesGcm;
use aes_gcm::aead::{AeadInOut, KeyInit, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use ccm::Ccm;
use ccm::consts::{U12, U16};
use chacha20::{R20, hchacha};
use chacha20poly1305::{ChaCha8Poly1305, XChaCha20Poly1305};
use rand::RngExt;
use ring::aead::{Aad, LessSafeKey, Nonce as RingNonce, UnboundKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::socks5::SocksAddr;

pub mod embedded;
pub mod shadowstream;
pub use mahoro_crypto::shadowsocks::evp_bytes_to_key_md5;
mod ss2022_tcp;
mod ss2022_udp;
pub use ss2022_tcp::Ss2022TcpServer;
pub use ss2022_udp::{Ss2022Datagram, Ss2022Udp, Ss2022UdpReply, Ss2022UdpServer};

/// Maximum AEAD plaintext chunk size (`0x3FFF` = 16,383 bytes per Shadowsocks AEAD spec).
pub const MAX_CHUNK_SIZE: usize = 0x3fff;
const TAG_SIZE: usize = 16;
const MAX_NONCE_SIZE: usize = 24;
const SS_SUBKEY_INFO: &[u8] = b"ss-subkey";
const SS2022_SESSION_KEY: &str = "shadowsocks 2022 session subkey";
const SS2022_IDENTITY_KEY: &str = "shadowsocks 2022 identity subkey";
const SS2022_MAX_PADDING: usize = 900;
const SS2022_TIMESTAMP_TOLERANCE: u64 = 30;

/// Supported Shadowsocks AEAD and Shadowsocks 2022 cipher methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsCipherKind {
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    Aes128Ccm,
    Aes192Ccm,
    Aes256Ccm,
    Chacha8IetfPoly1305,
    Xchacha8IetfPoly1305,
    Chacha20IetfPoly1305,
    Xchacha20IetfPoly1305,
    Blake3Aes128Gcm,
    Blake3Aes256Gcm,
    Blake3Aes128Ccm,
    Blake3Aes256Ccm,
    Blake3Chacha8Poly1305,
    Blake3Chacha20Poly1305,
}

impl SsCipherKind {
    /// Parses a mihomo/SIP002/SIP022 cipher name (case-insensitive).
    pub fn parse(name: &str) -> Result<Self, SsError> {
        match name.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => Ok(Self::Aes128Gcm),
            "aes-192-gcm" | "aead_aes_192_gcm" => Ok(Self::Aes192Gcm),
            "aes-256-gcm" | "aead_aes_256_gcm" => Ok(Self::Aes256Gcm),
            "aes-128-ccm" | "aead_aes_128_ccm" => Ok(Self::Aes128Ccm),
            "aes-192-ccm" | "aead_aes_192_ccm" => Ok(Self::Aes192Ccm),
            "aes-256-ccm" | "aead_aes_256_ccm" => Ok(Self::Aes256Ccm),
            "chacha8-ietf-poly1305" | "aead_chacha8_poly1305" => Ok(Self::Chacha8IetfPoly1305),
            "chacha20-ietf-poly1305" | "aead_chacha20_poly1305" => Ok(Self::Chacha20IetfPoly1305),
            "xchacha8-ietf-poly1305" | "aead_xchacha8_poly1305" => Ok(Self::Xchacha8IetfPoly1305),
            "xchacha20-ietf-poly1305" | "aead_xchacha20_poly1305" => {
                Ok(Self::Xchacha20IetfPoly1305)
            }
            "2022-blake3-aes-128-gcm" => Ok(Self::Blake3Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Blake3Aes256Gcm),
            "2022-blake3-aes-128-ccm" => Ok(Self::Blake3Aes128Ccm),
            "2022-blake3-aes-256-ccm" => Ok(Self::Blake3Aes256Ccm),
            "2022-blake3-chacha8-poly1305" => Ok(Self::Blake3Chacha8Poly1305),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Blake3Chacha20Poly1305),
            other => Err(SsError::UnsupportedCipher(other.to_string())),
        }
    }

    /// Selects a classic AEAD cipher from mihomo's embedded registry.
    #[must_use]
    pub fn parse_embedded_aead(name: &str) -> Option<Self> {
        let spec = mahoro_crypto::shadowsocks::cipher_by_name(name)?;
        if spec.family != mahoro_crypto::shadowsocks::Family::Aead {
            return None;
        }
        Self::from_embedded_name(spec.name)
    }

    fn from_embedded_name(name: &str) -> Option<Self> {
        match Self::parse(name).ok()? {
            // The embedded implementation maps this alias to XChaCha20.
            Self::Xchacha8IetfPoly1305 => Some(Self::Xchacha20IetfPoly1305),
            kind if !kind.is_ss2022() => Some(kind),
            _ => None,
        }
    }

    /// Key and salt length in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes128Ccm | Self::Blake3Aes128Gcm | Self::Blake3Aes128Ccm => 16,
            Self::Aes192Gcm | Self::Aes192Ccm => 24,
            Self::Aes256Gcm
            | Self::Aes256Ccm
            | Self::Chacha8IetfPoly1305
            | Self::Xchacha8IetfPoly1305
            | Self::Chacha20IetfPoly1305
            | Self::Xchacha20IetfPoly1305
            | Self::Blake3Aes256Gcm
            | Self::Blake3Aes256Ccm
            | Self::Blake3Chacha8Poly1305
            | Self::Blake3Chacha20Poly1305 => 32,
        }
    }

    /// Returns `true` for Shadowsocks 2022 BLAKE3 ciphers.
    #[must_use]
    pub const fn is_ss2022(self) -> bool {
        self.supports_ss2022_identities()
            || matches!(
                self,
                Self::Blake3Chacha8Poly1305 | Self::Blake3Chacha20Poly1305
            )
    }

    /// AES-based Shadowsocks 2022 methods support extensible identity headers.
    #[must_use]
    pub const fn supports_ss2022_identities(self) -> bool {
        matches!(
            self,
            Self::Blake3Aes128Gcm
                | Self::Blake3Aes256Gcm
                | Self::Blake3Aes128Ccm
                | Self::Blake3Aes256Ccm
        )
    }

    /// Derives the master key from `password`:
    /// - For legacy AEAD: OpenSSL `EVP_BytesToKey` (MD5)
    /// - For SS 2022: Base64-decoded PSK matching exact key length
    pub fn derive_master_key(self, password: &str) -> Result<Vec<u8>, SsError> {
        self.derive_master_key_bytes(password.as_bytes())
    }

    /// Derives the master key without replacing non-UTF-8 bytes in a legacy password.
    pub fn derive_master_key_bytes(self, password: &[u8]) -> Result<Vec<u8>, SsError> {
        let key_len = self.key_len();
        if self.is_ss2022() {
            let password = std::str::from_utf8(password)
                .map_err(|_| SsError::InvalidKey("SS 2022 password must be valid base64"))?;
            let decoded = BASE64_STD
                .decode(password.trim())
                .map_err(|_| SsError::InvalidKey("SS 2022 password must be valid base64"))?;
            if decoded.len() != key_len {
                return Err(SsError::InvalidKey(
                    "SS 2022 PSK length does not match cipher key length",
                ));
            }
            Ok(decoded)
        } else {
            Ok(evp_bytes_to_key_md5(password, key_len))
        }
    }

    fn derive_subkey(self, master_key: &[u8], salt: &[u8]) -> Vec<u8> {
        let key_len = self.key_len();
        if self.is_ss2022() {
            derive_2022_key(SS2022_SESSION_KEY, master_key, salt)
        } else {
            let mut key = vec![0; key_len];
            hkdf::Hkdf::<sha1::Sha1>::new(Some(salt), master_key)
                .expand(SS_SUBKEY_INFO, &mut key)
                .expect("Shadowsocks subkeys are at most 32 bytes");
            key
        }
    }
}

fn derive_2022_key(context: &str, key: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(key).update(salt);
    hasher.finalize().as_bytes()[..key.len()].to_vec()
}

fn unix_timestamp() -> io::Result<u64> {
    Ok(mahoro_common::ntp::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs())
}

enum AesHeaderCipher {
    Aes128(Box<aes::Aes128>),
    Aes256(Box<aes::Aes256>),
}

impl AesHeaderCipher {
    fn new(key: &[u8]) -> Self {
        if let Ok(key) = <[u8; 16]>::try_from(key) {
            Self::Aes128(Box::new(aes::Aes128::new(&key.into())))
        } else {
            let key: [u8; 32] = key.try_into().expect("validated AES key");
            Self::Aes256(Box::new(aes::Aes256::new(&key.into())))
        }
    }

    fn encrypt(&self, block: [u8; 16]) -> [u8; 16] {
        let mut block = block.into();
        match self {
            Self::Aes128(cipher) => cipher.encrypt_block(&mut block),
            Self::Aes256(cipher) => cipher.encrypt_block(&mut block),
        }
        block.into()
    }

    fn decrypt(&self, block: [u8; 16]) -> [u8; 16] {
        let mut block = block.into();
        match self {
            Self::Aes128(cipher) => cipher.decrypt_block(&mut block),
            Self::Aes256(cipher) => cipher.decrypt_block(&mut block),
        }
        block.into()
    }
}

/// Shadowsocks configuration or cryptographic error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsError {
    UnsupportedCipher(String),
    InvalidKey(&'static str),
    DecryptFailed,
}

impl fmt::Display for SsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedCipher(c) => write!(f, "unsupported Shadowsocks cipher: {c}"),
            Self::InvalidKey(msg) => write!(f, "invalid Shadowsocks key: {msg}"),
            Self::DecryptFailed => f.write_str("Shadowsocks AEAD authentication failed"),
        }
    }
}

impl std::error::Error for SsError {}

/// Runtime AEAD cipher instance holding a derived session subkey.
enum AeadInstance {
    Ring(Box<LessSafeKey>),
    Dyn(Box<dyn Cipher>),
}

trait Cipher: Send + Sync {
    fn seal_into(&self, nonce: &[u8], plaintext: &[u8], out: &mut Vec<u8>);
    fn open_in_place(&self, nonce: &[u8], ct_with_tag: &mut [u8]) -> Result<usize, SsError>;
}

impl<C: AeadInOut + Send + Sync> Cipher for C {
    fn seal_into(&self, nonce: &[u8], plaintext: &[u8], out: &mut Vec<u8>) {
        let nonce = Nonce::<C>::try_from(&nonce[..C::NonceSize::USIZE]).expect("cipher nonce size");
        let start = out.len();
        out.extend_from_slice(plaintext);
        let tag = self
            .encrypt_inout_detached(&nonce, b"", (&mut out[start..]).into())
            .expect("AEAD encrypt");
        out.extend_from_slice(tag.as_slice());
    }

    fn open_in_place(&self, nonce: &[u8], ct_with_tag: &mut [u8]) -> Result<usize, SsError> {
        let tag_len = C::TagSize::USIZE;
        if ct_with_tag.len() < tag_len {
            return Err(SsError::DecryptFailed);
        }
        let plain_len = ct_with_tag.len() - tag_len;
        let (body, tag_bytes) = ct_with_tag.split_at_mut(plain_len);
        let nonce = Nonce::<C>::try_from(&nonce[..C::NonceSize::USIZE]).expect("cipher nonce size");
        let tag = aes_gcm::aead::Tag::<C>::try_from(&*tag_bytes).expect("cipher tag size");
        self.decrypt_inout_detached(&nonce, b"", body.into(), &tag)
            .map_err(|_| SsError::DecryptFailed)?;
        Ok(plain_len)
    }
}

struct Xchacha8([u8; 32]);

impl Xchacha8 {
    fn for_nonce(&self, nonce: &[u8]) -> (ChaCha8Poly1305, [u8; 12]) {
        // mihomo derives the extended-nonce key with HChaCha20, then runs ChaCha8.
        let key = hchacha::<R20>(
            &self.0.into(),
            nonce[..16].try_into().expect("HChaCha20 nonce"),
        );
        let mut iv = [0; 12];
        iv[4..].copy_from_slice(&nonce[16..24]);
        (
            ChaCha8Poly1305::new_from_slice(&key).expect("HChaCha20 key"),
            iv,
        )
    }
}

impl Cipher for Xchacha8 {
    fn seal_into(&self, nonce: &[u8], plaintext: &[u8], out: &mut Vec<u8>) {
        let (cipher, iv) = self.for_nonce(nonce);
        cipher.seal_into(&iv, plaintext, out);
    }

    fn open_in_place(&self, nonce: &[u8], ct_with_tag: &mut [u8]) -> Result<usize, SsError> {
        let (cipher, iv) = self.for_nonce(nonce);
        cipher.open_in_place(&iv, ct_with_tag)
    }
}

impl AeadInstance {
    fn new(kind: SsCipherKind, subkey: &[u8]) -> Self {
        fn create_ring(alg: &'static ring::aead::Algorithm, key: &[u8]) -> AeadInstance {
            let unbound = UnboundKey::new(alg, key).expect("derived Shadowsocks subkey size");
            AeadInstance::Ring(Box::new(LessSafeKey::new(unbound)))
        }
        fn create<C: AeadInOut + KeyInit + Send + Sync + 'static>(key: &[u8]) -> AeadInstance {
            AeadInstance::Dyn(Box::new(
                C::new_from_slice(key).expect("derived Shadowsocks subkey size"),
            ))
        }
        match kind {
            SsCipherKind::Aes128Gcm | SsCipherKind::Blake3Aes128Gcm => {
                create_ring(&ring::aead::AES_128_GCM, subkey)
            }
            SsCipherKind::Aes192Gcm => create::<AesGcm<aes::Aes192, U12>>(subkey),
            SsCipherKind::Aes256Gcm | SsCipherKind::Blake3Aes256Gcm => {
                create_ring(&ring::aead::AES_256_GCM, subkey)
            }
            SsCipherKind::Aes128Ccm | SsCipherKind::Blake3Aes128Ccm => {
                create::<Ccm<aes::Aes128, U16, U12>>(subkey)
            }
            SsCipherKind::Aes192Ccm => create::<Ccm<aes::Aes192, U16, U12>>(subkey),
            SsCipherKind::Aes256Ccm | SsCipherKind::Blake3Aes256Ccm => {
                create::<Ccm<aes::Aes256, U16, U12>>(subkey)
            }
            SsCipherKind::Chacha8IetfPoly1305 | SsCipherKind::Blake3Chacha8Poly1305 => {
                create::<ChaCha8Poly1305>(subkey)
            }
            SsCipherKind::Xchacha8IetfPoly1305 => Self::Dyn(Box::new(Xchacha8(
                subkey.try_into().expect("derived XChaCha8 key size"),
            ))),
            SsCipherKind::Chacha20IetfPoly1305 | SsCipherKind::Blake3Chacha20Poly1305 => {
                create_ring(&ring::aead::CHACHA20_POLY1305, subkey)
            }
            SsCipherKind::Xchacha20IetfPoly1305 => create::<XChaCha20Poly1305>(subkey),
        }
    }

    fn seal_ring(key: &LessSafeKey, nonce: &[u8], data: &mut [u8]) -> ring::aead::Tag {
        let nonce = RingNonce::try_assume_unique_for_key(&nonce[..12]).expect("12-byte AEAD nonce");
        key.seal_in_place_separate_tag(nonce, Aad::empty(), data)
            .expect("ring AEAD encrypt")
    }

    #[inline]
    fn seal_into(&self, nonce: &[u8], plaintext: &[u8], out: &mut Vec<u8>) {
        match self {
            Self::Ring(key) => {
                let start = out.len();
                out.extend_from_slice(plaintext);
                let tag = Self::seal_ring(key, nonce, &mut out[start..]);
                out.extend_from_slice(tag.as_ref());
            }
            Self::Dyn(cipher) => cipher.seal_into(nonce, plaintext, out),
        }
    }

    #[inline]
    fn open_in_place(&self, nonce: &[u8], ct_with_tag: &mut [u8]) -> Result<usize, SsError> {
        match self {
            Self::Ring(key) => {
                let ring_nonce =
                    RingNonce::try_assume_unique_for_key(&nonce[..12]).expect("12-byte AEAD nonce");
                let plain = key
                    .open_in_place(ring_nonce, Aad::empty(), ct_with_tag)
                    .map_err(|_| SsError::DecryptFailed)?;
                Ok(plain.len())
            }
            Self::Dyn(cipher) => cipher.open_in_place(nonce, ct_with_tag),
        }
    }

    fn seal(&self, nonce: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(plaintext.len() + TAG_SIZE);
        self.seal_into(nonce, plaintext, &mut out);
        out
    }

    fn open(&self, nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, SsError> {
        let mut buf = ciphertext.to_vec();
        let plain_len = self.open_in_place(nonce, &mut buf)?;
        buf.truncate(plain_len);
        Ok(buf)
    }
}

pub(crate) fn increment_nonce_le(nonce: &mut [u8]) {
    for b in nonce.iter_mut() {
        let (val, carry) = b.overflowing_add(1);
        *b = val;
        if !carry {
            break;
        }
    }
}

/// Encrypts a Shadowsocks AEAD UDP packet (`salt || AEAD(subkey, nonce=0, socks5_addr || payload)`).
pub fn encrypt_udp_packet(
    kind: SsCipherKind,
    master_key: &[u8],
    target: &SocksAddr,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    if kind.is_ss2022() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Shadowsocks 2022 requires a UDP session",
        ));
    }
    let salt_len = kind.key_len();
    let mut salt = vec![0u8; salt_len];
    rand::rng().fill(&mut salt[..]);
    let subkey = kind.derive_subkey(master_key, &salt);
    let aead = AeadInstance::new(kind, &subkey);

    let mut plain = target.to_bytes()?;
    plain.extend_from_slice(payload);
    let ct = aead.seal(&[0u8; MAX_NONCE_SIZE], &plain);

    let mut out = Vec::with_capacity(salt_len + ct.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts a Shadowsocks AEAD UDP packet, returning `(target_addr, payload)`.
pub fn decrypt_udp_packet(
    kind: SsCipherKind,
    master_key: &[u8],
    packet: &[u8],
) -> io::Result<(SocksAddr, Vec<u8>)> {
    if kind.is_ss2022() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Shadowsocks 2022 requires a UDP session",
        ));
    }
    let salt_len = kind.key_len();
    if packet.len() < salt_len + TAG_SIZE + 1 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Shadowsocks UDP packet too short",
        ));
    }
    let salt = &packet[..salt_len];
    let subkey = kind.derive_subkey(master_key, salt);
    let aead = AeadInstance::new(kind, &subkey);
    let plain = aead
        .open(&[0u8; MAX_NONCE_SIZE], &packet[salt_len..])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let (addr, consumed) = SocksAddr::decode_slice(&plain)?;
    Ok((addr, plain[consumed..].to_vec()))
}

enum ReadState {
    Salt,
    Response2022 {
        request_salt: Vec<u8>,
    },
    Records {
        aead: AeadInstance,
        nonce: [u8; MAX_NONCE_SIZE],
        // None expects a length; even an empty Sing body has an authentication tag.
        payload_len: Option<u16>,
    },
}

/// Async Shadowsocks AEAD encrypted stream (`AsyncRead + AsyncWrite`).
pub struct SsStream<IO> {
    io: IO,
    kind: SsCipherKind,
    master_key: Vec<u8>,
    format: StreamFormat,
    read_state: ReadState,
    read_raw: Vec<u8>,
    read_raw_pos: usize,
    read_raw_end: usize,
    // Authenticated bytes in read_raw; drain before compacting or reading more.
    verified: std::ops::Range<usize>,
    read_error: Option<io::Error>,
    eof: bool,
    write_aead: Option<AeadInstance>,
    response_request_salt: Option<Vec<u8>>,
    write_nonce: [u8; MAX_NONCE_SIZE],
    write_buf: Vec<u8>,
    // TCP uploads keep the entire receive window initialized, even after
    // short reads. Only this range contains ciphertext still to be sent.
    write_pending: std::ops::Range<usize>,
}

#[derive(Clone, Copy)]
enum StreamFormat {
    Sing,
    Embedded,
    Snell,
}

#[derive(Debug)]
pub(crate) struct ZeroChunk;

impl std::fmt::Display for ZeroChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("zero chunk")
    }
}

impl std::error::Error for ZeroChunk {}

impl<IO> SsStream<IO> {
    pub(crate) fn new(io: IO, kind: SsCipherKind, master_key: Vec<u8>) -> Self {
        Self {
            io,
            kind,
            master_key,
            format: StreamFormat::Sing,
            read_state: ReadState::Salt,
            read_raw: Vec::new(),
            read_raw_pos: 0,
            read_raw_end: 0,
            verified: 0..0,
            read_error: None,
            eof: false,
            write_aead: None,
            response_request_salt: None,
            write_nonce: [0u8; MAX_NONCE_SIZE],
            write_buf: Vec::new(),
            write_pending: 0..0,
        }
    }

    pub(crate) fn embedded(io: IO, kind: SsCipherKind, master_key: Vec<u8>) -> Self {
        Self {
            format: StreamFormat::Embedded,
            ..Self::new(io, kind, master_key)
        }
    }

    pub(crate) fn snell(io: IO, kind: SsCipherKind, psk: Vec<u8>) -> Self {
        Self {
            format: StreamFormat::Snell,
            ..Self::new(io, kind, psk)
        }
    }

    fn salt_len(&self) -> usize {
        match self.format {
            StreamFormat::Snell => 16,
            _ => self.kind.key_len(),
        }
    }

    fn session_cipher(&self, salt: &[u8]) -> io::Result<AeadInstance> {
        if matches!(self.format, StreamFormat::Snell) {
            let key = crate::snell::derive_key(&self.master_key, salt)?;
            return Ok(AeadInstance::new(self.kind, &key[..self.kind.key_len()]));
        }
        let subkey = self.kind.derive_subkey(&self.master_key, salt);
        Ok(AeadInstance::new(self.kind, &subkey))
    }

    fn init_writer(&mut self) -> io::Result<()> {
        if self.write_aead.is_none() {
            let salt = &mut [0u8; 32][..self.salt_len()];
            rand::rng().fill(salt);
            self.write_aead = Some(self.session_cipher(salt)?);
            self.write_buf.extend_from_slice(salt);
            self.write_pending = 0..self.write_buf.len();
        }
        Ok(())
    }

    pub(crate) fn queue_zero_chunk(&mut self) -> io::Result<()> {
        if self.write_pending.is_empty() {
            self.write_pending = 0..0;
        }
        self.write_buf.truncate(self.write_pending.end);
        self.init_writer()?;
        let aead = self
            .write_aead
            .as_ref()
            .expect("initialized by init_writer");
        // An empty embedded record has an encrypted length but no payload tag.
        aead.seal_into(&self.write_nonce, &[0; 2], &mut self.write_buf);
        self.write_pending.end = self.write_buf.len();
        increment_nonce_le(&mut self.write_nonce);
        Ok(())
    }

    fn process_read_buffer(&mut self, buf: &mut ReadBuf<'_>) -> io::Result<()> {
        loop {
            if !self.verified.is_empty() {
                let end = self.verified.start + buf.remaining().min(self.verified.len());
                buf.put_slice(&self.read_raw[self.verified.start..end]);
                self.verified.start = end;
                // Snell uses one authenticated record per UDP datagram.
                if buf.remaining() == 0 || matches!(self.format, StreamFormat::Snell) {
                    return Ok(());
                }
            }
            let avail = self.read_raw_end - self.read_raw_pos;
            match &mut self.read_state {
                ReadState::Salt => {
                    let salt_len = self.salt_len();
                    if avail < salt_len {
                        return Ok(());
                    }
                    let end = self.read_raw_pos + salt_len;
                    self.read_state = ReadState::Records {
                        aead: self.session_cipher(&self.read_raw[self.read_raw_pos..end])?,
                        nonce: [0; MAX_NONCE_SIZE],
                        payload_len: None,
                    };
                    self.read_raw_pos = end;
                }
                ReadState::Response2022 { request_salt } => {
                    let salt_len = request_salt.len();
                    let header_len = salt_len + (1 + 8 + salt_len + 2) + TAG_SIZE;
                    if avail < header_len {
                        return Ok(());
                    }
                    let hdr_start = self.read_raw_pos + salt_len;
                    let salt = &self.read_raw[self.read_raw_pos..hdr_start];
                    let key = self.kind.derive_subkey(&self.master_key, salt);
                    let aead = AeadInstance::new(self.kind, &key);
                    let mut nonce = [0; MAX_NONCE_SIZE];
                    let hdr_end = self.read_raw_pos + header_len;
                    let plain_len = aead
                        .open_in_place(&nonce, &mut self.read_raw[hdr_start..hdr_end])
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                    let header = &self.read_raw[hdr_start..hdr_start + plain_len];
                    let epoch = u64::from_be_bytes(header[1..9].try_into().unwrap());
                    if header[0] != 1
                        || &header[9..9 + salt_len] != request_salt.as_slice()
                        || epoch.abs_diff(unix_timestamp()?) > SS2022_TIMESTAMP_TOLERANCE
                    {
                        self.read_raw_pos = hdr_end;
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid Shadowsocks 2022 response header",
                        ));
                    }
                    let length = u16::from_be_bytes(header[9 + salt_len..].try_into().unwrap());
                    self.read_raw_pos = hdr_end;
                    increment_nonce_le(&mut nonce);
                    self.read_state = ReadState::Records {
                        aead,
                        nonce,
                        payload_len: (length != 0).then_some(length),
                    };
                }
                ReadState::Records {
                    aead,
                    nonce,
                    payload_len,
                } => {
                    let needed = usize::from(payload_len.unwrap_or(2)) + TAG_SIZE;
                    if avail < needed {
                        return Ok(());
                    }
                    let start = self.read_raw_pos;
                    let end = start + needed;
                    self.read_raw_pos = end;
                    let plain_len = aead
                        .open_in_place(nonce, &mut self.read_raw[start..end])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    increment_nonce_le(nonce);
                    if payload_len.take().is_some() {
                        self.verified = start..start + plain_len;
                    } else {
                        let mut size =
                            u16::from_be_bytes([self.read_raw[start], self.read_raw[start + 1]]);
                        if !self.kind.is_ss2022() {
                            size &= MAX_CHUNK_SIZE as u16;
                        }
                        if !matches!(self.format, StreamFormat::Sing) && size == 0 {
                            return Err(io::Error::new(io::ErrorKind::InvalidData, ZeroChunk));
                        }
                        *payload_len = Some(size);
                    }
                }
            }
        }
    }
}

impl<IO: AsyncRead + Unpin> SsStream<IO> {
    /// Accepts a classic request using the embedded Shadowsocks record reader.
    pub async fn accept_embedded(
        io: IO,
        kind: SsCipherKind,
        key: &[u8],
    ) -> io::Result<(Self, SocksAddr)> {
        if kind.is_ss2022() || key.len() != kind.key_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid embedded Shadowsocks stream cipher or key",
            ));
        }
        let mut stream = Self::embedded(io, kind, key.to_vec());
        let target = SocksAddr::read_async(&mut stream).await?;
        Ok((stream, target))
    }

    /// Accepts a legacy AEAD request and returns the target and matching master key's index.
    pub async fn accept_aead(
        mut io: IO,
        kind: SsCipherKind,
        keys: &[impl AsRef<[u8]>],
    ) -> io::Result<(Self, SocksAddr, usize)> {
        let salt_len = kind.key_len();
        if kind.is_ss2022()
            || keys.is_empty()
            || keys.iter().any(|key| key.as_ref().len() != salt_len)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid legacy Shadowsocks stream cipher or keys",
            ));
        }

        let mut header = vec![0; salt_len + 2 + TAG_SIZE];
        io.read_exact(&mut header).await?;
        let (salt, encrypted_length) = header.split_at(salt_len);
        let mut nonce = [0; MAX_NONCE_SIZE];
        let (index, aead, length) = keys
            .iter()
            .enumerate()
            .find_map(|(index, key)| {
                let aead = AeadInstance::new(kind, &kind.derive_subkey(key.as_ref(), salt));
                let mut length: [u8; 2 + TAG_SIZE] = encrypted_length.try_into().unwrap();
                aead.open_in_place(&nonce, &mut length).ok()?;
                Some((index, aead, u16::from_be_bytes([length[0], length[1]])))
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, SsError::DecryptFailed))?;

        if usize::from(length) > MAX_CHUNK_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Shadowsocks request chunk length",
            ));
        }
        increment_nonce_le(&mut nonce);
        let mut stream = Self::new(io, kind, keys[index].as_ref().to_vec());
        stream.read_state = ReadState::Records {
            aead,
            nonce,
            payload_len: Some(length),
        };
        let target = SocksAddr::read_async(&mut stream).await?;
        Ok((stream, target, index))
    }
}

impl<IO: AsyncWrite + Unpin> SsStream<IO> {
    /// Sends the client preface and returns a stream for the authenticated response and relay.
    pub async fn connect(
        io: IO,
        kind: SsCipherKind,
        master_key: Vec<u8>,
        identities: &[Vec<u8>],
        target: &SocksAddr,
    ) -> io::Result<Self> {
        if master_key.len() != kind.key_len()
            || identities.iter().any(|key| key.len() != kind.key_len())
            || (!identities.is_empty() && !kind.supports_ss2022_identities())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Shadowsocks stream keys",
            ));
        }
        let mut stream = Self::new(io, kind, master_key);
        if !kind.is_ss2022() {
            stream.write_all(&target.to_bytes()?).await?;
            stream.flush().await?;
            return Ok(stream);
        }

        let mut salt = vec![0; kind.key_len()];
        rand::rng().fill(salt.as_mut_slice());
        let mut address = target.to_bytes()?;
        let padding = rand::rng().random_range(1..=SS2022_MAX_PADDING);
        address.reserve_exact(2 + padding);
        address.extend_from_slice(&(padding as u16).to_be_bytes());
        address.resize(address.len() + padding, 0);
        let mut request = Vec::with_capacity(
            salt.len() + identities.len() * 16 + 11 + address.len() + 2 * TAG_SIZE,
        );
        request.extend_from_slice(&salt);
        for (identity, next) in identities.iter().zip(
            identities
                .iter()
                .skip(1)
                .map(Vec::as_slice)
                .chain([stream.master_key.as_slice()]),
        ) {
            let key = derive_2022_key(SS2022_IDENTITY_KEY, identity, &salt);
            let hash = blake3::hash(next);
            let header =
                AesHeaderCipher::new(&key).encrypt(hash.as_bytes()[..16].try_into().unwrap());
            request.extend_from_slice(&header);
        }

        let mut header = [0; 11];
        header[1..9].copy_from_slice(&unix_timestamp()?.to_be_bytes());
        header[9..].copy_from_slice(&(address.len() as u16).to_be_bytes());
        let key = kind.derive_subkey(&stream.master_key, &salt);
        let cipher = AeadInstance::new(kind, &key);
        let mut nonce = [0; MAX_NONCE_SIZE];
        cipher.seal_into(&nonce, &header, &mut request);
        increment_nonce_le(&mut nonce);
        cipher.seal_into(&nonce, &address, &mut request);
        increment_nonce_le(&mut nonce);

        stream.io.write_all(&request).await?;
        stream.io.flush().await?;
        stream.write_aead = Some(cipher);
        stream.write_nonce = nonce;
        stream.read_state = ReadState::Response2022 { request_salt: salt };
        Ok(stream)
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for SsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 || this.eof {
            return Poll::Ready(Ok(()));
        }
        let filled = buf.filled().len();
        loop {
            if this.read_error.is_none() {
                this.read_error = this.process_read_buffer(buf).err();
                // A later bad tag must not discard an already verified prefix.
                if buf.filled().len() != filled {
                    return Poll::Ready(Ok(()));
                }
            }
            if let Some(error) = this.read_error.take() {
                this.eof = !matches!(this.format, StreamFormat::Snell)
                    || !error.get_ref().is_some_and(|cause| cause.is::<ZeroChunk>());
                return Poll::Ready(Err(error));
            }
            let window = if this.kind.is_ss2022() {
                usize::from(u16::MAX) + TAG_SIZE
            } else {
                64 * 1024
            };
            if this.read_raw.len() < window {
                this.read_raw = vec![0; window];
            }
            if this.read_raw_pos == this.read_raw_end {
                this.read_raw_pos = 0;
                this.read_raw_end = 0;
            } else if this.read_raw_pos > 0 && this.read_raw.len() - this.read_raw_end < 16 * 1024 {
                this.read_raw
                    .copy_within(this.read_raw_pos..this.read_raw_end, 0);
                this.read_raw_end -= this.read_raw_pos;
                this.read_raw_pos = 0;
            }
            let mut rbuf = ReadBuf::new(&mut this.read_raw[this.read_raw_end..]);
            match Pin::new(&mut this.io).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        if this.read_raw_pos < this.read_raw_end
                            || matches!(
                                this.read_state,
                                ReadState::Records {
                                    payload_len: Some(_),
                                    ..
                                }
                            )
                        {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated Shadowsocks stream frame",
                            )));
                        }
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.read_raw_end += n;
                }
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> SsStream<IO> {
    pub(crate) async fn write_initial_salt(&mut self) -> io::Result<()> {
        self.init_writer()?;
        self.flush().await
    }

    /// For an established AEAD client, receive a TCP batch directly into
    /// payload slots, leaving space for the authenticated lengths and tags.
    /// Start with a single small record; only grow after filling it. Both
    /// window limits include framing. `None` leaves both streams untouched.
    pub fn poll_tcp_upload(
        &mut self,
        cx: &mut Context<'_>,
        src: &tokio::net::TcpStream,
        initial_window: usize,
        max_window: usize,
    ) -> Option<Poll<io::Result<usize>>> {
        const HEADER: usize = 2 + TAG_SIZE;
        const OVERHEAD: usize = HEADER + TAG_SIZE;
        // Keep full payloads a whole number of cipher blocks without
        // exceeding a 0x3fff-byte relay slot, including both tags.
        const PAYLOAD: usize = (MAX_CHUNK_SIZE - OVERHEAD) / 64 * 64;
        const RECORD: usize = PAYLOAD + OVERHEAD;
        // Two records fit in 32 KiB, including the length fields and tags.
        // Leave low-memory streams at a single record.
        let initial = initial_window.min(max_window).min(RECORD);
        if initial <= OVERHEAD
            || !matches!(self.format, StreamFormat::Sing)
            || self.response_request_salt.is_some()
            || !matches!(self.write_aead, Some(AeadInstance::Ring(_)))
        {
            return None;
        }
        if !self.write_pending.is_empty() {
            match self.poll_drain(cx, 0) {
                Poll::Ready(Ok(_)) => {}
                pending => return Some(pending),
            }
        }
        let limit = if max_window >= 2 * RECORD {
            2 * RECORD
        } else {
            max_window.min(RECORD)
        };
        // Draining leaves the previous end intact. Once promoted, keep the
        // large window even when a short read or backpressure interrupts it.
        let window = if self.write_pending.end >= initial || self.write_buf.len() >= limit {
            limit
        } else {
            initial
        };
        let n = loop {
            match src.poll_read_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Pending => return Some(Poll::Pending),
                Poll::Ready(Err(error)) => return Some(Poll::Ready(Err(error))),
            }
            if self.write_buf.len() < window {
                // No queued bytes survive promotion; don't copy the old window.
                if self.write_buf.capacity() < window {
                    self.write_buf = vec![0; window];
                } else {
                    self.write_buf.resize(window, 0);
                }
            }
            let buf = &mut self.write_buf[..window];
            let read = if window <= RECORD {
                src.try_read(&mut buf[HEADER..window - TAG_SIZE])
            } else {
                let (first, second) = buf.split_at_mut(RECORD);
                src.try_read_vectored(&mut [
                    IoSliceMut::new(&mut first[HEADER..HEADER + PAYLOAD]),
                    IoSliceMut::new(&mut second[HEADER..HEADER + PAYLOAD]),
                ])
            };
            match read {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Ok(n) if n != 0 => break n,
                result => return Some(Poll::Ready(result)),
            }
        };
        let Some(AeadInstance::Ring(key)) = &self.write_aead else {
            unreachable!()
        };
        let wire_len = n + n.div_ceil(PAYLOAD) * OVERHEAD;
        for record in self.write_buf[..wire_len].chunks_mut(RECORD) {
            let (header, body) = record.split_at_mut(HEADER);
            let size = body.len() - TAG_SIZE;
            header[..2].copy_from_slice(&(size as u16).to_be_bytes());
            for field in [header, body] {
                let (data, tag) = field.split_at_mut(field.len() - TAG_SIZE);
                let sealed = AeadInstance::seal_ring(key, &self.write_nonce, data);
                tag.copy_from_slice(sealed.as_ref());
                increment_nonce_le(&mut self.write_nonce);
            }
        }
        self.write_pending = 0..wire_len;
        Some(self.poll_drain(cx, n))
    }

    // Once a batch is accepted, Pending leaves its ciphertext queued for the next drain.
    fn poll_drain(&mut self, cx: &mut Context<'_>, accepted: usize) -> Poll<io::Result<usize>> {
        while !self.write_pending.is_empty() {
            match Pin::new(&mut self.io).poll_write(cx, &self.write_buf[self.write_pending.clone()])
            {
                Poll::Pending if accepted != 0 => return Poll::Ready(Ok(accepted)),
                Poll::Ready(Err(e)) if accepted != 0 => {
                    self.write_pending = 0..0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    if accepted != 0 {
                        self.write_pending = 0..0;
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying SS stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pending.start += n,
                other => return other,
            }
        }
        Poll::Ready(Ok(accepted))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for SsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.write_pending.is_empty() {
            std::task::ready!(this.poll_drain(cx, 0))?;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let max_chunk = if this.kind.is_ss2022() {
            u16::MAX as usize
        } else {
            MAX_CHUNK_SIZE
        };
        let max_batch = if matches!(this.format, StreamFormat::Snell) {
            max_chunk
        } else {
            64 * 1024
        };
        let accepted = buf.len().min(max_batch);
        let mut wire_len = accepted + accepted.div_ceil(max_chunk) * (2 + 2 * TAG_SIZE);
        if this.write_aead.is_none() {
            wire_len += this.salt_len();
            if let Some(salt) = &this.response_request_salt {
                wire_len += 9 + salt.len();
            }
        }
        this.write_buf.clear();
        this.write_buf.reserve_exact(wire_len);
        this.init_writer()?;
        let aead = this.write_aead.as_ref().expect("initialized above");
        for chunk in buf[..accepted].chunks(max_chunk) {
            let length = (chunk.len() as u16).to_be_bytes();
            if let Some(request_salt) = this.response_request_salt.take() {
                let mut header = [0u8; 11 + 32];
                let hdr_len = 11 + request_salt.len();
                header[0] = 1;
                header[1..9].copy_from_slice(&unix_timestamp()?.to_be_bytes());
                header[9..9 + request_salt.len()].copy_from_slice(&request_salt);
                header[9 + request_salt.len()..hdr_len].copy_from_slice(&length);
                aead.seal_into(&this.write_nonce, &header[..hdr_len], &mut this.write_buf);
            } else {
                aead.seal_into(&this.write_nonce, &length, &mut this.write_buf);
            }
            increment_nonce_le(&mut this.write_nonce);
            aead.seal_into(&this.write_nonce, chunk, &mut this.write_buf);
            increment_nonce_le(&mut this.write_nonce);
        }
        this.write_pending = 0..this.write_buf.len();
        this.poll_drain(cx, accepted)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_drain(cx, 0))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.write_pending.is_empty()
            && let Poll::Pending = Pin::new(&mut *this).poll_flush(cx)?
        {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

pub(crate) fn md5_rfc1321(msg: &[u8]) -> [u8; 16] {
    use md5::{Digest, Md5};
    Md5::digest(msg).into()
}

#[cfg(test)]
mod tests {
    use std::io;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::{AeadInstance, MAX_NONCE_SIZE, increment_nonce_le, unix_timestamp};
    use crate::shadowsocks::{
        SsCipherKind, SsStream, decrypt_udp_packet, encrypt_udp_packet, md5_rfc1321,
    };
    use crate::socks5::SocksAddr;

    #[test]
    fn md5_vector_matches_rfc1321() {
        assert_eq!(
            hex::encode(md5_rfc1321(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[tokio::test]
    async fn shadowsocks_stream_and_legacy_udp_roundtrip() {
        for (cipher_name, password) in [
            ("aes-128-gcm", "secret-pass"),
            ("aes-256-gcm", "secret-pass"),
            ("chacha20-ietf-poly1305", "secret-pass"),
        ] {
            let kind = SsCipherKind::parse(cipher_name).unwrap();
            let key = kind.derive_master_key(password).unwrap();

            let target = SocksAddr::Domain("example.com".to_string(), 53);
            let enc = encrypt_udp_packet(kind, &key, &target, b"udp-payload").unwrap();
            let (dec_addr, dec_payload) = decrypt_udp_packet(kind, &key, &enc).unwrap();
            assert_eq!(dec_addr, target);
            assert_eq!(dec_payload, b"udp-payload");

            // Stream roundtrip (larger than MAX_CHUNK_SIZE to exercise multi-chunk nonce increment)
            let (c, s) = tokio::io::duplex(64 * 1024);
            let k_srv = key.clone();
            let srv = tokio::spawn(async move {
                let mut ss = SsStream::new(s, kind, k_srv);
                let mut buf = vec![0u8; 20_000];
                ss.read_exact(&mut buf).await.unwrap();
                ss.write_all(&buf).await.unwrap();
                ss.flush().await.unwrap();
            });

            let mut client = SsStream::new(c, kind, key);
            let msg = vec![0xABu8; 20_000];
            client.write_all(&msg).await.unwrap();
            client.flush().await.unwrap();
            let mut back = vec![0u8; 20_000];
            client.read_exact(&mut back).await.unwrap();
            assert_eq!(back, msg);
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn vectored_tcp_upload_preserves_record_order_across_partial_writes() {
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut client = client.unwrap();
        let (src, _) = accepted.unwrap();
        let (send, recv) = tokio::io::duplex(997);
        let kind = SsCipherKind::Aes256Gcm;
        let mut sender = SsStream::new(send, kind, vec![42; 32]);
        let mut receiver = SsStream::new(recv, kind, vec![42; 32]);
        let data: Vec<_> = (0..140_003).map(|i| (i % 251) as u8).collect();
        let feed = async {
            client.write_all(&data).await.unwrap();
            client.shutdown().await.unwrap();
        };
        let relay = async {
            sender.write_all(b"prefix").await.unwrap();
            let mut total = 0;
            loop {
                let n = std::future::poll_fn(|cx| {
                    sender
                        .poll_tcp_upload(cx, &src, 4096, 4 * super::MAX_CHUNK_SIZE)
                        .unwrap()
                })
                .await
                .unwrap();
                if n == 0 {
                    break;
                }
                total += n;
            }
            assert_eq!(total, data.len());
            sender.write_all(b"suffix").await.unwrap();
            sender.shutdown().await.unwrap();
        };
        let mut received = Vec::new();
        let (_, _, read) = tokio::join!(feed, relay, receiver.read_to_end(&mut received));
        assert_eq!(read.unwrap(), data.len() + 12);
        assert_eq!(&received[..6], b"prefix");
        assert_eq!(&received[6..6 + data.len()], &data);
        assert_eq!(&received[6 + data.len()..], b"suffix");
    }

    #[tokio::test]
    async fn tcp_upload_interleaves_short_reads_and_ordinary_writes_before_source_eof() {
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut client = client.unwrap();
        let (src, _) = accepted.unwrap();
        let (send, recv) = tokio::io::duplex(1);
        let kind = SsCipherKind::Aes256Gcm;
        let key = vec![42; 32];
        let target = SocksAddr::parse_host_port("127.0.0.1", 443);
        let upload = async {
            let mut ss = SsStream::connect(send, kind, key.clone(), &[], &target)
                .await
                .unwrap();
            // The source stays open, and every write leaves queued ciphertext.
            // Neither switching writers nor shutdown may lose or replay a tail.
            for byte in b"ac" {
                client.write_all(&[*byte]).await.unwrap();
                let n = std::future::poll_fn(|cx| {
                    ss.poll_tcp_upload(cx, &src, 4096, super::MAX_CHUNK_SIZE)
                        .unwrap()
                })
                .await
                .unwrap();
                assert_eq!(n, 1);
                if *byte == b'a' {
                    ss.write_all(b"b").await.unwrap();
                }
            }
            ss.shutdown().await.unwrap();
        };
        let receive = async {
            let (mut ss, address, _) =
                SsStream::accept_aead(recv, kind, std::slice::from_ref(&key))
                    .await
                    .unwrap();
            assert_eq!(address, target);
            let mut bytes = Vec::new();
            ss.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"abc");
        };
        tokio::join!(upload, receive);
    }

    #[tokio::test]
    async fn short_reads_return_only_the_verified_prefix_before_a_bad_tag() {
        let kind = SsCipherKind::Aes128Gcm;
        let key = vec![0x23; kind.key_len()];
        let mut sender = SsStream::new(Vec::new(), kind, key.clone());
        sender.write_all(b"prefix").await.unwrap();
        sender.write_all(b"second").await.unwrap();
        sender.write_all(b"invalid").await.unwrap();
        sender.flush().await.unwrap();
        *sender.io.last_mut().unwrap() ^= 1;

        let mut receiver = SsStream::new(sender.io.as_slice(), kind, key);
        let mut buf = [0; 32];
        assert_eq!(receiver.read(&mut buf[..3]).await.unwrap(), 3);
        assert_eq!(receiver.read(&mut buf[3..]).await.unwrap(), 9);
        assert_eq!(&buf[..12], b"prefixsecond");
        assert_eq!(
            receiver.read(&mut buf[12..]).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(receiver.read(&mut buf[12..]).await.unwrap(), 0);
        assert_eq!(&buf[12..], &[0; 20]);
    }

    #[tokio::test]
    async fn embedded_aead_masks_length_and_delivers_buffered_data_before_zero_chunk() {
        let kind = SsCipherKind::parse_embedded_aead("AEAD_AES_128_GCM").unwrap();
        let key = kind.derive_master_key("fixture").unwrap();
        let salt = vec![0x51; kind.key_len()];
        let aead = AeadInstance::new(kind, &kind.derive_subkey(&key, &salt));
        let target = SocksAddr::parse_host_port("127.0.0.1", 8080);
        let mut plain = target.to_bytes().unwrap();
        plain.extend_from_slice(b"payload");
        let mut nonce = [0; MAX_NONCE_SIZE];
        let mut wire = salt;
        let length = 0x8000 | plain.len() as u16;
        wire.extend(aead.seal(&nonce, &length.to_be_bytes()));
        increment_nonce_le(&mut nonce);
        wire.extend(aead.seal(&nonce, &plain));
        increment_nonce_le(&mut nonce);
        wire.extend(aead.seal(&nonce, &0_u16.to_be_bytes()));

        let (mut stream, accepted) = SsStream::accept_embedded(wire.as_slice(), kind, &key)
            .await
            .unwrap();
        assert_eq!(accepted, target);
        let mut data = [0; 7];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"payload");
        assert_eq!(
            stream.read_u8().await.unwrap_err().to_string(),
            "zero chunk"
        );
    }

    #[tokio::test]
    async fn legacy_aead_accept_selects_the_key_and_preserves_the_first_payload() {
        let kind = SsCipherKind::Chacha20IetfPoly1305;
        let keys = [
            kind.derive_master_key("first").unwrap(),
            kind.derive_master_key("second").unwrap(),
        ];
        let target = SocksAddr::parse_host_port("localhost", 8080);
        let address = target.to_bytes().unwrap();
        let (client, server) = tokio::io::duplex(7);
        let mut client = SsStream::new(client, kind, keys[1].clone());

        let server = tokio::spawn(async move {
            let (mut server, received_target, key_index) =
                SsStream::accept_aead(server, kind, &keys).await.unwrap();
            assert_eq!(key_index, 1);
            assert_eq!(received_target, target);
            let mut payload = [0; 9];
            server.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"firstnext");
            server.write_all(b"reply").await.unwrap();
            server.flush().await.unwrap();
        });
        client.write_all(&address[..5]).await.unwrap();
        let mut rest = address[5..].to_vec();
        rest.extend_from_slice(b"first");
        client.write_all(&rest).await.unwrap();
        client.write_all(b"next").await.unwrap();
        client.flush().await.unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn shadowsocks_2022_validates_the_response_before_relaying_its_first_chunk() {
        let key = vec![0x55; 16];
        let kind = SsCipherKind::Blake3Aes128Gcm;
        let target = SocksAddr::parse_host_port("127.0.0.1", 80);
        let payload = vec![0x93; 20_000];
        for valid_salt in [true, false] {
            let (client, mut server) = tokio::io::duplex(65_536);
            let mut client = SsStream::connect(client, kind, key.clone(), &[], &target)
                .await
                .unwrap();
            let mut request_salt = [0; 16];
            server.read_exact(&mut request_salt).await.unwrap();
            if !valid_salt {
                request_salt[0] ^= 1;
            }
            let salt = [0x42; 16];
            let cipher = AeadInstance::new(kind, &kind.derive_subkey(&key, &salt));
            let mut header = vec![1];
            header.extend_from_slice(&unix_timestamp().unwrap().to_be_bytes());
            header.extend_from_slice(&request_salt);
            header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            let mut nonce = [0; MAX_NONCE_SIZE];
            server.write_all(&salt).await.unwrap();
            server
                .write_all(&cipher.seal(&nonce, &header))
                .await
                .unwrap();
            increment_nonce_le(&mut nonce);
            server
                .write_all(&cipher.seal(&nonce, &payload))
                .await
                .unwrap();

            let mut received = vec![0; payload.len()];
            let result = client.read_exact(&mut received).await;
            if valid_salt {
                result.unwrap();
                assert_eq!(received, payload);
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                assert!(received.iter().all(|&byte| byte == 0));
            }
        }
    }
}
