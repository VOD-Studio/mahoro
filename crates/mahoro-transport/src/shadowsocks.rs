//! Shadowsocks AEAD and Shadowsocks 2022 stream and packet framing.
//!
//! Ported from `reference/mihomo/transport/shadowsocks/{core,shadowaead}/`.

use std::fmt;
use std::io;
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
            hkdf_sha1(salt, master_key, SS_SUBKEY_INFO, key_len)
        }
    }
}

fn derive_2022_key(context: &str, key: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut material = Vec::with_capacity(key.len() + salt.len());
    material.extend_from_slice(key);
    material.extend_from_slice(salt);
    blake3::derive_key(context, &material)[..key.len()].to_vec()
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

    #[inline]
    fn seal_into(&self, nonce: &[u8], plaintext: &[u8], out: &mut Vec<u8>) {
        match self {
            Self::Ring(key) => {
                let start = out.len();
                out.extend_from_slice(plaintext);
                let ring_nonce =
                    RingNonce::try_assume_unique_for_key(&nonce[..12]).expect("12-byte AEAD nonce");
                let tag = key
                    .seal_in_place_separate_tag(ring_nonce, Aad::empty(), &mut out[start..])
                    .expect("ring AEAD encrypt");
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
    ChunkLen {
        aead: AeadInstance,
        nonce: [u8; MAX_NONCE_SIZE],
    },
    ChunkBody {
        aead: AeadInstance,
        nonce: [u8; MAX_NONCE_SIZE],
        payload_len: usize,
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
    read_plain: Vec<u8>,
    read_plain_pos: usize,
    read_error: Option<io::Error>,
    eof: bool,
    write_aead: Option<AeadInstance>,
    response_request_salt: Option<Vec<u8>>,
    write_nonce: [u8; MAX_NONCE_SIZE],
    write_buf: Vec<u8>,
    write_pos: usize,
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
            read_plain: Vec::new(),
            read_plain_pos: 0,
            read_error: None,
            eof: false,
            write_aead: None,
            response_request_salt: None,
            write_nonce: [0u8; MAX_NONCE_SIZE],
            write_buf: Vec::new(),
            write_pos: 0,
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
            let mut salt = vec![0u8; self.salt_len()];
            rand::rng().fill(salt.as_mut_slice());
            self.write_aead = Some(self.session_cipher(&salt)?);
            self.write_buf.extend_from_slice(&salt);
            self.write_nonce = [0; MAX_NONCE_SIZE];
        }
        Ok(())
    }

    pub(crate) fn queue_zero_chunk(&mut self) -> io::Result<()> {
        self.init_writer()?;
        let aead = self
            .write_aead
            .as_ref()
            .expect("initialized by init_writer");
        // An empty embedded record has an encrypted length but no payload tag.
        aead.seal_into(&self.write_nonce, &[0; 2], &mut self.write_buf);
        increment_nonce_le(&mut self.write_nonce);
        Ok(())
    }

    fn process_read_buffer(&mut self) -> io::Result<()> {
        loop {
            let avail = self.read_raw_end - self.read_raw_pos;
            match &mut self.read_state {
                ReadState::Salt => {
                    let salt_len = self.salt_len();
                    if avail < salt_len {
                        return Ok(());
                    }
                    let mut salt = [0u8; 32];
                    salt[..salt_len].copy_from_slice(
                        &self.read_raw[self.read_raw_pos..self.read_raw_pos + salt_len],
                    );
                    self.read_raw_pos += salt_len;
                    self.read_state = ReadState::ChunkLen {
                        aead: self.session_cipher(&salt[..salt_len])?,
                        nonce: [0u8; MAX_NONCE_SIZE],
                    };
                }
                ReadState::Response2022 { request_salt } => {
                    let salt_len = request_salt.len();
                    let header_len = salt_len + (1 + 8 + salt_len + 2) + TAG_SIZE;
                    if avail < header_len {
                        return Ok(());
                    }
                    let mut salt = [0u8; 32];
                    salt[..salt_len].copy_from_slice(
                        &self.read_raw[self.read_raw_pos..self.read_raw_pos + salt_len],
                    );
                    let key = self.kind.derive_subkey(&self.master_key, &salt[..salt_len]);
                    let aead = AeadInstance::new(self.kind, &key);
                    let mut nonce = [0; MAX_NONCE_SIZE];
                    let hdr_start = self.read_raw_pos + salt_len;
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
                    let payload_len =
                        u16::from_be_bytes(header[9 + salt_len..].try_into().unwrap()) as usize;
                    self.read_raw_pos = hdr_end;
                    increment_nonce_le(&mut nonce);
                    self.read_state = if payload_len == 0 {
                        ReadState::ChunkLen { aead, nonce }
                    } else {
                        ReadState::ChunkBody {
                            aead,
                            nonce,
                            payload_len,
                        }
                    };
                }
                ReadState::ChunkLen { aead, nonce } => {
                    let needed = 2 + TAG_SIZE;
                    if avail < needed {
                        return Ok(());
                    }
                    let start = self.read_raw_pos;
                    let end = start + needed;
                    self.read_raw_pos = end;
                    aead.open_in_place(nonce, &mut self.read_raw[start..end])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    increment_nonce_le(nonce);
                    let size = u16::from_be_bytes([self.read_raw[start], self.read_raw[start + 1]])
                        as usize;
                    let payload_len = if self.kind.is_ss2022() {
                        size
                    } else {
                        size & MAX_CHUNK_SIZE
                    };
                    if !matches!(self.format, StreamFormat::Sing) && payload_len == 0 {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, ZeroChunk));
                    }
                    let next_nonce = *nonce;
                    // Transition state by swapping placeholder
                    let prev = std::mem::replace(&mut self.read_state, ReadState::Salt);
                    if let ReadState::ChunkLen { aead, .. } = prev {
                        self.read_state = ReadState::ChunkBody {
                            aead,
                            nonce: next_nonce,
                            payload_len,
                        };
                    }
                }
                ReadState::ChunkBody {
                    aead,
                    nonce,
                    payload_len,
                } => {
                    let needed = *payload_len + TAG_SIZE;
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
                    self.read_plain
                        .extend_from_slice(&self.read_raw[start..start + plain_len]);
                    let next_nonce = *nonce;
                    let prev = std::mem::replace(&mut self.read_state, ReadState::Salt);
                    if let ReadState::ChunkBody { aead, .. } = prev {
                        self.read_state = ReadState::ChunkLen {
                            aead,
                            nonce: next_nonce,
                        };
                    }
                    // Snell uses one authenticated record per UDP datagram.
                    if matches!(self.format, StreamFormat::Snell) {
                        return Ok(());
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
                let length = aead.open(&nonce, encrypted_length).ok()?;
                Some((index, aead, length))
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, SsError::DecryptFailed))?;

        let payload_len = usize::from(u16::from_be_bytes([length[0], length[1]]));
        if payload_len > MAX_CHUNK_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Shadowsocks request chunk length",
            ));
        }
        increment_nonce_le(&mut nonce);
        let mut stream = Self::new(io, kind, keys[index].as_ref().to_vec());
        stream.read_state = ReadState::ChunkBody {
            aead,
            nonce,
            payload_len,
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
        let mut request = salt.clone();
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

        let mut address = target.to_bytes()?;
        let padding = rand::rng().random_range(1..=SS2022_MAX_PADDING);
        address.extend_from_slice(&(padding as u16).to_be_bytes());
        address.resize(address.len() + padding, 0);
        let mut header = [0; 11];
        header[1..9].copy_from_slice(&unix_timestamp()?.to_be_bytes());
        header[9..].copy_from_slice(&(address.len() as u16).to_be_bytes());
        let key = kind.derive_subkey(&stream.master_key, &salt);
        let cipher = AeadInstance::new(kind, &key);
        let mut nonce = [0; MAX_NONCE_SIZE];
        request.extend_from_slice(&cipher.seal(&nonce, &header));
        increment_nonce_le(&mut nonce);
        request.extend_from_slice(&cipher.seal(&nonce, &address));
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
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.read_plain_pos < this.read_plain.len() {
                let avail = this.read_plain.len() - this.read_plain_pos;
                let to_copy = buf.remaining().min(avail);
                buf.put_slice(&this.read_plain[this.read_plain_pos..this.read_plain_pos + to_copy]);
                this.read_plain_pos += to_copy;
                if this.read_plain_pos == this.read_plain.len() {
                    this.read_plain.clear();
                    this.read_plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if let Some(error) = this.read_error.take() {
                this.eof = !matches!(this.format, StreamFormat::Snell)
                    || !error.get_ref().is_some_and(|cause| cause.is::<ZeroChunk>());
                return Poll::Ready(Err(error));
            }
            if this.read_raw_pos < this.read_raw_end {
                this.read_error = this.process_read_buffer().err();
                if this.read_plain_pos < this.read_plain.len() || this.read_error.is_some() {
                    continue;
                }
            }
            if this.read_raw.is_empty() {
                this.read_raw.resize(64 * 1024, 0);
            }
            if this.read_raw_pos == this.read_raw_end {
                this.read_raw_pos = 0;
                this.read_raw_end = 0;
            } else if this.read_raw.len() - this.read_raw_end < 16 * 1024 {
                if this.read_raw_pos > 0 {
                    this.read_raw
                        .copy_within(this.read_raw_pos..this.read_raw_end, 0);
                    this.read_raw_end -= this.read_raw_pos;
                    this.read_raw_pos = 0;
                }
                if this.read_raw.len() - this.read_raw_end < 16 * 1024 {
                    this.read_raw.resize(this.read_raw_end + 32 * 1024, 0);
                }
            }
            let mut rbuf = ReadBuf::new(&mut this.read_raw[this.read_raw_end..]);
            match Pin::new(&mut this.io).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        if this.read_raw_pos < this.read_raw_end
                            || matches!(this.read_state, ReadState::ChunkBody { .. })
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
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for SsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying SS stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        this.init_writer()?;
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
        let chunks_est = accepted.div_ceil(max_chunk);
        this.write_buf
            .reserve(accepted + chunks_est * (2 + 2 * TAG_SIZE) + 64);

        let aead = this.write_aead.as_ref().expect("initialized above");
        let mut offset = 0usize;
        while offset < accepted {
            let chunk_len = (accepted - offset).min(max_chunk);
            let length = (chunk_len as u16).to_be_bytes();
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
            aead.seal_into(
                &this.write_nonce,
                &buf[offset..offset + chunk_len],
                &mut this.write_buf,
            );
            increment_nonce_le(&mut this.write_nonce);
            offset += chunk_len;
        }

        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Ready(Ok(accepted)),
                Poll::Ready(Err(e)) => {
                    this.write_buf.clear();
                    this.write_pos = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying SS stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying SS stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len()
            && let Poll::Pending = Pin::new(&mut *this).poll_flush(cx)?
        {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

/// RFC 5869 HKDF-SHA1 for Shadowsocks AEAD `ss-subkey` derivation (pure-Rust).
fn hkdf_sha1(salt: &[u8], ikm: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let prk = hmac_sha1(salt, ikm);
    let mut out = Vec::with_capacity(out_len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < out_len {
        let mut msg = Vec::with_capacity(t.len() + info.len() + 1);
        msg.extend_from_slice(&t);
        msg.extend_from_slice(info);
        msg.push(counter);
        let block = hmac_sha1(&prk, &msg);
        out.extend_from_slice(&block);
        t = block.to_vec();
        counter = counter.wrapping_add(1);
    }
    out.truncate(out_len);
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let h = sha1_raw(key);
        k[..20].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = sha1_raw(&inner);
    let mut outer = [0u8; 84];
    outer[..64].copy_from_slice(&opad);
    outer[64..84].copy_from_slice(&inner_hash);
    sha1_raw(&outer)
}

fn sha1_raw(msg: &[u8]) -> [u8; 20] {
    let mut h = [
        0x6745_2301u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    let mut padded = msg.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    let mut w = [0u32; 80];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Pure-Rust RFC 1321 MD5 (used for Shadowsocks `EVP_BytesToKey` and VMess UUID key derivation).
pub(crate) fn md5_rfc1321(msg: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    let bit_len = (msg.len() as u64).wrapping_mul(8);
    let mut padded = msg.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let mut m = [0u32; 16];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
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
