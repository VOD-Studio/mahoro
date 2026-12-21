//! VMess request and response headers, including legacy alterId, and stream and datagram framing.
//!
//! Ported from `reference/mihomo/transport/vmess/{header.go,aead.go,conn.go,user.go}`.

mod legacy;
mod server;

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, UNIX_EPOCH};

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit, KeyIvInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, Payload};
use cfb_mode::{BufDecryptor, BufEncryptor, Encryptor};
use hmac::{Hmac, Mac};
use md5::Md5;
use rand::RngExt;
use ring::aead::{Aad, LessSafeKey, Nonce as RingNonce, UnboundKey};
use sha2::{Digest, Sha256};
use shake::{ExtendableOutput, Shake128, Shake128Reader, Update, XofReader};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex;
use tokio_util::io::poll_read_buf;
use uuid::Uuid;

use crate::socks5::SocksAddr;
use crate::{fnv1a_32, packetaddr, shadowsocks::md5_rfc1321};

pub use server::VmessServer;
pub type VmessAeadServer = VmessServer;

const VMESS_UUID_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const ALTER_ID_SALT: &[u8] = b"16167dc8-16b6-4e6d-b8bb-65dd68113a81";
const ALTER_ID_RETRY_SALT: &[u8] = b"533eff8a-4113-4b10-b5ce-0f5d76b98cd2";

const KDF_SALT_VMESS_AEAD_KDF: &[u8] = b"VMess AEAD KDF";
const KDF_SALT_AUTH_ID_KEY: &[u8] = b"AES Auth ID Encryption";
const KDF_SALT_HEADER_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const KDF_SALT_HEADER_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
const KDF_SALT_HEADER_KEY: &[u8] = b"VMess Header AEAD Key";
const KDF_SALT_HEADER_IV: &[u8] = b"VMess Header AEAD Nonce";
const KDF_SALT_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const KDF_SALT_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const KDF_SALT_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
const KDF_SALT_RESP_IV: &[u8] = b"AEAD Resp Header IV";
const KDF_SALT_AUTH_LENGTH: &[u8] = b"auth_len";

pub const VERSION: u8 = 1;
pub const OPT_CHUNK_STREAM: u8 = 0x01;
const OPT_CHUNK_MASKING: u8 = 0x04;
const OPT_GLOBAL_PADDING: u8 = 0x08;
const OPT_AUTHENTICATED_LENGTH: u8 = 0x10;

pub const CMD_TCP: u8 = 1;
pub const CMD_UDP: u8 = 2;
pub const CMD_MUX: u8 = 3;

pub const ATYP_IPV4: u8 = 1;
pub const ATYP_DOMAIN: u8 = 2;
pub const ATYP_IPV6: u8 = 3;

/// Maximum VMess AEAD data chunk size (matches `chunkSize = 1 << 14`).
const CHUNK_SIZE: usize = 1 << 14;
const TAG_SIZE: usize = 16;
const LEGACY_CHECKSUM_SIZE: usize = 4;
const PADDING_MODULUS: u16 = 64;
const AUTH_WINDOW: Duration = Duration::from_secs(120);

/// VMess payload encryption mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VmessSecurity {
    Aes128Cfb = 1,
    Aes128Gcm = 3,
    Chacha20Poly1305 = 4,
    None = 5,
}

impl VmessSecurity {
    /// Parses a mihomo `cipher:` string.
    pub fn parse(s: &str) -> io::Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-128-cfb" => Ok(Self::Aes128Cfb),
            "chacha20-poly1305" => Ok(Self::Chacha20Poly1305),
            "none" | "zero" => Ok(Self::None),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported VMess security: {other}"),
            )),
        }
    }
}

/// Computes the 16-byte VMess command key `MD5(uuid || VMESS_UUID_SALT)`.
#[must_use]
pub fn command_key(uuid: Uuid) -> [u8; 16] {
    let mut input = Vec::with_capacity(16 + VMESS_UUID_SALT.len());
    input.extend_from_slice(uuid.as_bytes());
    input.extend_from_slice(VMESS_UUID_SALT);
    md5_rfc1321(&input)
}

fn next_alter_id(uuid: Uuid) -> [u8; 16] {
    let mut input = Vec::with_capacity(16 + ALTER_ID_SALT.len());
    input.extend_from_slice(uuid.as_bytes());
    input.extend_from_slice(ALTER_ID_SALT);
    loop {
        let derived = md5_rfc1321(&input);
        if derived != *uuid.as_bytes() {
            return derived;
        }
        input.extend_from_slice(ALTER_ID_RETRY_SALT);
    }
}

fn seal_legacy_request_header(
    uuid: Uuid,
    cmd_key: &[u8; 16],
    mut header: Vec<u8>,
    unix_secs: i64,
) -> Vec<u8> {
    let timestamp = unix_secs.to_be_bytes();
    let alter_id = next_alter_id(uuid);
    // INFALLIBLE: HMAC accepts this fixed-length key.
    let mut mac =
        <Hmac<Md5> as hmac::KeyInit>::new_from_slice(&alter_id).expect("valid HMAC-MD5 key length");
    Mac::update(&mut mac, &timestamp);
    let mut wire = mac.finalize().into_bytes().to_vec();
    let iv = legacy_header_iv(timestamp);
    Encryptor::<Aes128>::new(&(*cmd_key).into(), &iv.into()).encrypt(&mut header);
    wire.extend_from_slice(&header);
    wire
}

fn legacy_header_iv(timestamp: [u8; 8]) -> [u8; 16] {
    md5_rfc1321([timestamp; 4].as_flattened())
}

fn response_secret(input: &[u8; 16], legacy: bool) -> [u8; 16] {
    if legacy {
        md5_rfc1321(input)
    } else {
        Sha256::digest(input)[..16].try_into().expect("16 bytes")
    }
}

/// Recursive nested HMAC-SHA256 KDF matching `reference/mihomo/transport/vmess/header.go:kdf`.
///
/// Each path element wraps the previous hash primitive as an outer HMAC with block size 64.
#[must_use]
pub fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    fn eval_level(salts: &[&[u8]], data: &[u8]) -> [u8; 32] {
        let Some((&outer_key, rest)) = salts.split_last() else {
            return Sha256::digest(data).into();
        };
        let mut k = [0u8; 64];
        if outer_key.len() > 64 {
            let hashed = eval_level(rest, outer_key);
            k[..32].copy_from_slice(&hashed);
        } else {
            k[..outer_key.len()].copy_from_slice(outer_key);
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
        let inner_hash = eval_level(rest, &inner);

        let mut outer = [0u8; 96];
        outer[..64].copy_from_slice(&opad);
        outer[64..96].copy_from_slice(&inner_hash);
        eval_level(rest, &outer)
    }

    let mut salts = Vec::with_capacity(1 + path.len());
    salts.push(KDF_SALT_VMESS_AEAD_KDF);
    salts.extend_from_slice(path);
    eval_level(&salts, key)
}

/// Creates a 16-byte VMess AEAD AuthID (`AES-128-ECB(kdf_key, ts || rand || crc32)`).
#[must_use]
pub fn create_auth_id(cmd_key: &[u8; 16], unix_secs: i64) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[0..8].copy_from_slice(&unix_secs.to_be_bytes());
    rand::rng().fill(&mut block[8..12]);
    let crc = crc32_ieee(&block[0..12]);
    block[12..16].copy_from_slice(&crc.to_be_bytes());

    let enc_key: [u8; 16] = vmess_kdf(cmd_key, &[KDF_SALT_AUTH_ID_KEY])[..16]
        .try_into()
        .expect("16 bytes");
    let cipher = Aes128::new(&enc_key.into());
    cipher.encrypt_block((&mut block).into());
    block
}

/// Verifies and decodes an AuthID block, returning the UNIX timestamp if its CRC32 matches.
#[must_use]
pub fn verify_auth_id(cmd_key: &[u8; 16], auth_id: &[u8; 16]) -> Option<i64> {
    let block = decrypt_auth_id(&auth_id_cipher(cmd_key), auth_id)?;
    Some(i64::from_be_bytes(block[..8].try_into().expect("8 bytes")))
}

fn auth_id_cipher(cmd_key: &[u8; 16]) -> Aes128 {
    let enc_key: [u8; 16] = vmess_kdf(cmd_key, &[KDF_SALT_AUTH_ID_KEY])[..16]
        .try_into()
        .expect("16 bytes");
    Aes128::new(&enc_key.into())
}

fn decrypt_auth_id(cipher: &Aes128, auth_id: &[u8; 16]) -> Option<[u8; 16]> {
    let mut block = *auth_id;
    cipher.decrypt_block((&mut block).into());
    let expected_crc = u32::from_be_bytes([block[12], block[13], block[14], block[15]]);
    if crc32_ieee(&block[0..12]) != expected_crc {
        return None;
    }
    Some(block)
}

/// Seals a plaintext VMess request header into the AEAD wire format
/// (`auth_id(16) || enc_len(18) || conn_nonce(8) || enc_header(len+16)`).
#[must_use]
pub fn seal_aead_request_header(cmd_key: &[u8; 16], header: &[u8], unix_secs: i64) -> Vec<u8> {
    let auth_id = create_auth_id(cmd_key, unix_secs);
    let mut conn_nonce = [0u8; 8];
    rand::rng().fill(&mut conn_nonce);

    let len_key: [u8; 16] = vmess_kdf(cmd_key, &[KDF_SALT_HEADER_LEN_KEY, &auth_id, &conn_nonce])
        [..16]
        .try_into()
        .expect("16 bytes");
    let len_iv: [u8; 12] = vmess_kdf(cmd_key, &[KDF_SALT_HEADER_LEN_IV, &auth_id, &conn_nonce])
        [..12]
        .try_into()
        .expect("12 bytes");
    let len_be = (header.len() as u16).to_be_bytes();
    let enc_len = Aes128Gcm::new(&len_key.into())
        .encrypt(
            &len_iv.into(),
            Payload {
                msg: &len_be,
                aad: &auth_id,
            },
        )
        .expect("AEAD encrypt len");

    let hdr_key: [u8; 16] = vmess_kdf(cmd_key, &[KDF_SALT_HEADER_KEY, &auth_id, &conn_nonce])[..16]
        .try_into()
        .expect("16 bytes");
    let hdr_iv: [u8; 12] = vmess_kdf(cmd_key, &[KDF_SALT_HEADER_IV, &auth_id, &conn_nonce])[..12]
        .try_into()
        .expect("12 bytes");
    let enc_hdr = Aes128Gcm::new(&hdr_key.into())
        .encrypt(
            &hdr_iv.into(),
            Payload {
                msg: header,
                aad: &auth_id,
            },
        )
        .expect("AEAD encrypt header");

    let mut out = Vec::with_capacity(16 + enc_len.len() + 8 + enc_hdr.len());
    out.extend_from_slice(&auth_id);
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&conn_nonce);
    out.extend_from_slice(&enc_hdr);
    out
}

/// Opens a sealed VMess AEAD request header, returning `(plaintext_header, bytes_consumed)`.
pub fn open_aead_request_header(cmd_key: &[u8; 16], data: &[u8]) -> io::Result<(Vec<u8>, usize)> {
    let prefix = data.first_chunk::<42>().ok_or_else(|| {
        io::Error::new(io::ErrorKind::UnexpectedEof, "VMess AEAD header too short")
    })?;
    if verify_auth_id(cmd_key, prefix.first_chunk().expect("16 bytes")).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid VMess AuthID",
        ));
    }
    let total = 42 + aead_request_length(cmd_key, prefix)? + TAG_SIZE;
    let payload = data.get(42..total).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated VMess AEAD header payload",
        )
    })?;
    Ok((open_aead_request_payload(cmd_key, prefix, payload)?, total))
}

fn aead_request_length(cmd_key: &[u8; 16], prefix: &[u8; 42]) -> io::Result<usize> {
    let auth_id = &prefix[..16];
    let conn_nonce = &prefix[34..];
    let len_key: [u8; 16] = vmess_kdf(cmd_key, &[KDF_SALT_HEADER_LEN_KEY, auth_id, conn_nonce])
        [..16]
        .try_into()
        .expect("16 bytes");
    let len_iv: [u8; 12] = vmess_kdf(cmd_key, &[KDF_SALT_HEADER_LEN_IV, auth_id, conn_nonce])[..12]
        .try_into()
        .expect("12 bytes");
    let len_plain = Aes128Gcm::new(&len_key.into())
        .decrypt(
            &len_iv.into(),
            Payload {
                msg: &prefix[16..34],
                aad: auth_id,
            },
        )
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "VMess header len decrypt failed",
            )
        })?;
    Ok(usize::from(u16::from_be_bytes([
        len_plain[0],
        len_plain[1],
    ])))
}

fn open_aead_request_payload(
    cmd_key: &[u8; 16],
    prefix: &[u8; 42],
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let auth_id = &prefix[..16];
    let conn_nonce = &prefix[34..];
    let hdr_key: [u8; 16] = vmess_kdf(cmd_key, &[KDF_SALT_HEADER_KEY, auth_id, conn_nonce])[..16]
        .try_into()
        .expect("16 bytes");
    let hdr_iv: [u8; 12] = vmess_kdf(cmd_key, &[KDF_SALT_HEADER_IV, auth_id, conn_nonce])[..12]
        .try_into()
        .expect("12 bytes");
    Aes128Gcm::new(&hdr_key.into())
        .decrypt(
            &hdr_iv.into(),
            Payload {
                msg: payload,
                aad: auth_id,
            },
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "VMess header decrypt failed"))
}

/// Seals the 4-byte VMess AEAD server response header (`[resp_v, opt, cmd, cmd_len]`).
#[must_use]
pub fn seal_aead_response_header(resp_key: &[u8; 16], resp_iv: &[u8; 16], resp_v: u8) -> Vec<u8> {
    seal_aead_response(resp_key, resp_iv, resp_v, 0)
}

fn seal_aead_response(resp_key: &[u8; 16], resp_iv: &[u8; 16], resp_v: u8, options: u8) -> Vec<u8> {
    let body = [resp_v, options, 0, 0];
    let len_key: [u8; 16] = vmess_kdf(resp_key, &[KDF_SALT_RESP_LEN_KEY])[..16]
        .try_into()
        .expect("16 bytes");
    let len_iv: [u8; 12] = vmess_kdf(resp_iv, &[KDF_SALT_RESP_LEN_IV])[..12]
        .try_into()
        .expect("12 bytes");
    let enc_len = Aes128Gcm::new(&len_key.into())
        .encrypt(&len_iv.into(), &(body.len() as u16).to_be_bytes()[..])
        .expect("AEAD encrypt resp len");

    let body_key: [u8; 16] = vmess_kdf(resp_key, &[KDF_SALT_RESP_KEY])[..16]
        .try_into()
        .expect("16 bytes");
    let body_iv: [u8; 12] = vmess_kdf(resp_iv, &[KDF_SALT_RESP_IV])[..12]
        .try_into()
        .expect("12 bytes");
    let enc_body = Aes128Gcm::new(&body_key.into())
        .encrypt(&body_iv.into(), &body[..])
        .expect("AEAD encrypt resp body");

    let mut out = Vec::with_capacity(enc_len.len() + enc_body.len());
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&enc_body);
    out
}

/// Decoded plaintext VMess AEAD request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmessRequestHeader {
    pub data_iv: [u8; 16],
    pub data_key: [u8; 16],
    pub resp_v: u8,
    pub security: VmessSecurity,
    pub options: u8,
    pub command: u8,
    pub target: SocksAddr,
}

/// Decodes a plaintext VMess request header into a [`VmessRequestHeader`].
pub fn parse_request_header_body(body: &[u8]) -> io::Result<VmessRequestHeader> {
    let short_header =
        || io::Error::new(io::ErrorKind::UnexpectedEof, "VMess header body too short");
    let (body, checksum) = body.split_last_chunk::<4>().ok_or_else(short_header)?;
    if body.len() < 38 {
        return Err(short_header());
    }
    if fnv1a_32(body) != u32::from_be_bytes(*checksum) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "VMess header FNV-1a checksum mismatch",
        ));
    }
    decode_request_fields(body)
}

fn decode_request_fields(body: &[u8]) -> io::Result<VmessRequestHeader> {
    let short_header =
        || io::Error::new(io::ErrorKind::UnexpectedEof, "VMess header body too short");
    let (fixed, tail) = body.split_first_chunk::<38>().ok_or_else(short_header)?;
    if fixed[0] != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported VMess version",
        ));
    }
    let data_iv: [u8; 16] = fixed[1..17].try_into().expect("16 bytes");
    let data_key: [u8; 16] = fixed[17..33].try_into().expect("16 bytes");
    let resp_v = fixed[33];
    let sec_byte = fixed[35] & 0x0f;
    let security = match sec_byte {
        1 => VmessSecurity::Aes128Cfb,
        3 => VmessSecurity::Aes128Gcm,
        4 => VmessSecurity::Chacha20Poly1305,
        5 => VmessSecurity::None,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported VMess security byte {other}"),
            ));
        }
    };
    let address_len = tail
        .len()
        .checked_sub(usize::from(fixed[35] >> 4))
        .ok_or_else(short_header)?;
    let command = fixed[37];
    let target = if command == CMD_MUX {
        SocksAddr::Domain("v1.mux.cool".to_owned(), 666)
    } else {
        decode_address(&tail[..address_len])?
    };
    Ok(VmessRequestHeader {
        data_iv,
        data_key,
        resp_v,
        security,
        options: fixed[34],
        command,
        target,
    })
}

pub(crate) fn decode_address(bytes: &[u8]) -> io::Result<SocksAddr> {
    let short_header =
        || io::Error::new(io::ErrorKind::UnexpectedEof, "VMess header body too short");
    let (prefix, address) = bytes.split_first_chunk::<3>().ok_or_else(short_header)?;
    let port = u16::from_be_bytes([prefix[0], prefix[1]]);
    match prefix[2] {
        ATYP_IPV4 => {
            let ip = address.first_chunk::<4>().ok_or_else(short_header)?;
            Ok(SocksAddr::Ipv4(std::net::Ipv4Addr::from(*ip), port))
        }
        ATYP_DOMAIN => {
            let (&len, text) = address.split_first().ok_or_else(short_header)?;
            let host = text.get(..usize::from(len)).ok_or_else(short_header)?;
            Ok(SocksAddr::Domain(
                String::from_utf8_lossy(host).into_owned(),
                port,
            ))
        }
        ATYP_IPV6 => {
            let ip = address.first_chunk::<16>().ok_or_else(short_header)?;
            Ok(SocksAddr::Ipv6(std::net::Ipv6Addr::from(*ip), port))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported VMess atyp {other}"),
        )),
    }
}

pub(crate) fn encode_address(target: &SocksAddr, header: &mut Vec<u8>) -> io::Result<()> {
    header.extend_from_slice(&target.port().to_be_bytes());
    match target {
        SocksAddr::Ipv4(ip, _) => {
            header.push(ATYP_IPV4);
            header.extend_from_slice(&ip.octets());
        }
        SocksAddr::Domain(host, _) => {
            let len = u8::try_from(host.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "VMess domain exceeds 255 bytes",
                )
            })?;
            header.push(ATYP_DOMAIN);
            header.push(len);
            header.extend_from_slice(host.as_bytes());
        }
        SocksAddr::Ipv6(ip, _) => {
            header.push(ATYP_IPV6);
            header.extend_from_slice(&ip.octets());
        }
    }
    Ok(())
}

enum ChunkCipher {
    Ring(Box<LessSafeKey>),
    None,
}

impl ChunkCipher {
    fn new(security: VmessSecurity, key16: &[u8; 16]) -> Self {
        match security {
            VmessSecurity::Aes128Gcm => {
                let unbound =
                    UnboundKey::new(&ring::aead::AES_128_GCM, key16).expect("16-byte AES key");
                Self::Ring(Box::new(LessSafeKey::new(unbound)))
            }
            VmessSecurity::Chacha20Poly1305 => {
                // V2Ray ChaCha20 key expansion: MD5(key16) || MD5(MD5(key16))
                let k1 = md5_rfc1321(key16);
                let k2 = md5_rfc1321(&k1);
                let mut key32 = [0u8; 32];
                key32[..16].copy_from_slice(&k1);
                key32[16..32].copy_from_slice(&k2);
                let unbound = UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &key32)
                    .expect("32-byte ChaCha20 key");
                Self::Ring(Box::new(LessSafeKey::new(unbound)))
            }
            VmessSecurity::Aes128Cfb | VmessSecurity::None => Self::None,
        }
    }

    fn overhead(&self) -> usize {
        match self {
            Self::Ring(_) => TAG_SIZE,
            Self::None => 0,
        }
    }

    #[inline]
    fn make_nonce(count: u16, iv: &[u8; 16]) -> RingNonce {
        let mut nonce = [0u8; 12];
        nonce[0..2].copy_from_slice(&count.to_be_bytes());
        nonce[2..12].copy_from_slice(&iv[2..12]);
        RingNonce::assume_unique_for_key(nonce)
    }

    #[inline]
    fn seal_ring(key: &LessSafeKey, count: u16, iv: &[u8; 16], data: &mut [u8]) -> ring::aead::Tag {
        key.seal_in_place_separate_tag(Self::make_nonce(count, iv), Aad::empty(), data)
            .expect("VMess AEAD seal")
    }

    #[inline]
    fn seal_into(&self, count: u16, iv: &[u8; 16], plain: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(plain);
        if let Self::Ring(key) = self {
            let tag = Self::seal_ring(key, count, iv, &mut out[start..]);
            out.extend_from_slice(tag.as_ref());
        }
    }

    #[inline]
    fn open_in_place(&self, count: u16, iv: &[u8; 16], ct: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Ring(key) => {
                let plain = key
                    .open_in_place(Self::make_nonce(count, iv), Aad::empty(), ct)
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "VMess chunk decrypt failed")
                    })?;
                Ok(plain.len())
            }
            Self::None => Ok(ct.len()),
        }
    }
}

enum VmessReadState {
    RespHeaderLen,
    RespHeaderBody { body_len: usize },
    LegacyRespHeader,
    LegacyRespCommand { len: usize },
    ChunkLen,
    ChunkBody { chunk_len: usize, padding: usize },
}

/// VMess client data framing negotiated in the request header.
#[derive(Debug, Default, Clone, Copy)]
pub struct VmessOptions {
    pub global_padding: bool,
    pub authenticated_length: bool,
    pub alter_id: i64,
}

impl VmessOptions {
    fn request_flags(self, security: VmessSecurity, command: u8) -> u8 {
        if security == VmessSecurity::None {
            return if command == CMD_UDP {
                OPT_CHUNK_STREAM
            } else {
                0
            };
        }
        if security == VmessSecurity::Aes128Cfb {
            return OPT_CHUNK_STREAM;
        }
        let mut options = OPT_CHUNK_STREAM | OPT_CHUNK_MASKING;
        if self.global_padding {
            options |= OPT_GLOBAL_PADDING;
        }
        if self.authenticated_length {
            options |= OPT_AUTHENTICATED_LENGTH;
        }
        options
    }
}

struct ChunkFraming {
    options: u8,
    shake: Option<Box<Shake128Reader>>,
    length_auth: Option<LengthAuthentication>,
}

struct LengthAuthentication {
    cipher: ChunkCipher,
    iv: [u8; 16],
}

impl ChunkFraming {
    fn new(
        options: u8,
        security: VmessSecurity,
        body_iv: &[u8; 16],
        request_key: &[u8; 16],
        request_iv: &[u8; 16],
    ) -> Self {
        let length_auth = (options & OPT_AUTHENTICATED_LENGTH != 0
            && security != VmessSecurity::Aes128Cfb)
            .then(|| {
                // Both length streams use the request credentials, while body encryption
                // and SHAKE padding keep their direction-specific IVs.
                let derived = vmess_kdf(request_key, &[KDF_SALT_AUTH_LENGTH]);
                let security = match security {
                    VmessSecurity::Chacha20Poly1305 => VmessSecurity::Chacha20Poly1305,
                    _ => VmessSecurity::Aes128Gcm,
                };
                LengthAuthentication {
                    // INFALLIBLE: the KDF output is 32 bytes.
                    cipher: ChunkCipher::new(
                        security,
                        derived.first_chunk::<16>().expect("16 bytes"),
                    ),
                    iv: *request_iv,
                }
            });
        let needs_shake = options & OPT_GLOBAL_PADDING != 0
            || length_auth.is_none() && options & OPT_CHUNK_MASKING != 0;
        let shake = needs_shake.then(|| {
            let mut hash = Shake128::default();
            Update::update(&mut hash, body_iv);
            Box::new(hash.finalize_xof())
        });
        Self {
            options,
            shake,
            length_auth,
        }
    }

    fn chunked(&self) -> bool {
        self.options & OPT_CHUNK_STREAM != 0
    }

    fn draw(&mut self) -> u16 {
        let mut bytes = [0u8; 2];
        if let Some(shake) = &mut self.shake {
            shake.read(&mut bytes);
        }
        u16::from_be_bytes(bytes)
    }

    fn padding(&mut self) -> u16 {
        if self.options & OPT_GLOBAL_PADDING != 0 {
            self.draw() % PADDING_MODULUS
        } else {
            0
        }
    }

    fn mask(&mut self, length: u16) -> u16 {
        if self.options & OPT_CHUNK_MASKING != 0 {
            length ^ self.draw()
        } else {
            length
        }
    }

    fn length_size(&self) -> usize {
        2 + if self.length_auth.is_some() {
            TAG_SIZE
        } else {
            0
        }
    }

    fn read_length(&mut self, wire: &mut [u8], count: u16) -> io::Result<(usize, usize)> {
        let (total, padding) = if let Some(auth) = &self.length_auth {
            auth.cipher
                .open_in_place(count, &auth.iv, wire)
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "VMess chunk length authentication failed",
                    )
                })?;
            let total = u16::from_be_bytes([wire[0], wire[1]]).wrapping_add(TAG_SIZE as u16);
            (total, self.padding())
        } else {
            let padding = self.padding();
            (self.mask(u16::from_be_bytes([wire[0], wire[1]])), padding)
        };
        let length = total.checked_sub(padding).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid VMess chunk padding")
        })?;
        Ok((usize::from(length), usize::from(padding)))
    }

    fn write_length(
        &mut self,
        data_len: usize,
        count: u16,
        output: &mut Vec<u8>,
    ) -> io::Result<usize> {
        let data_len = u16::try_from(data_len).map_err(|_| invalid_datagram_length())?;
        // Save the SHAKE position only when the next padding may push this chunk over the limit.
        let saved = (self.options & OPT_GLOBAL_PADDING != 0
            && data_len > u16::MAX - (PADDING_MODULUS - 1))
            .then(|| self.shake.clone());
        let padding = self.padding();
        let Some(total) = data_len.checked_add(padding) else {
            if let Some(saved) = saved {
                self.shake = saved;
            }
            return Err(invalid_datagram_length());
        };
        if let Some(auth) = &self.length_auth {
            let length = total.wrapping_sub(TAG_SIZE as u16).to_be_bytes();
            auth.cipher.seal_into(count, &auth.iv, &length, output);
        } else {
            output.extend_from_slice(&self.mask(total).to_be_bytes());
        }
        Ok(usize::from(padding))
    }
}

fn invalid_datagram_length() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "VMess datagram too large")
}

/// Async VMess stream with AEAD or legacy request framing.
pub struct VmessStream<IO> {
    io: IO,
    reader: VmessReader,
    writer: VmessWriter,
    read_plain: Range<usize>,
}

struct VmessReader {
    state: VmessReadState,
    resp_v: u8,
    cipher: ChunkCipher,
    cfb: Option<Box<BufDecryptor<Aes128>>>,
    framing: ChunkFraming,
    iv: [u8; 16],
    key: [u8; 16],
    count: u16,
    raw: Vec<u8>,
    position: usize,
    eof: bool,
}

struct VmessWriter {
    cipher: ChunkCipher,
    cfb: Option<Box<BufEncryptor<Aes128>>>,
    framing: ChunkFraming,
    iv: [u8; 16],
    count: u16,
    buffer: Vec<u8>,
    position: usize,
}

impl<IO> VmessStream<IO> {
    /// Returns the underlying carrier.
    pub fn get_ref(&self) -> &IO {
        &self.io
    }

    /// Creates a VMess AEAD client stream, queuing the sealed AEAD request header for transmission.
    pub fn client(
        io: IO,
        uuid: Uuid,
        security: VmessSecurity,
        command: u8,
        target: &SocksAddr,
    ) -> io::Result<Self> {
        Self::client_with_options(io, uuid, security, command, target, VmessOptions::default())
    }

    /// Creates a VMess client stream with explicit handshake and chunk framing options.
    pub fn client_with_options(
        io: IO,
        uuid: Uuid,
        security: VmessSecurity,
        command: u8,
        target: &SocksAddr,
        options: VmessOptions,
    ) -> io::Result<Self> {
        let mut rng = rand::rng();
        let mut data_iv = [0u8; 16];
        let mut data_key = [0u8; 16];
        rng.fill(&mut data_iv);
        rng.fill(&mut data_key);
        let resp_v: u8 = rng.random();
        let pad_len: u8 = rng.random::<u8>() % 16;
        let flags = options.request_flags(security, command);

        let mut hdr = Vec::with_capacity(64);
        hdr.push(VERSION);
        hdr.extend_from_slice(&data_iv);
        hdr.extend_from_slice(&data_key);
        hdr.push(resp_v);
        hdr.push(flags);
        hdr.push((pad_len << 4) | (security as u8));
        hdr.push(0x00); // reserved
        hdr.push(command);
        if command != CMD_MUX {
            encode_address(target, &mut hdr)?;
        }
        for _ in 0..pad_len {
            hdr.push(rng.random());
        }
        let checksum = fnv1a_32(&hdr);
        hdr.extend_from_slice(&checksum.to_be_bytes());

        let cmd_key = command_key(uuid);
        let now_secs = mahoro_common::ntp::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let legacy = options.alter_id > 0;
        let sealed_header = if legacy {
            seal_legacy_request_header(uuid, &cmd_key, hdr, now_secs)
        } else {
            seal_aead_request_header(&cmd_key, &hdr, now_secs)
        };

        let resp_key = response_secret(&data_key, legacy);
        let resp_iv = response_secret(&data_iv, legacy);
        let cfb = security == VmessSecurity::Aes128Cfb;

        Ok(Self {
            io,
            reader: VmessReader {
                state: if legacy {
                    VmessReadState::LegacyRespHeader
                } else {
                    VmessReadState::RespHeaderLen
                },
                resp_v,
                cipher: ChunkCipher::new(security, &resp_key),
                cfb: cfb.then(|| Box::new(BufDecryptor::new(&resp_key.into(), &resp_iv.into()))),
                framing: ChunkFraming::new(flags, security, &resp_iv, &data_key, &data_iv),
                iv: resp_iv,
                key: resp_key,
                count: 0,
                raw: Vec::with_capacity(4096),
                position: 0,
                eof: false,
            },
            writer: VmessWriter {
                cipher: ChunkCipher::new(security, &data_key),
                cfb: cfb.then(|| Box::new(BufEncryptor::new(&data_key.into(), &data_iv.into()))),
                framing: ChunkFraming::new(flags, security, &data_iv, &data_key, &data_iv),
                iv: data_iv,
                count: 0,
                buffer: sealed_header,
                position: 0,
            },
            read_plain: 0..0,
        })
    }

    /// Creates the server half of a VMess AEAD stream after the request header has been decrypted.
    pub fn server_from_parsed(
        io: IO,
        request: &VmessRequestHeader,
        leftover_bytes: Vec<u8>,
    ) -> Self {
        Self::server_stream(io, request, leftover_bytes, false)
    }

    fn server_stream(
        io: IO,
        request: &VmessRequestHeader,
        leftover_bytes: Vec<u8>,
        legacy: bool,
    ) -> Self {
        let VmessRequestHeader {
            data_iv,
            data_key,
            resp_v,
            security,
            options,
            ..
        } = *request;
        let resp_key = response_secret(&data_key, legacy);
        let resp_iv = response_secret(&data_iv, legacy);
        let mut cfb = (security == VmessSecurity::Aes128Cfb).then(|| {
            Box::new(BufEncryptor::<Aes128>::new(
                &resp_key.into(),
                &resp_iv.into(),
            ))
        });
        let sealed_resp = if legacy {
            let mut header = vec![resp_v, options, 0, 0];
            // Chunked CFB uses one response cipher for the header and payload.
            // Plain CFB creates a fresh cipher for the payload.
            if let Some(writer) = &mut cfb
                && options & OPT_CHUNK_STREAM != 0
            {
                writer.encrypt(&mut header);
            } else {
                BufEncryptor::<Aes128>::new(&resp_key.into(), &resp_iv.into()).encrypt(&mut header);
            }
            header
        } else {
            seal_aead_response(&resp_key, &resp_iv, resp_v, options)
        };

        let mut stream = Self {
            io,
            reader: VmessReader {
                state: VmessReadState::ChunkLen,
                resp_v,
                cipher: ChunkCipher::new(security, &data_key),
                cfb: (security == VmessSecurity::Aes128Cfb)
                    .then(|| Box::new(BufDecryptor::new(&data_key.into(), &data_iv.into()))),
                framing: ChunkFraming::new(options, security, &data_iv, &data_key, &data_iv),
                iv: data_iv,
                key: data_key,
                count: 0,
                raw: leftover_bytes,
                position: 0,
                eof: false,
            },
            writer: VmessWriter {
                cipher: ChunkCipher::new(security, &resp_key),
                cfb,
                framing: ChunkFraming::new(options, security, &resp_iv, &data_key, &data_iv),
                iv: resp_iv,
                count: 0,
                buffer: sealed_resp,
                position: 0,
            },
            read_plain: 0..0,
        };
        stream.reader.start_body();
        stream
    }
}

impl VmessReader {
    fn start_body(&mut self) {
        self.state = VmessReadState::ChunkLen;
        if let Some(cfb) = &mut self.cfb {
            cfb.decrypt(&mut self.raw[self.position..]);
        }
    }

    // The returned plaintext stays in raw until the next poll_chunk call.
    fn decode_chunk(&mut self) -> io::Result<Option<Range<usize>>> {
        loop {
            let start = self.position;
            let raw = &mut self.raw[start..];
            match self.state {
                VmessReadState::LegacyRespHeader => {
                    let Some(header) = raw.first_chunk::<4>() else {
                        return Ok(None);
                    };
                    let mut header = *header;
                    if let Some(cfb) = &mut self.cfb {
                        // The legacy CFB payload continues the response header's stream.
                        cfb.decrypt(&mut header);
                    } else {
                        BufDecryptor::<Aes128>::new(&self.key.into(), &self.iv.into())
                            .decrypt(&mut header);
                    }
                    if header[0] != self.resp_v {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess response header V mismatch",
                        ));
                    }
                    self.position += 4;
                    self.state = VmessReadState::LegacyRespCommand {
                        len: usize::from(header[3]),
                    };
                }
                VmessReadState::LegacyRespCommand { len } => {
                    if raw.len() < len {
                        return Ok(None);
                    }
                    self.position += len;
                    self.start_body();
                }
                VmessReadState::RespHeaderLen => {
                    let Some(enc) = raw.get(..2 + TAG_SIZE) else {
                        return Ok(None);
                    };
                    self.position += enc.len();
                    let k: [u8; 16] = vmess_kdf(&self.key, &[KDF_SALT_RESP_LEN_KEY])[..16]
                        .try_into()
                        .expect("16 bytes");
                    let iv: [u8; 12] = vmess_kdf(&self.iv, &[KDF_SALT_RESP_LEN_IV])[..12]
                        .try_into()
                        .expect("12 bytes");
                    let plain =
                        Aes128Gcm::new(&k.into())
                            .decrypt(&iv.into(), enc)
                            .map_err(|_| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "VMess response header length decrypt failed",
                                )
                            })?;
                    let body_len = usize::from(u16::from_be_bytes([plain[0], plain[1]]));
                    self.state = VmessReadState::RespHeaderBody { body_len };
                }
                VmessReadState::RespHeaderBody { body_len } => {
                    let needed = body_len + TAG_SIZE;
                    let Some(enc) = raw.get(..needed) else {
                        return Ok(None);
                    };
                    self.position += needed;
                    let k: [u8; 16] = vmess_kdf(&self.key, &[KDF_SALT_RESP_KEY])[..16]
                        .try_into()
                        .expect("16 bytes");
                    let iv: [u8; 12] = vmess_kdf(&self.iv, &[KDF_SALT_RESP_IV])[..12]
                        .try_into()
                        .expect("12 bytes");
                    let plain =
                        Aes128Gcm::new(&k.into())
                            .decrypt(&iv.into(), enc)
                            .map_err(|_| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "VMess response header decrypt failed",
                                )
                            })?;
                    if plain.is_empty() || plain[0] != self.resp_v {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess response header V mismatch",
                        ));
                    }
                    self.start_body();
                }
                VmessReadState::ChunkLen => {
                    if !self.framing.chunked() {
                        self.position += raw.len();
                        return Ok((!raw.is_empty()).then_some(start..self.position));
                    }
                    let size = self.framing.length_size();
                    let Some(wire) = raw.get_mut(..size) else {
                        return Ok(None);
                    };
                    let (chunk_len, padding) = self.framing.read_length(wire, self.count)?;
                    self.position += size;
                    if chunk_len == 0 {
                        self.eof = true;
                        return Ok(None);
                    }
                    self.state = VmessReadState::ChunkBody { chunk_len, padding };
                }
                VmessReadState::ChunkBody { chunk_len, padding } => {
                    if raw.len() < chunk_len + padding {
                        return Ok(None);
                    }
                    let data = &mut raw[..chunk_len];
                    let plain = if self.cfb.is_some() {
                        let Some((checksum, payload)) =
                            data.split_first_chunk::<LEGACY_CHECKSUM_SIZE>()
                        else {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "short VMess CFB chunk",
                            ));
                        };
                        if fnv1a_32(payload) != u32::from_be_bytes(*checksum) {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "VMess CFB chunk checksum mismatch",
                            ));
                        }
                        start + LEGACY_CHECKSUM_SIZE..start + chunk_len
                    } else {
                        let plain_len = self.cipher.open_in_place(self.count, &self.iv, data)?;
                        start..start + plain_len
                    };
                    self.position += chunk_len + padding;
                    self.count = self.count.wrapping_add(1);
                    self.state = VmessReadState::ChunkLen;
                    return Ok(Some(plain));
                }
            }
        }
    }

    fn poll_chunk(
        &mut self,
        io: &mut (impl AsyncRead + Unpin),
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<Range<usize>>>> {
        loop {
            if self.eof {
                return Poll::Ready(Ok(None));
            }
            if let Some(chunk) = self.decode_chunk()? {
                return Poll::Ready(Ok(Some(chunk)));
            }
            if self.eof {
                return Poll::Ready(Ok(None));
            }

            if self.position == self.raw.len() {
                self.raw.clear();
                self.position = 0;
            }
            if self.raw.len() == self.raw.capacity() {
                // Compact only an incomplete record, leaving room for a substantial read.
                let spare = (self.raw.capacity() / 2).max(4096);
                self.raw.drain(..self.position);
                self.position = 0;
                self.raw.reserve(spare);
            }
            let end = self.raw.len();
            if std::task::ready!(poll_read_buf(Pin::new(&mut *io), cx, &mut self.raw))? == 0 {
                self.eof = true;
                if self.position != end
                    || matches!(
                        self.state,
                        VmessReadState::ChunkBody { .. } | VmessReadState::LegacyRespCommand { .. }
                    )
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated VMess chunk",
                    )));
                }
                return Poll::Ready(Ok(None));
            }
            if matches!(
                self.state,
                VmessReadState::ChunkLen | VmessReadState::ChunkBody { .. }
            ) && let Some(cfb) = &mut self.cfb
            {
                cfb.decrypt(&mut self.raw[end..]);
            }
        }
    }
}

impl VmessWriter {
    fn chunk_overhead(&self) -> usize {
        if self.cfb.is_some() {
            LEGACY_CHECKSUM_SIZE
        } else {
            self.cipher.overhead()
        }
    }

    fn queue_chunk(&mut self, payload: &[u8]) -> io::Result<()> {
        let start = self.buffer.len();
        if !self.framing.chunked() {
            self.buffer.extend_from_slice(payload);
            if let Some(cfb) = &mut self.cfb {
                cfb.encrypt(&mut self.buffer[start..]);
            }
            return Ok(());
        }
        let overhead = self.chunk_overhead();
        let padding =
            self.framing
                .write_length(payload.len() + overhead, self.count, &mut self.buffer)?;
        if self.cfb.is_some() {
            self.buffer
                .extend_from_slice(&fnv1a_32(payload).to_be_bytes());
            self.buffer.extend_from_slice(payload);
        } else {
            self.cipher
                .seal_into(self.count, &self.iv, payload, &mut self.buffer);
        }
        self.count = self.count.wrapping_add(1);
        if padding != 0 {
            let start = self.buffer.len();
            self.buffer.resize(start + padding, 0);
            rand::rng().fill(&mut self.buffer[start..]);
        }
        if let Some(cfb) = &mut self.cfb {
            cfb.encrypt(&mut self.buffer[start..]);
        }
        Ok(())
    }

    fn poll_wire(
        io: &mut (impl AsyncWrite + Unpin),
        cx: &mut Context<'_>,
        wire: &[u8],
        position: &mut usize,
    ) -> Poll<io::Result<()>> {
        while *position < wire.len() {
            let size = std::task::ready!(Pin::new(&mut *io).poll_write(cx, &wire[*position..]))?;
            if size == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "VMess underlying write closed",
                )));
            }
            *position += size;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_drain(
        &mut self,
        io: &mut (impl AsyncWrite + Unpin),
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        std::task::ready!(Self::poll_wire(io, cx, &self.buffer, &mut self.position))?;
        self.buffer.clear();
        self.position = 0;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for VmessStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if this.read_plain.is_empty() {
            let chunk = std::task::ready!(this.reader.poll_chunk(&mut this.io, cx))?;
            let Some(chunk) = chunk else {
                return Poll::Ready(Ok(()));
            };
            if chunk.is_empty() {
                this.reader.eof = true;
                return Poll::Ready(Ok(()));
            }
            this.read_plain = chunk;
        }

        let end = this.read_plain.start + buf.remaining().min(this.read_plain.len());
        buf.put_slice(&this.reader.raw[this.read_plain.start..end]);
        this.read_plain.start = end;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> VmessStream<IO> {
    /// Receive TCP directly into masked AEAD records in the relay window.
    /// `None` leaves both streams untouched for the ordinary copy path.
    /// A source error ends the input like EOF and is saved in `read_error`
    /// for the relay to report after flushing. Write errors are immediate.
    pub fn poll_tcp_upload(
        &mut self,
        cx: &mut Context<'_>,
        src: &tokio::net::TcpStream,
        scratch: &mut [u8],
        read_error: &mut Option<io::Error>,
    ) -> Option<Poll<io::Result<usize>>> {
        const RECORD: usize = 2 + CHUNK_SIZE;
        const PAYLOAD: usize = CHUNK_SIZE - TAG_SIZE;
        const OVERHEAD: usize = 2 + TAG_SIZE;

        let writer = &mut self.writer;
        let ChunkCipher::Ring(key) = &writer.cipher else {
            return None;
        };
        // Leave queued headers and backpressure to the ordinary writer. Padding
        // and authenticated lengths need a different layout in the relay window.
        if writer.framing.options != (OPT_CHUNK_STREAM | OPT_CHUNK_MASKING)
            || !writer.buffer.is_empty()
            || scratch.len() <= OVERHEAD
        {
            return None;
        }

        let mut slots: [_; 4] = std::array::from_fn(|_| io::IoSliceMut::new(&mut []));
        let mut count = 0;
        for (slot, record) in slots.iter_mut().zip(scratch.chunks_mut(RECORD)) {
            if record.len() <= OVERHEAD {
                break;
            }
            let end = record.len() - TAG_SIZE;
            *slot = io::IoSliceMut::new(&mut record[2..end]);
            count += 1;
        }
        let n = loop {
            let Poll::Ready(ready) = src.poll_read_ready(cx) else {
                return Some(Poll::Pending);
            };
            match ready.and_then(|()| src.try_read_vectored(&mut slots[..count])) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => {
                    *read_error = Some(error);
                    return Some(Poll::Ready(Ok(0)));
                }
                Ok(0) => return Some(Poll::Ready(Ok(0))),
                Ok(n) => break n,
            }
        };

        let wire = &mut scratch[..n + n.div_ceil(PAYLOAD) * OVERHEAD];
        for record in wire.chunks_mut(RECORD) {
            let (header, body) = record.split_at_mut(2);
            header.copy_from_slice(&writer.framing.mask(body.len() as u16).to_be_bytes());
            let (data, tag) = body.split_at_mut(body.len() - TAG_SIZE);
            let sealed = ChunkCipher::seal_ring(key, writer.count, &writer.iv, data);
            tag.copy_from_slice(sealed.as_ref());
            writer.count = writer.count.wrapping_add(1);
        }

        // The caller may immediately reuse scratch, even on a partial write.
        let mut sent = 0;
        let result = VmessWriter::poll_wire(&mut self.io, cx, wire, &mut sent);
        if sent < wire.len() {
            writer.buffer.extend_from_slice(&wire[sent..]);
        }
        Some(match result {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            _ => Poll::Ready(Ok(n)),
        })
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for VmessStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        std::task::ready!(this.writer.poll_drain(&mut this.io, cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let max_chunk = CHUNK_SIZE - this.writer.chunk_overhead();
        let accepted = buf.len().min(64 * 1024);
        let chunks_est = accepted.div_ceil(max_chunk);
        this.writer
            .buffer
            .reserve(accepted + chunks_est * (2 + this.writer.chunk_overhead() + 64));
        let mut offset = 0usize;
        while offset < accepted {
            let chunk_len = (accepted - offset).min(max_chunk);
            this.writer.queue_chunk(&buf[offset..offset + chunk_len])?;
            offset += chunk_len;
        }
        // The plaintext was accepted once the encrypted chunks were queued.
        let _ = this.writer.poll_drain(&mut this.io, cx)?;
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.writer.poll_drain(&mut this.io, cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.writer.position < this.writer.buffer.len() {
            std::task::ready!(this.writer.poll_drain(&mut this.io, cx))?;
            std::task::ready!(Pin::new(&mut this.io).poll_flush(cx))?;
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

/// Packet destination behavior negotiated by a VMess UDP request.
#[derive(Clone, Copy)]
pub enum VmessDatagramMode {
    Fixed(SocketAddr),
    PacketAddr,
}

/// A VMess UDP association retaining each decrypted chunk as a separate datagram.
pub struct VmessDatagrams<IO> {
    fixed_target: Option<SocksAddr>,
    reader: Mutex<(ReadHalf<IO>, VmessReader)>,
    writer: Mutex<(WriteHalf<IO>, VmessWriter)>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> VmessDatagrams<IO> {
    pub fn new(stream: VmessStream<IO>, mode: VmessDatagramMode) -> Self {
        let target = match mode {
            VmessDatagramMode::Fixed(target) => Some(SocksAddr::from_socket_addr(target)),
            VmessDatagramMode::PacketAddr => None,
        };
        Self::with_target(stream, target)
    }

    pub fn fixed(stream: VmessStream<IO>, target: SocksAddr) -> Self {
        Self::with_target(stream, Some(target))
    }

    fn with_target(stream: VmessStream<IO>, fixed_target: Option<SocksAddr>) -> Self {
        let (read, write) = tokio::io::split(stream.io);
        Self {
            fixed_target,
            reader: Mutex::new((read, stream.reader)),
            writer: Mutex::new((write, stream.writer)),
        }
    }

    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        let mut packet = Vec::new();
        let data = if self.fixed_target.is_some() {
            payload
        } else {
            packetaddr::encode_address(target, &mut packet)?;
            packet.extend_from_slice(payload);
            &packet
        };
        let mut writer = self.writer.lock().await;
        let (io, cipher) = &mut *writer;
        poll_fn(|cx| cipher.poll_drain(io, cx)).await?;
        // VMess's encrypted datagram writers skip an empty fixed-destination write.
        // A zero-length plaintext chunk, on the other hand, ends the association.
        if !data.is_empty() || cipher.chunk_overhead() == 0 {
            cipher.queue_chunk(data)?;
            poll_fn(|cx| cipher.poll_drain(io, cx)).await?;
        }
        io.flush().await?;
        Ok(data.len())
    }

    pub async fn recv_from(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (source, payload) = self.recv_packet().await?;
        let source = source.to_socket_addr().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "VMess UDP source is not an IP address",
            )
        })?;
        let size = payload.len();
        output
            .get_mut(..size)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "VMess datagram buffer too small",
                )
            })?
            .copy_from_slice(&payload);
        Ok((size, source))
    }

    /// Retains the configured domain for a fixed-destination UDP association.
    pub async fn recv_packet(&self) -> io::Result<(SocksAddr, Vec<u8>)> {
        let mut reader = self.reader.lock().await;
        let (io, cipher) = &mut *reader;
        let range = poll_fn(|cx| cipher.poll_chunk(io, cx))
            .await?
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "VMess packet stream closed")
            })?;
        let chunk = &cipher.raw[range];
        match &self.fixed_target {
            Some(source) => Ok((source.clone(), chunk.to_vec())),
            None => {
                let (source, payload) = packetaddr::decode_packet(chunk)?;
                Ok((SocksAddr::from_socket_addr(source), payload.to_vec()))
            }
        }
    }
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use uuid::Uuid;

    use crate::socks5::SocksAddr;
    use crate::vmess::{
        CMD_TCP, CMD_UDP, VmessDatagramMode, VmessDatagrams, VmessOptions, VmessSecurity,
        VmessServer, VmessStream, command_key, open_aead_request_header, parse_request_header_body,
    };

    #[tokio::test]
    async fn vmess_aead_client_server_roundtrip_all_ciphers() {
        let uid = Uuid::new_v4();
        let cmd_key = command_key(uid);
        let target = SocksAddr::Domain("example.com".to_string(), 443);

        let combined = VmessOptions {
            global_padding: true,
            authenticated_length: true,
            ..Default::default()
        };
        for (sec, options) in [
            (VmessSecurity::Aes128Gcm, VmessOptions::default()),
            (VmessSecurity::Chacha20Poly1305, VmessOptions::default()),
            (VmessSecurity::None, VmessOptions::default()),
            (VmessSecurity::Aes128Cfb, VmessOptions::default()),
            (
                VmessSecurity::Aes128Gcm,
                VmessOptions {
                    global_padding: true,
                    ..Default::default()
                },
            ),
            (VmessSecurity::Aes128Gcm, combined),
            (VmessSecurity::Chacha20Poly1305, combined),
        ] {
            let (c, mut s) = tokio::io::duplex(64 * 1024);
            let expected_target = target.clone();
            let srv = tokio::spawn(async move {
                // Read enough bytes to open the AEAD request header
                let mut init = vec![0u8; 512];
                let mut filled = 0usize;
                let (plain_hdr, consumed) = loop {
                    let n = s.read(&mut init[filled..]).await.unwrap();
                    assert!(n > 0);
                    filled += n;
                    if let Ok(parsed) = open_aead_request_header(&cmd_key, &init[..filled]) {
                        break parsed;
                    }
                };
                let parsed_hdr = parse_request_header_body(&plain_hdr).unwrap();
                assert_eq!(parsed_hdr.security, sec);
                assert_eq!(parsed_hdr.command, CMD_TCP);
                assert_eq!(parsed_hdr.target, expected_target);

                let leftover = init[consumed..filled].to_vec();
                let mut vs = VmessStream::server_from_parsed(s, &parsed_hdr, leftover);
                let mut payload = vec![0u8; 70_000];
                vs.read_exact(&mut payload).await.unwrap();
                vs.write_all(&payload).await.unwrap();
                vs.flush().await.unwrap();
            });

            let mut client =
                VmessStream::client_with_options(c, uid, sec, CMD_TCP, &target, options).unwrap();
            let msg: Vec<_> = (0..70_000).map(|i| (i % 251) as u8).collect();
            client.write_all(&msg).await.unwrap();
            client.flush().await.unwrap();
            let mut echoed = vec![0u8; msg.len()];
            for part in echoed.chunks_mut(257) {
                client.read_exact(part).await.unwrap();
            }
            assert_eq!(echoed, msg);
            srv.await.unwrap();
            assert_eq!(client.read(&mut echoed).await.unwrap(), 0);
        }
    }

    #[tokio::test]
    async fn tcp_upload_keeps_record_boundaries_and_pending_ciphertext() {
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (feed, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut feed = feed.unwrap();
        let (src, _) = accepted.unwrap();
        let (send, recv) = tokio::io::duplex(997);
        let uid = Uuid::new_v4();
        let mut client = VmessStream::client(
            send,
            uid,
            VmessSecurity::Aes128Gcm,
            CMD_TCP,
            &SocksAddr::Domain("example.com".into(), 443),
        )
        .unwrap();
        client.write_all(b"prefix").await.unwrap();
        client.flush().await.unwrap();
        let server = VmessServer::with_alter_ids([(uid.into_bytes(), 0)]);
        let (_, _, mut receiver) = server.accept(recv).await.unwrap();

        const PAYLOAD: usize = super::CHUNK_SIZE - super::TAG_SIZE;
        let data: Vec<_> = (0..9 * PAYLOAD + 1).map(|i| (i % 251) as u8).collect();
        let write = async {
            feed.write_all(&data).await.unwrap();
            feed.shutdown().await.unwrap();
        };
        let relay = async {
            let mut expected = vec![b"prefix".len()];
            let mut scratch = vec![0; 4 * 0x3fff];
            let mut read_error = None;
            loop {
                let n = std::future::poll_fn(|cx| {
                    client
                        .poll_tcp_upload(cx, &src, &mut scratch, &mut read_error)
                        .unwrap()
                })
                .await
                .unwrap();
                if n == 0 {
                    break;
                }
                expected.extend((0..n).step_by(PAYLOAD).map(|i| (n - i).min(PAYLOAD)));
                scratch.fill(0);
                client.flush().await.unwrap();
            }
            assert!(read_error.is_none());
            client.write_all(b"suffix").await.unwrap();
            client.shutdown().await.unwrap();
            expected.push(b"suffix".len());
            expected
        };
        let read = async {
            let mut lengths = Vec::new();
            let mut received = Vec::new();
            while let Some(range) =
                std::future::poll_fn(|cx| receiver.reader.poll_chunk(&mut receiver.io, cx))
                    .await
                    .unwrap()
            {
                lengths.push(range.len());
                received.extend_from_slice(&receiver.reader.raw[range]);
            }
            (lengths, received)
        };
        let (_, expected, (lengths, received)) = tokio::join!(write, relay, read);
        assert_eq!(lengths, expected);
        assert_eq!(received.len(), data.len() + 12);
        assert_eq!(&received[..6], b"prefix");
        assert_eq!(&received[6..6 + data.len()], &data);
        assert_eq!(&received[6 + data.len()..], b"suffix");
    }

    #[tokio::test]
    async fn short_reads_stop_at_a_corrupt_or_truncated_record() {
        use std::io::ErrorKind::{InvalidData, UnexpectedEof};

        let uid = Uuid::new_v4();
        let mut client = VmessStream::client_with_options(
            Vec::new(),
            uid,
            VmessSecurity::Aes128Gcm,
            CMD_TCP,
            &SocksAddr::Domain("example.com".into(), 443),
            VmessOptions {
                authenticated_length: true,
                ..Default::default()
            },
        )
        .unwrap();
        client.write_all(b"verified").await.unwrap();
        let second = client.get_ref().len();
        client.write_all(b"unverified").await.unwrap();
        let wire = client.get_ref();
        let (header, start) = open_aead_request_header(&command_key(uid), wire).unwrap();
        let request = parse_request_header_body(&header).unwrap();
        let body = second + 2 + super::TAG_SIZE;
        for (end, corrupt, expected) in [
            (second + 1, None, UnexpectedEof),
            (body, None, UnexpectedEof),
            (wire.len() - 1, None, UnexpectedEof),
            (wire.len(), Some(second), InvalidData),
            (wire.len(), Some(body), InvalidData),
        ] {
            let mut bytes = wire[..end].to_vec();
            if let Some(index) = corrupt {
                bytes[index] ^= 1;
            }
            // The next length starts in the leftover bytes and finishes on the carrier.
            let (prefix, tail) = bytes.split_at(second + 1);
            let mut stream =
                VmessStream::server_from_parsed(tail, &request, prefix[start..].to_vec());
            let mut output = Vec::new();
            assert_eq!(stream.read_u8().await.unwrap(), b'v');
            let err = stream.read_to_end(&mut output).await.unwrap_err();
            assert_eq!(err.kind(), expected);
            assert_eq!(output, b"erified");
        }
    }

    #[tokio::test]
    async fn large_datagrams_keep_boundaries_across_refills_and_legacy_headers() {
        let uid = Uuid::new_v4();
        let target = "127.0.0.1:53".parse().unwrap();
        let payload = vec![0xab; 40_000];
        for (security, mode) in [
            (VmessSecurity::Aes128Gcm, VmessDatagramMode::Fixed(target)),
            (VmessSecurity::Aes128Cfb, VmessDatagramMode::PacketAddr),
            (VmessSecurity::None, VmessDatagramMode::Fixed(target)),
        ] {
            let legacy = security == VmessSecurity::Aes128Cfb;
            let (c, s) = tokio::io::duplex(64 * 1024);
            let mut client = VmessStream::client_with_options(
                c,
                uid,
                security,
                CMD_UDP,
                &SocksAddr::from_socket_addr(target),
                VmessOptions {
                    alter_id: i64::from(legacy),
                    ..Default::default()
                },
            )
            .unwrap();
            client.flush().await.unwrap();
            let server = VmessServer::with_alter_ids([(uid.into_bytes(), usize::from(legacy))]);
            let (_, _, stream) = server.accept(s).await.unwrap();
            let sender = VmessDatagrams::new(stream, mode);
            let receiver = VmessDatagrams::new(client, mode);
            sender.send_to(&payload, target).await.unwrap();
            sender.send_to(b"next", target).await.unwrap();
            let (source, first) = receiver.recv_packet().await.unwrap();
            assert_eq!(source.to_socket_addr(), Some(target));
            assert_eq!(first, payload);
            let mut second = [0; 4];
            assert_eq!(receiver.recv_from(&mut second).await.unwrap(), (4, target));
            assert_eq!(&second, b"next");
            if security == VmessSecurity::None {
                sender.send_to(&[], target).await.unwrap();
                sender.send_to(b"after EOF", target).await.unwrap();
                assert_eq!(
                    receiver.recv_packet().await.unwrap_err().kind(),
                    std::io::ErrorKind::UnexpectedEof
                );
            }
        }
    }
}
