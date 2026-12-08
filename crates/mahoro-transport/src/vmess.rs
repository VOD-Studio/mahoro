//! VMess AEAD protocol codec (nested HMAC-SHA256 KDF, AuthID, sealed request/response headers,
//! and AES-128-GCM / ChaCha20-Poly1305 / None chunked data stream).
//!
//! Ported from `reference/mihomo/transport/vmess/{header.go,aead.go,conn.go,user.go}`.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use rand::RngExt;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::socks5::SocksAddr;
use crate::{packetaddr, shadowsocks::md5_rfc1321};

const VMESS_UUID_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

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

pub const VERSION: u8 = 1;
pub const OPT_CHUNK_STREAM: u8 = 0x01;

pub const CMD_TCP: u8 = 1;
pub const CMD_UDP: u8 = 2;
pub const CMD_MUX: u8 = 3;

pub const ATYP_IPV4: u8 = 1;
pub const ATYP_DOMAIN: u8 = 2;
pub const ATYP_IPV6: u8 = 3;

/// Maximum VMess AEAD data chunk size (matches `chunkSize = 1 << 14`).
const CHUNK_SIZE: usize = 1 << 14;
const TAG_SIZE: usize = 16;

/// VMess payload encryption mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VmessSecurity {
    Aes128Gcm = 3,
    Chacha20Poly1305 = 4,
    None = 5,
}

impl VmessSecurity {
    /// Parses a mihomo `cipher:` string (`auto`, `aes-128-gcm`, `chacha20-poly1305`, `none`).
    pub fn parse(s: &str) -> io::Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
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
    let enc_key: [u8; 16] = vmess_kdf(cmd_key, &[KDF_SALT_AUTH_ID_KEY])[..16]
        .try_into()
        .expect("16 bytes");
    let cipher = Aes128::new(&enc_key.into());
    let mut block = *auth_id;
    cipher.decrypt_block((&mut block).into());
    let expected_crc = u32::from_be_bytes([block[12], block[13], block[14], block[15]]);
    if crc32_ieee(&block[0..12]) != expected_crc {
        return None;
    }
    Some(i64::from_be_bytes(block[0..8].try_into().expect("8 bytes")))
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
    if data.len() < 16 + 18 + 8 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "VMess AEAD header too short",
        ));
    }
    let auth_id: [u8; 16] = data[0..16].try_into().expect("16 bytes");
    if verify_auth_id(cmd_key, &auth_id).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid VMess AuthID",
        ));
    }
    let enc_len = &data[16..34];
    let conn_nonce = &data[34..42];

    let len_key: [u8; 16] = vmess_kdf(cmd_key, &[KDF_SALT_HEADER_LEN_KEY, &auth_id, conn_nonce])
        [..16]
        .try_into()
        .expect("16 bytes");
    let len_iv: [u8; 12] = vmess_kdf(cmd_key, &[KDF_SALT_HEADER_LEN_IV, &auth_id, conn_nonce])
        [..12]
        .try_into()
        .expect("12 bytes");
    let len_plain = Aes128Gcm::new(&len_key.into())
        .decrypt(
            &len_iv.into(),
            Payload {
                msg: enc_len,
                aad: &auth_id,
            },
        )
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "VMess header len decrypt failed",
            )
        })?;
    let hdr_len = usize::from(u16::from_be_bytes([len_plain[0], len_plain[1]]));
    let total = 42 + hdr_len + TAG_SIZE;
    if data.len() < total {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated VMess AEAD header payload",
        ));
    }

    let hdr_key: [u8; 16] = vmess_kdf(cmd_key, &[KDF_SALT_HEADER_KEY, &auth_id, conn_nonce])[..16]
        .try_into()
        .expect("16 bytes");
    let hdr_iv: [u8; 12] = vmess_kdf(cmd_key, &[KDF_SALT_HEADER_IV, &auth_id, conn_nonce])[..12]
        .try_into()
        .expect("12 bytes");
    let plain = Aes128Gcm::new(&hdr_key.into())
        .decrypt(
            &hdr_iv.into(),
            Payload {
                msg: &data[42..total],
                aad: &auth_id,
            },
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "VMess header decrypt failed"))?;

    Ok((plain, total))
}

/// Seals the 4-byte VMess AEAD server response header (`[resp_v, opt, cmd, cmd_len]`).
#[must_use]
pub fn seal_aead_response_header(resp_key: &[u8; 16], resp_iv: &[u8; 16], resp_v: u8) -> Vec<u8> {
    let body = [resp_v, 0u8, 0u8, 0u8];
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
    pub command: u8,
    pub target: SocksAddr,
}

/// Decodes a plaintext VMess request header into a [`VmessRequestHeader`].
pub fn parse_request_header_body(body: &[u8]) -> io::Result<VmessRequestHeader> {
    let short_header =
        || io::Error::new(io::ErrorKind::UnexpectedEof, "VMess header body too short");
    let (body, checksum) = body.split_last_chunk::<4>().ok_or_else(short_header)?;
    let (fixed, tail) = body.split_first_chunk::<38>().ok_or_else(short_header)?;
    if fnv1a_32(body) != u32::from_be_bytes(*checksum) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "VMess header FNV-1a checksum mismatch",
        ));
    }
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
        let (prefix, address) = tail[..address_len]
            .split_first_chunk::<3>()
            .ok_or_else(short_header)?;
        let port = u16::from_be_bytes([prefix[0], prefix[1]]);
        match prefix[2] {
            ATYP_IPV4 => {
                let ip = address.first_chunk::<4>().ok_or_else(short_header)?;
                SocksAddr::Ipv4(std::net::Ipv4Addr::from(*ip), port)
            }
            ATYP_DOMAIN => {
                let (&len, text) = address.split_first().ok_or_else(short_header)?;
                let host = text.get(..usize::from(len)).ok_or_else(short_header)?;
                SocksAddr::Domain(String::from_utf8_lossy(host).into_owned(), port)
            }
            ATYP_IPV6 => {
                let ip = address.first_chunk::<16>().ok_or_else(short_header)?;
                SocksAddr::Ipv6(std::net::Ipv6Addr::from(*ip), port)
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported VMess atyp {other}"),
                ));
            }
        }
    };
    Ok(VmessRequestHeader {
        data_iv,
        data_key,
        resp_v,
        security,
        command,
        target,
    })
}

enum ChunkCipher {
    Aes128(Box<Aes128Gcm>),
    Chacha20(Box<ChaCha20Poly1305>),
    None,
}

impl ChunkCipher {
    fn new(security: VmessSecurity, key16: &[u8; 16]) -> Self {
        match security {
            VmessSecurity::Aes128Gcm => Self::Aes128(Box::new(Aes128Gcm::new(&(*key16).into()))),
            VmessSecurity::Chacha20Poly1305 => {
                // V2Ray ChaCha20 key expansion: MD5(key16) || MD5(MD5(key16))
                let k1 = md5_rfc1321(key16);
                let k2 = md5_rfc1321(&k1);
                let mut key32 = [0u8; 32];
                key32[..16].copy_from_slice(&k1);
                key32[16..32].copy_from_slice(&k2);
                Self::Chacha20(Box::new(ChaCha20Poly1305::new(&key32.into())))
            }
            VmessSecurity::None => Self::None,
        }
    }

    fn overhead(&self) -> usize {
        match self {
            Self::Aes128(_) | Self::Chacha20(_) => TAG_SIZE,
            Self::None => 0,
        }
    }

    fn seal(&self, count: u16, iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; 12];
        nonce[0..2].copy_from_slice(&count.to_be_bytes());
        nonce[2..12].copy_from_slice(&iv[2..12]);
        match self {
            Self::Aes128(c) => c.encrypt(&nonce.into(), plain).expect("VMess AEAD seal"),
            Self::Chacha20(c) => c.encrypt(&nonce.into(), plain).expect("VMess AEAD seal"),
            Self::None => plain.to_vec(),
        }
    }

    fn open(&self, count: u16, iv: &[u8; 16], ct: &[u8]) -> io::Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        nonce[0..2].copy_from_slice(&count.to_be_bytes());
        nonce[2..12].copy_from_slice(&iv[2..12]);
        match self {
            Self::Aes128(c) => c.decrypt(&nonce.into(), ct).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "VMess chunk decrypt failed")
            }),
            Self::Chacha20(c) => c.decrypt(&nonce.into(), ct).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "VMess chunk decrypt failed")
            }),
            Self::None => Ok(ct.to_vec()),
        }
    }
}

enum VmessReadState {
    RespHeaderLen,
    RespHeaderBody { body_len: usize },
    ChunkLen,
    ChunkBody { chunk_len: usize },
}

/// Async VMess AEAD stream (`AsyncRead + AsyncWrite`) usable for both client and server sides.
pub struct VmessStream<IO> {
    io: IO,
    reader: VmessReader,
    writer: VmessWriter,
    read_plain: VecDeque<u8>,
}

struct VmessReader {
    state: VmessReadState,
    resp_v: u8,
    cipher: ChunkCipher,
    iv: [u8; 16],
    key: [u8; 16],
    count: u16,
    raw: Vec<u8>,
    eof: bool,
}

struct VmessWriter {
    cipher: ChunkCipher,
    iv: [u8; 16],
    count: u16,
    buffer: Vec<u8>,
    position: usize,
}

impl<IO> VmessStream<IO> {
    /// Creates a VMess AEAD client stream, queuing the sealed AEAD request header for transmission.
    pub fn client(
        io: IO,
        uuid: Uuid,
        security: VmessSecurity,
        command: u8,
        target: &SocksAddr,
    ) -> io::Result<Self> {
        let mut rng = rand::rng();
        let mut data_iv = [0u8; 16];
        let mut data_key = [0u8; 16];
        rng.fill(&mut data_iv);
        rng.fill(&mut data_key);
        let resp_v: u8 = rng.random();
        let pad_len: u8 = rng.random::<u8>() % 16;

        let mut hdr = Vec::with_capacity(64);
        hdr.push(VERSION);
        hdr.extend_from_slice(&data_iv);
        hdr.extend_from_slice(&data_key);
        hdr.push(resp_v);
        hdr.push(OPT_CHUNK_STREAM);
        hdr.push((pad_len << 4) | (security as u8));
        hdr.push(0x00); // reserved
        hdr.push(command);
        if command != CMD_MUX {
            hdr.extend_from_slice(&target.port().to_be_bytes());
            match target {
                SocksAddr::Ipv4(ip, _) => {
                    hdr.push(ATYP_IPV4);
                    hdr.extend_from_slice(&ip.octets());
                }
                SocksAddr::Domain(host, _) => {
                    let bytes = host.as_bytes();
                    let len = u8::try_from(bytes.len()).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "VMess domain exceeds 255 bytes",
                        )
                    })?;
                    hdr.push(ATYP_DOMAIN);
                    hdr.push(len);
                    hdr.extend_from_slice(bytes);
                }
                SocksAddr::Ipv6(ip, _) => {
                    hdr.push(ATYP_IPV6);
                    hdr.extend_from_slice(&ip.octets());
                }
            }
        }
        for _ in 0..pad_len {
            hdr.push(rng.random());
        }
        let checksum = fnv1a_32(&hdr);
        hdr.extend_from_slice(&checksum.to_be_bytes());

        let cmd_key = command_key(uuid);
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let sealed_header = seal_aead_request_header(&cmd_key, &hdr, now_secs);

        // Response keys in VMess AEAD are SHA-256(req_key)[..16] and SHA-256(req_iv)[..16].
        let resp_key: [u8; 16] = Sha256::digest(data_key)[..16].try_into().expect("16 bytes");
        let resp_iv: [u8; 16] = Sha256::digest(data_iv)[..16].try_into().expect("16 bytes");

        Ok(Self {
            io,
            reader: VmessReader {
                state: VmessReadState::RespHeaderLen,
                resp_v,
                cipher: ChunkCipher::new(security, &resp_key),
                iv: resp_iv,
                key: resp_key,
                count: 0,
                raw: Vec::with_capacity(4096),
                eof: false,
            },
            writer: VmessWriter {
                cipher: ChunkCipher::new(security, &data_key),
                iv: data_iv,
                count: 0,
                buffer: sealed_header,
                position: 0,
            },
            read_plain: VecDeque::new(),
        })
    }

    /// Creates the server half of a VMess AEAD stream after the request header has been decrypted.
    pub fn server_from_parsed(
        io: IO,
        data_iv: [u8; 16],
        data_key: [u8; 16],
        resp_v: u8,
        security: VmessSecurity,
        leftover_bytes: Vec<u8>,
    ) -> Self {
        let resp_key: [u8; 16] = Sha256::digest(data_key)[..16].try_into().expect("16 bytes");
        let resp_iv: [u8; 16] = Sha256::digest(data_iv)[..16].try_into().expect("16 bytes");
        let sealed_resp = seal_aead_response_header(&resp_key, &resp_iv, resp_v);

        Self {
            io,
            reader: VmessReader {
                state: VmessReadState::ChunkLen,
                resp_v,
                cipher: ChunkCipher::new(security, &data_key),
                iv: data_iv,
                key: data_key,
                count: 0,
                raw: leftover_bytes,
                eof: false,
            },
            writer: VmessWriter {
                cipher: ChunkCipher::new(security, &resp_key),
                iv: resp_iv,
                count: 0,
                buffer: sealed_resp,
                position: 0,
            },
            read_plain: VecDeque::new(),
        }
    }
}

impl VmessReader {
    fn decode_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            match self.state {
                VmessReadState::RespHeaderLen => {
                    if self.raw.len() < 2 + TAG_SIZE {
                        return Ok(None);
                    }
                    let enc: Vec<u8> = self.raw.drain(..2 + TAG_SIZE).collect();
                    let k: [u8; 16] = vmess_kdf(&self.key, &[KDF_SALT_RESP_LEN_KEY])[..16]
                        .try_into()
                        .expect("16 bytes");
                    let iv: [u8; 12] = vmess_kdf(&self.iv, &[KDF_SALT_RESP_LEN_IV])[..12]
                        .try_into()
                        .expect("12 bytes");
                    let plain = Aes128Gcm::new(&k.into())
                        .decrypt(&iv.into(), enc.as_slice())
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
                    if self.raw.len() < needed {
                        return Ok(None);
                    }
                    let enc: Vec<u8> = self.raw.drain(..needed).collect();
                    let k: [u8; 16] = vmess_kdf(&self.key, &[KDF_SALT_RESP_KEY])[..16]
                        .try_into()
                        .expect("16 bytes");
                    let iv: [u8; 12] = vmess_kdf(&self.iv, &[KDF_SALT_RESP_IV])[..12]
                        .try_into()
                        .expect("12 bytes");
                    let plain = Aes128Gcm::new(&k.into())
                        .decrypt(&iv.into(), enc.as_slice())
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
                    self.state = VmessReadState::ChunkLen;
                }
                VmessReadState::ChunkLen => {
                    if self.raw.len() < 2 {
                        return Ok(None);
                    }
                    let chunk_len = usize::from(u16::from_be_bytes([self.raw[0], self.raw[1]]));
                    self.raw.drain(..2);
                    if chunk_len == 0 && self.cipher.overhead() == 0 {
                        self.eof = true;
                        return Ok(None);
                    }
                    self.state = VmessReadState::ChunkBody { chunk_len };
                }
                VmessReadState::ChunkBody { chunk_len } => {
                    if self.raw.len() < chunk_len {
                        return Ok(None);
                    }
                    let ct: Vec<u8> = self.raw.drain(..chunk_len).collect();
                    let plain = self.cipher.open(self.count, &self.iv, &ct)?;
                    self.count = self.count.wrapping_add(1);
                    self.state = VmessReadState::ChunkLen;
                    return Ok(Some(plain));
                }
            }
        }
    }
}

impl VmessReader {
    fn poll_chunk(
        &mut self,
        io: &mut (impl AsyncRead + Unpin),
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<Vec<u8>>>> {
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

            let mut input = [0u8; 4096];
            let mut read = ReadBuf::new(&mut input);
            std::task::ready!(Pin::new(&mut *io).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                self.eof = true;
                if !self.raw.is_empty() || matches!(self.state, VmessReadState::ChunkBody { .. }) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated VMess chunk",
                    )));
                }
                return Poll::Ready(Ok(None));
            }
            self.raw.extend_from_slice(read.filled());
        }
    }
}

impl VmessWriter {
    fn queue_chunk(&mut self, payload: &[u8]) {
        let sealed = self.cipher.seal(self.count, &self.iv, payload);
        self.count = self.count.wrapping_add(1);
        self.buffer
            .extend_from_slice(&(sealed.len() as u16).to_be_bytes());
        self.buffer.extend_from_slice(&sealed);
    }

    fn poll_drain(
        &mut self,
        io: &mut (impl AsyncWrite + Unpin),
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.position < self.buffer.len() {
            let size = std::task::ready!(
                Pin::new(&mut *io).poll_write(cx, &self.buffer[self.position..])
            )?;
            if size == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "VMess underlying write closed",
                )));
            }
            self.position += size;
        }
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
            this.read_plain = chunk.into();
        }

        let remaining = buf.remaining().min(this.read_plain.len());
        let (first, second) = this.read_plain.as_slices();
        let first_len = remaining.min(first.len());
        buf.put_slice(&first[..first_len]);
        buf.put_slice(&second[..remaining - first_len]);
        this.read_plain.drain(..remaining);
        Poll::Ready(Ok(()))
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

        let chunk_len = buf.len().min(CHUNK_SIZE - this.writer.cipher.overhead());
        this.writer.queue_chunk(&buf[..chunk_len]);
        // The plaintext was accepted once the encrypted chunk was queued.
        let _ = this.writer.poll_drain(&mut this.io, cx)?;
        Poll::Ready(Ok(chunk_len))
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
    mode: VmessDatagramMode,
    reader: Mutex<(ReadHalf<IO>, VmessReader)>,
    writer: Mutex<(WriteHalf<IO>, VmessWriter)>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> VmessDatagrams<IO> {
    pub fn new(stream: VmessStream<IO>, mode: VmessDatagramMode) -> Self {
        let (read, write) = tokio::io::split(stream.io);
        Self {
            mode,
            reader: Mutex::new((read, stream.reader)),
            writer: Mutex::new((write, stream.writer)),
        }
    }

    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        let mut packet = Vec::new();
        let data = match self.mode {
            VmessDatagramMode::Fixed(_) => payload,
            VmessDatagramMode::PacketAddr => {
                packetaddr::encode_address(target, &mut packet)?;
                packet.extend_from_slice(payload);
                &packet
            }
        };
        let mut writer = self.writer.lock().await;
        let (io, cipher) = &mut *writer;
        if data.len() > usize::from(u16::MAX) - cipher.cipher.overhead() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VMess datagram too large",
            ));
        }
        poll_fn(|cx| cipher.poll_drain(io, cx)).await?;
        // VMess's encrypted datagram writers skip an empty fixed-destination write.
        // A zero-length plaintext chunk, on the other hand, ends the association.
        if !data.is_empty() || cipher.cipher.overhead() == 0 {
            cipher.queue_chunk(data);
            poll_fn(|cx| cipher.poll_drain(io, cx)).await?;
        }
        io.flush().await?;
        Ok(data.len())
    }

    pub async fn recv_from(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut reader = self.reader.lock().await;
        let (io, cipher) = &mut *reader;
        let chunk = poll_fn(|cx| cipher.poll_chunk(io, cx))
            .await?
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "VMess packet stream closed")
            })?;
        let (source, payload) = match self.mode {
            VmessDatagramMode::Fixed(source) => (source, chunk.as_slice()),
            VmessDatagramMode::PacketAddr => packetaddr::decode_packet(&chunk)?,
        };
        let size = payload.len();
        output
            .get_mut(..size)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "VMess datagram buffer too small",
                )
            })?
            .copy_from_slice(payload);
        Ok((size, source))
    }
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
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
        CMD_TCP, VmessSecurity, VmessStream, command_key, open_aead_request_header,
        parse_request_header_body,
    };

    #[tokio::test]
    async fn vmess_aead_client_server_roundtrip_all_ciphers() {
        let uid = Uuid::new_v4();
        let cmd_key = command_key(uid);
        let target = SocksAddr::Domain("example.com".to_string(), 443);

        for sec in [
            VmessSecurity::Aes128Gcm,
            VmessSecurity::Chacha20Poly1305,
            VmessSecurity::None,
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
                let mut vs = VmessStream::server_from_parsed(
                    s,
                    parsed_hdr.data_iv,
                    parsed_hdr.data_key,
                    parsed_hdr.resp_v,
                    parsed_hdr.security,
                    leftover,
                );
                let mut payload = vec![0u8; 18_000];
                vs.read_exact(&mut payload).await.unwrap();
                vs.write_all(&payload).await.unwrap();
                vs.flush().await.unwrap();
            });

            let mut client = VmessStream::client(c, uid, sec, CMD_TCP, &target).unwrap();
            let msg = vec![0x3Cu8; 18_000];
            client.write_all(&msg).await.unwrap();
            client.flush().await.unwrap();
            let mut echoed = vec![0u8; 18_000];
            client.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, msg);
            srv.await.unwrap();
        }
    }
}
