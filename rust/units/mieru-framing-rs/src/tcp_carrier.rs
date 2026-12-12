//! Authenticated Mieru TCP records for a configured peer.
//!
//! The carrier admission layer must enforce initial-record replay protection before
//! acting on received records. This codec owns the counters for one carrier.

use std::io;

use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use pbkdf2::pbkdf2_hmac_array;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::tcp_metadata::{MAX_SESSION_PAYLOAD, METADATA_LEN, SegmentKind, TcpMetadata};

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = METADATA_LEN + TAG_LEN;
const INITIAL_HEADER_LEN: usize = NONCE_LEN + HEADER_LEN;
const MAX_USERNAME_LEN: usize = 64;
const KEY_EPOCH_SECS: i64 = 120;
const KEY_ITERATIONS: u32 = 64;

type Nonce = [u8; NONCE_LEN];

pub struct RecordReader {
    cipher: XChaCha20Poly1305,
    next_nonce: Option<Nonce>,
}

pub struct RecordWriter {
    cipher: XChaCha20Poly1305,
    next_nonce: Option<Nonce>,
    username: Box<str>,
}

/// The caller retains the input and advances it by `consumed` after decoding.
#[derive(Debug, PartialEq, Eq)]
pub struct Record {
    pub metadata: TcpMetadata,
    pub payload: Vec<u8>,
    pub consumed: usize,
}

/// The first authenticated record establishes both directional cipher states.
pub struct AcceptedRecord {
    pub record: Record,
    pub reader: RecordReader,
    pub writer: RecordWriter,
}

/// The three receive keys for one configured account and clock epoch.
///
/// Rebuild at 120-second epoch changes when reusing the set across carriers.
pub struct ServerKeys {
    username: Box<str>,
    candidates: [XChaCha20Poly1305; 3],
}

/// Constructs the directional record codecs of a fresh client TCP carrier.
/// Use these same instances for the life of that carrier.
pub fn client(
    username: &str,
    password: &[u8],
    current_minute: u32,
) -> io::Result<(RecordReader, RecordWriter)> {
    validate_credentials(username, password)?;
    let password = hash_password(username, password);
    let cipher = derive_cipher(&password, rounded_epoch(current_minute));
    let reader = RecordReader {
        cipher: cipher.clone(),
        next_nonce: None,
    };
    Ok((reader, RecordWriter::new(cipher, username)))
}

impl ServerKeys {
    pub fn new(username: &str, password: &[u8], current_minute: u32) -> io::Result<Self> {
        validate_credentials(username, password)?;
        let password = hash_password(username, password);
        let epoch = rounded_epoch(current_minute);
        let candidates = [-KEY_EPOCH_SECS, 0, KEY_EPOCH_SECS]
            .map(|offset| derive_cipher(&password, epoch + offset));
        Ok(Self {
            username: username.into(),
            candidates,
        })
    }

    /// Decodes the initial record against the configured account's key set.
    /// The writer responds with the matched key, using its own fresh nonce.
    pub fn accept(&self, input: &[u8], current_minute: u32) -> io::Result<Option<AcceptedRecord>> {
        if input.len() < INITIAL_HEADER_LEN {
            return Ok(None);
        }
        let (nonce, header) = input
            .split_first_chunk::<NONCE_LEN>()
            .ok_or_else(authentication_error)?;
        for cipher in &self.candidates {
            let Ok(plaintext) = decrypt_header(cipher, nonce, header) else {
                continue;
            };
            let Some((record, next_nonce)) =
                decode_body(cipher, *nonce, plaintext, input, NONCE_LEN, current_minute)?
            else {
                return Ok(None);
            };
            return Ok(Some(AcceptedRecord {
                record,
                reader: RecordReader {
                    cipher: cipher.clone(),
                    next_nonce: Some(next_nonce),
                },
                writer: RecordWriter::new(cipher.clone(), &self.username),
            }));
        }
        Err(authentication_error())
    }
}

impl RecordReader {
    /// Reads one whole authenticated record from buffered TCP bytes. An
    /// incomplete record leaves both the input and the nonce state unchanged.
    pub fn decode(&mut self, input: &[u8], current_minute: u32) -> io::Result<Option<Record>> {
        let (nonce, offset) = match self.next_nonce {
            Some(nonce) => (nonce, 0),
            None => {
                let Some(nonce) = input.first_chunk::<NONCE_LEN>() else {
                    return Ok(None);
                };
                (*nonce, NONCE_LEN)
            }
        };
        if input.len() < offset + HEADER_LEN {
            return Ok(None);
        }
        let header = decrypt_header(&self.cipher, &nonce, &input[offset..])?;
        let Some((record, next_nonce)) =
            decode_body(&self.cipher, nonce, header, input, offset, current_minute)?
        else {
            return Ok(None);
        };
        self.next_nonce = Some(next_nonce);
        Ok(Some(record))
    }
}

impl RecordWriter {
    fn new(cipher: XChaCha20Poly1305, username: &str) -> Self {
        Self {
            cipher,
            next_nonce: None,
            username: username.into(),
        }
    }

    /// Appends exactly one encrypted record with the supplied ordinary
    /// padding. Write the appended bytes in full before using this writer for
    /// another record or discard the carrier on an I/O failure.
    pub fn append(
        &mut self,
        output: &mut Vec<u8>,
        metadata: &TcpMetadata,
        payload: &[u8],
        prefix_padding: &[u8],
        suffix_padding: &[u8],
    ) -> io::Result<()> {
        if payload.len() != usize::from(metadata.payload_len)
            || prefix_padding.len() != usize::from(metadata.prefix_padding())
            || suffix_padding.len() != usize::from(metadata.suffix_padding)
            || (matches!(metadata.kind, SegmentKind::Session { .. })
                && metadata.payload_len > MAX_SESSION_PAYLOAD)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Mieru TCP record lengths disagree with metadata",
            ));
        }
        let first = self.next_nonce.is_none();
        let mut nonce = match self.next_nonce {
            Some(nonce) => nonce,
            None => make_nonce(&self.username)?,
        };
        let start = output.len();
        output.reserve(
            if first { NONCE_LEN } else { 0 }
                + HEADER_LEN
                + prefix_padding.len()
                + encrypted_payload_len(payload.len())
                + suffix_padding.len(),
        );
        if first {
            output.extend_from_slice(&nonce);
        }
        let result = (|| {
            append_encrypted(&self.cipher, &mut nonce, output, &metadata.encode())?;
            output.extend_from_slice(prefix_padding);
            if !payload.is_empty() {
                append_encrypted(&self.cipher, &mut nonce, output, payload)?;
            }
            output.extend_from_slice(suffix_padding);
            Ok(())
        })();
        if result.is_err() {
            output.truncate(start);
        } else {
            self.next_nonce = Some(nonce);
        }
        result
    }
}

pub(super) fn validate_credentials(username: &str, password: &[u8]) -> io::Result<()> {
    if username.is_empty() || username.len() > MAX_USERNAME_LEN || password.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Mieru credentials",
        ));
    }
    Ok(())
}

fn hash_password(username: &str, password: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(password);
    hash.update([0]);
    hash.update(username.as_bytes());
    Zeroizing::new(hash.finalize().into())
}

fn rounded_epoch(current_minute: u32) -> i64 {
    // The boundary is halfway through a two-minute epoch, on a whole minute.
    i64::from(current_minute.div_ceil(2)) * KEY_EPOCH_SECS
}

fn derive_cipher(password: &[u8; 32], epoch: i64) -> XChaCha20Poly1305 {
    let salt = Sha256::digest(epoch.to_be_bytes());
    let key = Zeroizing::new(pbkdf2_hmac_array::<Sha256, 32>(
        password,
        &salt,
        KEY_ITERATIONS,
    ));
    XChaCha20Poly1305::new((&*key).into())
}

fn make_nonce(username: &str) -> io::Result<Nonce> {
    let mut nonce = [0; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|err| io::Error::other(err.to_string()))?;
    let mut hash = Sha256::new();
    hash.update(username.as_bytes());
    hash.update(&nonce[..16]);
    nonce[20..].copy_from_slice(&hash.finalize()[..4]);
    Ok(nonce)
}

fn increment_nonce(nonce: &mut Nonce) {
    for byte in nonce.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

fn encrypted_payload_len(len: usize) -> usize {
    if len == 0 { 0 } else { len + TAG_LEN }
}

fn authentication_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Mieru TCP authentication failed",
    )
}

fn append_encrypted(
    cipher: &XChaCha20Poly1305,
    nonce: &mut Nonce,
    output: &mut Vec<u8>,
    plaintext: &[u8],
) -> io::Result<()> {
    let at = output.len();
    output.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_inout_detached(<&XNonce>::from(&*nonce), b"", (&mut output[at..]).into())
        .map_err(|_| authentication_error())?;
    output.extend_from_slice(&tag);
    increment_nonce(nonce);
    Ok(())
}

fn decrypt_header(
    cipher: &XChaCha20Poly1305,
    nonce: &Nonce,
    ciphertext: &[u8],
) -> io::Result<[u8; METADATA_LEN]> {
    let mut header = [0; METADATA_LEN];
    header.copy_from_slice(&ciphertext[..METADATA_LEN]);
    let tag =
        Tag::try_from(&ciphertext[METADATA_LEN..HEADER_LEN]).map_err(|_| authentication_error())?;
    cipher
        .decrypt_inout_detached(nonce.into(), b"", header.as_mut_slice().into(), &tag)
        .map_err(|_| authentication_error())?;
    Ok(header)
}

fn decode_body(
    cipher: &XChaCha20Poly1305,
    mut nonce: Nonce,
    header: [u8; METADATA_LEN],
    input: &[u8],
    header_offset: usize,
    current_minute: u32,
) -> io::Result<Option<(Record, Nonce)>> {
    let metadata = TcpMetadata::decode(&header, current_minute)?;
    let payload_at = header_offset + HEADER_LEN + usize::from(metadata.prefix_padding());
    let payload_len = usize::from(metadata.payload_len);
    let payload_end = payload_at + encrypted_payload_len(payload_len);
    let consumed = payload_end + usize::from(metadata.suffix_padding);
    if input.len() < consumed {
        return Ok(None);
    }
    increment_nonce(&mut nonce);
    let mut payload = input[payload_at..payload_at + payload_len].to_vec();
    if payload_len != 0 {
        let tag = Tag::try_from(&input[payload_at + payload_len..payload_end])
            .map_err(|_| authentication_error())?;
        cipher
            .decrypt_inout_detached((&nonce).into(), b"", payload.as_mut_slice().into(), &tag)
            .map_err(|_| authentication_error())?;
        increment_nonce(&mut nonce);
    }
    Ok(Some((
        Record {
            metadata,
            payload,
            consumed,
        },
        nonce,
    )))
}
