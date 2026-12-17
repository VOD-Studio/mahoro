//! Authenticated Mieru TCP records for a configured peer.
//!
//! The carrier admission layer must enforce initial-record replay protection before
//! acting on received records. This codec owns the counters for one carrier.

use std::io;

use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use pbkdf2::pbkdf2_hmac_array;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::low_entropy::Encoding;
use crate::tcp_metadata::{MAX_SESSION_PAYLOAD, METADATA_LEN, SegmentKind, TcpMetadata};
use crate::traffic::{TrafficPattern, padding_bit};

pub(super) const NONCE_LEN: usize = 24;
pub(super) const TAG_LEN: usize = 16;
const HEADER_LEN: usize = METADATA_LEN + TAG_LEN;
pub(super) const INITIAL_HEADER_LEN: usize = NONCE_LEN + HEADER_LEN;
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
    pub low_entropy: bool,
}

/// The first authenticated record establishes both directional cipher states.
pub struct AcceptedRecord {
    pub record: Record,
    pub reader: RecordReader,
    pub writer: RecordWriter,
}

impl AcceptedRecord {
    pub(super) fn username(&self) -> &str {
        &self.writer.username
    }
}

/// The three receive keys for one configured account and clock epoch.
///
/// Rebuild at 120-second epoch changes when reusing the set across carriers.
pub struct ServerKeys {
    username: Box<str>,
    candidates: [XChaCha20Poly1305; 3],
}

pub(super) struct ServerCredential {
    username: Box<str>,
    hash: Zeroizing<[u8; 32]>,
}

pub(super) struct AuthenticatedHeader<'a> {
    pub(super) username: &'a str,
    pub(super) cipher: &'a XChaCha20Poly1305,
    nonce: Nonce,
    metadata: [u8; METADATA_LEN],
    input: &'a [u8],
}

/// Constructs the directional record codecs of a fresh client TCP carrier.
/// Use these same instances for the life of that carrier.
pub fn client(
    username: &str,
    password: &[u8],
    current_minute: u32,
) -> io::Result<(RecordReader, RecordWriter)> {
    let cipher = current_cipher(username, password, current_minute)?;
    let reader = RecordReader {
        cipher: cipher.clone(),
        next_nonce: None,
    };
    Ok((reader, RecordWriter::new(cipher, username)))
}

pub(super) fn current_cipher(
    username: &str,
    password: &[u8],
    current_minute: u32,
) -> io::Result<XChaCha20Poly1305> {
    validate_credentials(username, password)?;
    let password = hash_password(username, password);
    Ok(derive_cipher(&password, rounded_epoch(current_minute)))
}

impl ServerKeys {
    pub fn new(username: &str, password: &[u8], current_minute: u32) -> io::Result<Self> {
        Ok(ServerCredential::new(username, password)?.keys(current_minute))
    }

    /// Decodes the initial record against the configured account's key set.
    /// The writer responds with the matched key, using its own fresh nonce.
    pub fn accept(&self, input: &[u8], current_minute: u32) -> io::Result<Option<AcceptedRecord>> {
        if input.len() < INITIAL_HEADER_LEN {
            return Ok(None);
        }
        self.authenticate_header(input)
            .ok_or_else(authentication_error)?
            .decode(current_minute)
    }

    pub(super) fn matches_hint(&self, input: &[u8]) -> bool {
        let Some(nonce) = input.first_chunk::<NONCE_LEN>() else {
            return false;
        };
        user_hint(&self.username, nonce) == nonce[20..]
    }

    pub(super) fn authenticate_header<'a>(
        &'a self,
        input: &'a [u8],
    ) -> Option<AuthenticatedHeader<'a>> {
        if input.len() < INITIAL_HEADER_LEN {
            return None;
        }
        let (nonce, header) = input.split_first_chunk::<NONCE_LEN>()?;
        for cipher in &self.candidates {
            if let Ok(metadata) = decrypt_header(cipher, nonce, header) {
                return Some(AuthenticatedHeader {
                    username: &self.username,
                    cipher,
                    nonce: *nonce,
                    metadata,
                    input,
                });
            }
        }
        None
    }
}

impl ServerCredential {
    pub(super) fn new(username: &str, password: &[u8]) -> io::Result<Self> {
        validate_credentials(username, password)?;
        Ok(Self {
            username: username.into(),
            hash: hash_password(username, password),
        })
    }

    pub(super) fn username(&self) -> &str {
        &self.username
    }

    pub(super) fn keys(&self, current_minute: u32) -> ServerKeys {
        let epoch = rounded_epoch(current_minute);
        let candidates = [-KEY_EPOCH_SECS, 0, KEY_EPOCH_SECS]
            .map(|offset| derive_cipher(&self.hash, epoch + offset));
        ServerKeys {
            username: self.username.clone(),
            candidates,
        }
    }
}

impl AuthenticatedHeader<'_> {
    pub(super) fn decode(self, current_minute: u32) -> io::Result<Option<AcceptedRecord>> {
        let Some((record, next_nonce)) = decode_body(
            self.cipher,
            self.nonce,
            self.metadata,
            self.input,
            NONCE_LEN,
            current_minute,
        )?
        else {
            return Ok(None);
        };
        Ok(Some(AcceptedRecord {
            record,
            reader: RecordReader {
                cipher: self.cipher.clone(),
                next_nonce: Some(next_nonce),
            },
            writer: RecordWriter::new(self.cipher.clone(), self.username),
        }))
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

#[derive(Default)]
struct WireOptions<'a> {
    prefix: &'a [u8],
    suffix: &'a [u8],
    profile: Option<&'a TrafficPattern>,
    encoding: Option<Encoding>,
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
        self.append_record(
            output,
            metadata,
            payload,
            WireOptions {
                prefix: prefix_padding,
                suffix: suffix_padding,
                ..WireOptions::default()
            },
        )
    }

    pub(super) fn append_profiled(
        &mut self,
        output: &mut Vec<u8>,
        mut metadata: TcpMetadata,
        payload: &[u8],
        profile: &TrafficPattern,
        low_entropy: bool,
    ) -> io::Result<()> {
        let control = matches!(metadata.kind, SegmentKind::Session { .. });
        let encoding = if !control && low_entropy {
            profile.encoding()?
        } else {
            None
        };
        let wire_len = match encoding {
            Some(e) => usize::from(e.wire_len(payload.len())?),
            None => payload.len(),
        };
        let (prefix, suffix) = profile.padding(&self.username, wire_len, control, false)?;
        metadata.suffix_padding = suffix.len() as u8;
        if let SegmentKind::Data {
            ref mut prefix_padding,
            ..
        } = metadata.kind
        {
            *prefix_padding = prefix.len() as u8;
        }
        self.append_record(
            output,
            &metadata,
            payload,
            WireOptions {
                prefix: &prefix,
                suffix: &suffix,
                profile: Some(profile),
                encoding,
            },
        )
    }

    fn append_record(
        &mut self,
        output: &mut Vec<u8>,
        metadata: &TcpMetadata,
        payload: &[u8],
        wire: WireOptions<'_>,
    ) -> io::Result<()> {
        let WireOptions {
            prefix: prefix_padding,
            suffix: suffix_padding,
            profile,
            encoding,
        } = wire;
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
            None => nonce_for(&self.username, profile)?,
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
            let mut header = metadata.encode();
            if let Some(encoding) = encoding {
                encoding.apply(&mut header)?;
            }
            append_encrypted(&self.cipher, &mut nonce, output, &header)?;
            output.extend_from_slice(prefix_padding);
            if !payload.is_empty() {
                seal_payload(&self.cipher, &nonce, output, payload, encoding)?;
                increment_nonce(&mut nonce);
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

#[cfg(test)]
pub(super) fn make_nonce(username: &str) -> io::Result<Nonce> {
    nonce_for(username, None)
}

pub(super) fn nonce_for(username: &str, profile: Option<&TrafficPattern>) -> io::Result<Nonce> {
    let mut nonce = [0; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|err| io::Error::other(err.to_string()))?;
    if let Some(profile) = profile {
        profile.rewrite_nonce(&mut nonce);
    }
    let hint = user_hint(username, &nonce);
    nonce[20..].copy_from_slice(&hint);
    Ok(nonce)
}

fn user_hint(username: &str, nonce: &Nonce) -> [u8; 4] {
    let mut hash = Sha256::new();
    hash.update(username.as_bytes());
    hash.update(&nonce[..16]);
    let digest = hash.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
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

pub(super) fn authentication_error() -> io::Error {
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
    seal_payload(cipher, nonce, output, plaintext, None)?;
    increment_nonce(nonce);
    Ok(())
}

pub(crate) fn seal_payload(
    cipher: &XChaCha20Poly1305,
    nonce: &Nonce,
    output: &mut Vec<u8>,
    plaintext: &[u8],
    encoding: Option<Encoding>,
) -> io::Result<()> {
    let at = output.len();
    output.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_inout_detached(<&XNonce>::from(nonce), b"", (&mut output[at..]).into())
        .map_err(|_| authentication_error())?;
    if let Some(encoding) = encoding {
        let body = output.split_off(at);
        encoding.encode(&body, padding_bit(), output)?;
    }
    output.extend_from_slice(&tag);
    Ok(())
}

pub(super) fn decrypt_header(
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
    mut header: [u8; METADATA_LEN],
    input: &[u8],
    header_offset: usize,
    current_minute: u32,
) -> io::Result<Option<(Record, Nonce)>> {
    let encoding = Encoding::extract(&mut header)?;
    let metadata = TcpMetadata::decode(&header, current_minute)?;
    let payload_at = header_offset + HEADER_LEN + usize::from(metadata.prefix_padding());
    let payload_len = usize::from(metadata.payload_len);
    let wire_len = match encoding {
        Some(encoding) => usize::from(encoding.wire_len(payload_len)?),
        None => payload_len,
    };
    let payload_end = payload_at + encrypted_payload_len(wire_len);
    let consumed = payload_end + usize::from(metadata.suffix_padding);
    if input.len() < consumed {
        return Ok(None);
    }
    increment_nonce(&mut nonce);
    let payload = open_payload(
        cipher,
        &nonce,
        &input[payload_at..payload_end],
        payload_len,
        encoding,
    )?;
    if payload_len != 0 {
        increment_nonce(&mut nonce);
    }
    Ok(Some((
        Record {
            metadata,
            payload,
            consumed,
            low_entropy: encoding.is_some(),
        },
        nonce,
    )))
}

pub(crate) fn open_payload(
    cipher: &XChaCha20Poly1305,
    nonce: &Nonce,
    input: &[u8],
    payload_len: usize,
    encoding: Option<Encoding>,
) -> io::Result<Vec<u8>> {
    if payload_len == 0 {
        return Ok(Vec::new());
    }
    let (body, tag) = input
        .split_last_chunk::<TAG_LEN>()
        .ok_or_else(authentication_error)?;
    let mut payload = match encoding {
        Some(encoding) => encoding.decode(body, payload_len)?,
        None => body.to_vec(),
    };
    cipher
        .decrypt_inout_detached(nonce.into(), b"", payload.as_mut_slice().into(), tag.into())
        .map_err(|_| authentication_error())?;
    Ok(payload)
}
