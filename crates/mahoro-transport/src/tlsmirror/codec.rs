use std::io;

use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit};
use chacha20::cipher::StreamCipher;
use chacha20::{KeyIvInit, XChaCha20};
use hkdf::Hkdf;
use sha2::Sha256;

use super::{ALERT, APPLICATION_DATA, MAX_RECORD_PAYLOAD, Record, invalid};

const TAG_SIZE: usize = 16;
const EXPLICIT_NONCE_SIZE: usize = 8;
const PADDING_TRAILER: usize = 4;
const KEY_LABEL: &[u8] = b"v2ray-sp76YMKM-EkGrFUNL-rTJRJMkU:tlsmirror-encryption";
const MASK_LABEL: &[u8] = b"v2ray-sp76YMKM-EkGrFUNL-rTJRJMkU:tlsmirror-noncemask";
const WATERMARK_KEY: &[u8] =
    b"v2ray-xv64FXUU-GxMn8UYz-bTy6UDeE:tlsmirror-sequence-watermark-encryption";
const WATERMARK_NONCE: &[u8] =
    b"v2ray-xv64FXUU-GxMn8UYz-bTy6UDeE:tlsmirror-sequence-watermark-noncemask";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

impl Direction {
    fn tag(self) -> &'static [u8] {
        match self {
            Self::ClientToServer => b":c2s",
            Self::ServerToClient => b":s2c",
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RecordOptions {
    pub explicit_nonce: bool,
    pub padding: bool,
    pub sequence_watermark: bool,
}

impl RecordOptions {
    fn prefix(self) -> usize {
        usize::from(self.explicit_nonce) * EXPLICIT_NONCE_SIZE
    }

    fn trailer(self) -> usize {
        usize::from(self.padding) * PADDING_TRAILER
    }
}

/// Derives independent record keys for the two directions of one cover TLS handshake.
pub struct HandshakeKeys(Hkdf<Sha256>);

impl HandshakeKeys {
    pub fn new(primary_key: &[u8; 32], client_random: &[u8; 32], server_random: &[u8; 32]) -> Self {
        let mut prk = [0; 96];
        prk[..32].copy_from_slice(primary_key);
        prk[32..64].copy_from_slice(client_random);
        prk[64..].copy_from_slice(server_random);
        // INFALLIBLE: the 96-byte key exceeds SHA-256's required 32-byte minimum.
        Self(Hkdf::from_prk(&prk).expect("TLSMirror PRK length is fixed"))
    }

    fn expand<const N: usize>(&self, label: &[u8], tag: &[u8]) -> [u8; N] {
        let mut output = [0; N];
        // INFALLIBLE: all callers derive values of at most 32 bytes.
        self.0
            .expand_multi_info(&[label, tag], &mut output)
            .expect("TLSMirror key length is within the HKDF output limit");
        output
    }

    pub(super) fn enrollment_key(&self) -> [u8; 16] {
        self.expand(
            KEY_LABEL,
            b":connection-enrollment-re78HQNM-CmpRnPbr-PNJVRMhu",
        )
    }

    pub fn sender(&self, direction: Direction, version: [u8; 2], options: RecordOptions) -> Sender {
        Sender {
            key: self.cipher(direction, options),
            version: if version == [0; 2] { [3, 3] } else { version },
        }
    }

    pub fn receiver(&self, direction: Direction, options: RecordOptions) -> Receiver {
        Receiver(self.cipher(direction, options))
    }

    fn cipher(&self, direction: Direction, options: RecordOptions) -> Cipher {
        let tag = direction.tag();
        Cipher {
            aead: Aes128Gcm::new(&self.expand(KEY_LABEL, tag).into()),
            mask: self.expand(MASK_LABEL, tag),
            next: Some(0),
            options,
            watermark: options.sequence_watermark.then(|| {
                XChaCha20::new(
                    &self.expand(WATERMARK_KEY, tag).into(),
                    &self.expand(WATERMARK_NONCE, tag).into(),
                )
            }),
            watermark_active: false,
        }
    }
}

struct Cipher {
    aead: Aes128Gcm,
    mask: [u8; 12],
    next: Option<u64>,
    options: RecordOptions,
    watermark: Option<XChaCha20>,
    watermark_active: bool,
}

impl Cipher {
    fn nonce(&self, sequence: u64) -> [u8; 12] {
        let mut nonce = self.mask;
        for (mask, counter) in nonce[4..].iter_mut().zip(sequence.to_le_bytes()) {
            *mask ^= counter;
        }
        nonce
    }

    fn apply_watermark(&mut self, record: &mut Record) -> io::Result<()> {
        if self.watermark_active
            && matches!(record.kind(), APPLICATION_DATA | ALERT)
            && let Some(watermark) = &mut self.watermark
            && let Some(region) = record.payload_mut().last_chunk_mut::<TAG_SIZE>()
        {
            watermark
                .try_apply_keystream(region)
                .map_err(io::Error::other)?;
        }
        Ok(())
    }
}

pub struct Sender {
    key: Cipher,
    version: [u8; 2],
}

impl Sender {
    #[must_use]
    pub fn max_plaintext(&self) -> usize {
        MAX_RECORD_PAYLOAD - self.key.options.prefix() - self.key.options.trailer() - TAG_SIZE
    }

    /// Encodes one protected application record. Send it in the same order as other records
    /// passed through this sender.
    pub fn seal(&mut self, plaintext: &[u8]) -> io::Result<Record> {
        if plaintext.len() > self.max_plaintext() {
            return Err(invalid("tlsmirror: tls record is too large"));
        }
        let sequence = self
            .key
            .next
            .ok_or_else(|| invalid("tlsmirror: record sequence exhausted"))?;
        let prefix = self.key.options.prefix();
        let trailer = self.key.options.trailer();
        let size = prefix + plaintext.len() + trailer + TAG_SIZE;
        let mut record = Record::with_size(APPLICATION_DATA, self.version, size)?;
        let (explicit, encryption) = record.payload_mut().split_at_mut(prefix);
        if !explicit.is_empty() {
            explicit.copy_from_slice(&sequence.wrapping_add(1).to_be_bytes());
        }
        let (payload, tag) = encryption.split_at_mut(plaintext.len() + trailer);
        payload[..plaintext.len()].copy_from_slice(plaintext);
        if self.key.options.padding {
            payload[plaintext.len()..].copy_from_slice(&(plaintext.len() as u32).to_be_bytes());
        }
        let auth_tag = self
            .key
            .aead
            .encrypt_inout_detached(&self.key.nonce(sequence).into(), b"", payload.into())
            .map_err(io::Error::other)?;
        tag.copy_from_slice(&auth_tag);
        self.forward(&mut record)?;
        self.key.next = sequence.checked_add(1);
        self.key.watermark_active = true;
        Ok(record)
    }

    /// Applies the current watermark to an ordinary TLS record without consuming an AEAD nonce.
    pub fn forward(&mut self, record: &mut Record) -> io::Result<()> {
        self.key.apply_watermark(record)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum OpenedRecord {
    /// The caller forwards the ordinary TLS record after any watermark has been removed.
    Forward,
    Data(Vec<u8>),
    /// The record authenticated, but its padding trailer was invalid.
    Discard,
}

pub struct Receiver(Cipher);

impl Receiver {
    pub fn open(&mut self, record: &mut Record) -> io::Result<OpenedRecord> {
        let key = &mut self.0;
        key.apply_watermark(record)?;
        if record.kind() != APPLICATION_DATA {
            return Ok(OpenedRecord::Forward);
        }
        let Some(sequence) = key.next else {
            return Ok(OpenedRecord::Forward);
        };
        let Some((ciphertext, tag)) = record
            .payload()
            .get(key.options.prefix()..)
            .and_then(<[u8]>::split_last_chunk::<TAG_SIZE>)
        else {
            return Ok(OpenedRecord::Forward);
        };
        // Keep the TLS bytes available for forwarding when authentication fails.
        let mut plaintext = ciphertext.to_vec();
        if key
            .aead
            .decrypt_inout_detached(
                &key.nonce(sequence).into(),
                b"",
                plaintext.as_mut_slice().into(),
                &(*tag).into(),
            )
            .is_err()
        {
            return Ok(OpenedRecord::Forward);
        }
        key.next = sequence.checked_add(1);
        key.watermark_active = true;
        if key.options.padding && !remove_padding(&mut plaintext) {
            return Ok(OpenedRecord::Discard);
        }
        Ok(OpenedRecord::Data(plaintext))
    }
}

fn remove_padding(plaintext: &mut Vec<u8>) -> bool {
    let Some((body, trailer)) = plaintext.split_last_chunk::<PADDING_TRAILER>() else {
        return false;
    };
    let length = u32::from_be_bytes(*trailer) as usize;
    if length > body.len() {
        return false;
    }
    plaintext.truncate(length);
    true
}
