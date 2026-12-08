//! QUIC Initial packet protection and ClientHello reassembly.

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, Payload};
use hkdf::Hkdf;
use sha2::Sha256;

use super::{SniffError, TLS_HANDSHAKE_HEADER_LEN, sniff_client_hello};

pub(super) const QUIC_VERSION_1: u32 = 0x0000_0001;
pub(super) const QUIC_VERSION_2: u32 = 0x6b33_43cf;
const QUIC_DRAFT_29: u32 = 0xff00_001d;

pub(super) const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
pub(super) const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
const QUIC_DRAFT_29_INITIAL_SALT: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];

const MAX_CRYPTO_STREAM: usize = 64 * 1024;
const WORD_BITS: usize = u64::BITS as usize;
const INVALID: SniffError = SniffError::NotMatched("invalid QUIC packet");
const NOT_INITIAL: SniffError = SniffError::NotMatched("not a QUIC Initial");
const CRYPTO_LIMIT: SniffError =
    SniffError::NotMatched("QUIC crypto stream exceeds the sniffing limit");

#[derive(Clone, Copy)]
struct Version {
    salt: &'static [u8; 20],
    initial: u8,
    retry: u8,
    v2: bool,
}

impl Version {
    fn from_wire(number: [u8; 4]) -> Result<Self, SniffError> {
        let (salt, v2) = match u32::from_be_bytes(number) {
            QUIC_VERSION_1 => (&QUIC_V1_INITIAL_SALT, false),
            QUIC_VERSION_2 => (&QUIC_V2_INITIAL_SALT, true),
            QUIC_DRAFT_29 => (&QUIC_DRAFT_29_INITIAL_SALT, false),
            _ => return Err(SniffError::NotMatched("unsupported QUIC version")),
        };
        Ok(Self {
            salt,
            initial: u8::from(v2),
            retry: if v2 { 0 } else { 3 },
            v2,
        })
    }
}

/// Extracts SNI when one QUIC Initial datagram contains enough of the ClientHello.
pub fn sniff_quic(packet: &[u8]) -> Result<String, SniffError> {
    QuicSniffer::default()
        .receive(packet)?
        .ok_or(SniffError::NotMatched(
            "no complete ClientHello in QUIC datagram",
        ))
}

/// Tracks client QUIC Initials across datagrams, including coalescing and Retry.
#[derive(Default)]
pub struct QuicSniffer {
    version: Option<Version>,
    epochs: Vec<KeyEpoch>,
    crypto: CryptoStream,
}

impl QuicSniffer {
    /// Feeds the next datagram. Only a pending result needs more datagrams.
    pub fn receive(&mut self, datagram: &[u8]) -> Result<Option<String>, SniffError> {
        let mut remaining = datagram;
        while !remaining.is_empty() {
            let size = self.read_packet(remaining, remaining.len() != datagram.len())?;
            remaining = &remaining[size..];
        }
        self.crypto.server_name()
    }

    fn read_packet(&mut self, packet: &[u8], coalesced: bool) -> Result<usize, SniffError> {
        let mut input = Cursor(packet);
        let first = input.byte()?;
        if first & 0x80 == 0 {
            return if coalesced {
                Ok(packet.len())
            } else {
                Err(NOT_INITIAL)
            };
        }
        if first & 0x40 == 0 {
            return Err(NOT_INITIAL);
        }
        let wire_version = input.take(4)?.try_into().map_err(|_| INVALID)?;
        let version = match self.version {
            Some(version) => version,
            None => {
                let version = Version::from_wire(wire_version)?;
                self.version = Some(version);
                version
            }
        };
        let dcid_len = usize::from(input.byte()?);
        if dcid_len == 0 {
            return Err(INVALID);
        }
        let dcid = input.take(dcid_len)?;
        let scid_len = usize::from(input.byte()?);
        input.take(scid_len)?;
        let kind = (first & 0x30) >> 4;
        if kind == version.retry {
            return Ok(packet.len());
        }
        if kind == version.initial {
            input.length_prefixed()?;
        }
        let payload_len = input.length()?;
        let offset = packet.len() - input.0.len();
        input.take(payload_len)?;
        let end = offset + payload_len;
        if kind != version.initial {
            return Ok(end);
        }

        let packet = &packet[..end];
        let initial = Initial {
            packet,
            offset,
            sample: packet
                .get(offset + 4..offset + 20)
                .ok_or(INVALID)?
                .try_into()
                .map_err(|_| INVALID)?,
        };
        if let Some(decrypted) = self.decrypt(&initial, dcid, version) {
            self.crypto.read_frames(&decrypted)?;
        }
        Ok(end)
    }

    fn decrypt(&mut self, packet: &Initial<'_>, dcid: &[u8], version: Version) -> Option<Vec<u8>> {
        if self.epochs.is_empty() {
            self.epochs.push(KeyEpoch::new(dcid, version, None));
        }
        let mut largest = None;
        let mut tried_current_dcid = false;
        for epoch in &mut self.epochs {
            tried_current_dcid |= epoch.dcid == dcid;
            largest = largest.max(epoch.largest);
            if let Some(plaintext) = epoch.decrypt(packet) {
                return Some(plaintext);
            }
        }
        if tried_current_dcid {
            return None;
        }

        // Retry can change the keys without restarting the Initial packet number space.
        let mut candidate = KeyEpoch::new(dcid, version, largest);
        let plaintext = candidate.decrypt(packet)?;
        if self.epochs.len() == 2 {
            self.epochs[1] = candidate;
        } else {
            self.epochs.push(candidate);
        }
        Some(plaintext)
    }
}

struct Initial<'a> {
    packet: &'a [u8],
    offset: usize,
    sample: &'a [u8; 16],
}

struct KeyEpoch {
    dcid: Vec<u8>,
    aead: Aes128Gcm,
    protector: Aes128,
    iv: [u8; 12],
    largest: Option<u64>,
}

impl KeyEpoch {
    fn new(dcid: &[u8], version: Version, largest: Option<u64>) -> Self {
        let (key, iv, protector) = derive_quic_initial_keys(dcid, version.salt, version.v2);
        Self {
            dcid: dcid.to_vec(),
            aead: Aes128Gcm::new(&key.into()),
            protector: Aes128::new(&protector.into()),
            iv,
            largest,
        }
    }

    fn decrypt(&mut self, initial: &Initial<'_>) -> Option<Vec<u8>> {
        let mut mask = *initial.sample;
        self.protector.encrypt_block((&mut mask).into());
        let first = initial.packet[0] ^ (mask[0] & 0x0f);
        let pn_len = usize::from((first & 3) + 1);
        let (protected_header, ciphertext) = initial.packet.split_at(initial.offset + pn_len);
        let mut header = protected_header.to_vec();
        header[0] = first;
        let mut truncated = 0;
        for (byte, mask_byte) in header[initial.offset..].iter_mut().zip(&mask[1..]) {
            *byte ^= mask_byte;
            truncated = (truncated << 8) | u64::from(*byte);
        }
        let number = packet_number(pn_len, self.largest, truncated);
        let mut nonce = self.iv;
        for (byte, pn_byte) in nonce[4..].iter_mut().zip(number.to_be_bytes()) {
            *byte ^= pn_byte;
        }
        let plaintext = self
            .aead
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: ciphertext,
                    aad: &header,
                },
            )
            .ok()?;
        self.largest = self.largest.max(Some(number));
        Some(plaintext)
    }
}

fn packet_number(length: usize, largest: Option<u64>, truncated: u64) -> u64 {
    let expected = largest.map_or(0, |number| number + 1);
    let window = 1 << (length * 8);
    let half = window / 2;
    let candidate = (expected & !(window - 1)) | truncated;
    if candidate + half <= expected && candidate < (1 << 62) - window {
        candidate + window
    } else if candidate > expected + half && candidate >= window {
        candidate - window
    } else {
        candidate
    }
}

pub(super) fn derive_quic_initial_keys(
    dcid: &[u8],
    salt: &[u8],
    is_v2: bool,
) -> ([u8; 16], [u8; 12], [u8; 16]) {
    let initial_hkdf = Hkdf::<Sha256>::new(Some(salt), dcid);
    let mut client_secret = [0u8; 32];
    hkdf_expand_label(&initial_hkdf, b"client in", &mut client_secret);

    // INFALLIBLE: a 32-byte SHA-256 PRK always satisfies HKDF's length check.
    let secret_hkdf = Hkdf::<Sha256>::from_prk(&client_secret).expect("32-byte SHA-256 PRK");
    let (key_lbl, iv_lbl, hp_lbl): (&[u8], &[u8], &[u8]) = if is_v2 {
        (b"quicv2 key", b"quicv2 iv", b"quicv2 hp")
    } else {
        (b"quic key", b"quic iv", b"quic hp")
    };

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&secret_hkdf, key_lbl, &mut key);
    hkdf_expand_label(&secret_hkdf, iv_lbl, &mut iv);
    hkdf_expand_label(&secret_hkdf, hp_lbl, &mut hp);
    (key, iv, hp)
}

fn hkdf_expand_label(hkdf: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) {
    let full_label_len = 6 + label.len(); // "tls13 " + label
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let _ = hkdf.expand(&info, out);
}

#[derive(Default)]
struct CryptoStream {
    bytes: Vec<u8>,
    coverage: Vec<u64>,
    contiguous: usize,
}

impl CryptoStream {
    fn read_frames(&mut self, plaintext: &[u8]) -> Result<(), SniffError> {
        let mut input = Cursor(plaintext);
        while !input.0.is_empty() {
            match input.byte()? {
                0x00 | 0x01 => {} // PADDING and PING
                kind @ (0x02 | 0x03) => {
                    input.varint()?; // largest acknowledged
                    input.varint()?; // ACK delay
                    let pairs = input.length()?;
                    input.varint()?; // first ACK range
                    if pairs > input.0.len() / 2 {
                        return Err(INVALID);
                    }
                    for _ in 0..pairs {
                        input.varint()?;
                        input.varint()?;
                    }
                    if kind == 0x03 {
                        for _ in 0..3 {
                            input.varint()?;
                        }
                    }
                }
                0x06 => {
                    let offset = input.varint()?;
                    self.add(offset, input.length_prefixed()?)?;
                }
                0x1c => {
                    input.varint()?; // error code
                    input.varint()?; // frame type
                    input.length_prefixed()?; // reason phrase
                }
                _ => return Err(NOT_INITIAL),
            }
        }
        Ok(())
    }

    fn add(&mut self, offset: u64, data: &[u8]) -> Result<(), SniffError> {
        if data.is_empty() {
            return Ok(());
        }
        let start = usize::try_from(offset).map_err(|_| CRYPTO_LIMIT)?;
        let end = start
            .checked_add(data.len())
            .filter(|end| *end <= MAX_CRYPTO_STREAM)
            .ok_or(CRYPTO_LIMIT)?;
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
            self.coverage.resize(end.div_ceil(WORD_BITS), 0);
        }
        self.bytes[start..end].copy_from_slice(data);

        let mut index = start;
        while index < end {
            let bit = index % WORD_BITS;
            let count = (WORD_BITS - bit).min(end - index);
            self.coverage[index / WORD_BITS] |= (u64::MAX >> (WORD_BITS - count)) << bit;
            index += count;
        }
        if start <= self.contiguous {
            while self.contiguous < self.bytes.len() {
                let bit = self.contiguous % WORD_BITS;
                let word = self.coverage[self.contiguous / WORD_BITS] >> bit;
                let covered = word.trailing_ones() as usize;
                self.contiguous += covered;
                if covered < WORD_BITS - bit {
                    break;
                }
            }
        }
        Ok(())
    }

    fn server_name(&self) -> Result<Option<String>, SniffError> {
        let bytes = &self.bytes[..self.contiguous];
        if bytes.len() >= TLS_HANDSHAKE_HEADER_LEN {
            let size =
                usize::from(bytes[1]) << 16 | usize::from(bytes[2]) << 8 | usize::from(bytes[3]);
            if size + TLS_HANDSHAKE_HEADER_LEN > MAX_CRYPTO_STREAM {
                return Err(CRYPTO_LIMIT);
            }
        }
        match sniff_client_hello(bytes) {
            Ok(domain) => Ok(Some(domain)),
            Err(SniffError::NeedMoreData(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], SniffError> {
        let (head, tail) = self.0.split_at_checked(length).ok_or(INVALID)?;
        self.0 = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, SniffError> {
        let (&byte, tail) = self.0.split_first().ok_or(INVALID)?;
        self.0 = tail;
        Ok(byte)
    }

    fn varint(&mut self) -> Result<u64, SniffError> {
        let first = self.byte()?;
        let extra = (1 << (first >> 6)) - 1;
        let value = self
            .take(extra)?
            .iter()
            .fold(u64::from(first & 0x3f), |value, &byte| {
                (value << 8) | u64::from(byte)
            });
        Ok(value)
    }

    fn length(&mut self) -> Result<usize, SniffError> {
        usize::try_from(self.varint()?).map_err(|_| INVALID)
    }

    fn length_prefixed(&mut self) -> Result<&'a [u8], SniffError> {
        let length = self.length()?;
        self.take(length)
    }
}
