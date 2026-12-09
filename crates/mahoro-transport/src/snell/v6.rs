//! Snell v6 records in the default, unshaped and unsafe-raw modes.

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use rand::RngExt;

use super::framed::{
    Cipher, Codec, Framed, HEADER_LEN, SALT_LEN, SEALED_HEADER_LEN, TAG_LEN, VERSION, invalid,
    make_header,
};
use super::v6_profile::Profile;
use crate::shadowsocks::ZeroChunk;

const MAX_PAYLOAD: usize = u16::MAX as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V6Mode {
    Default,
    Unshaped,
    UnsafeRaw,
}

impl V6Mode {
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "" | "default" => Ok(Self::Default),
            "unshaped" => Ok(Self::Unshaped),
            "unsafe-raw" => Ok(Self::UnsafeRaw),
            _ => Err(format!("snell v6 unknown mode: {name}")),
        }
    }
}

pub fn validate_v6_psk(psk: &[u8]) -> Result<(), String> {
    if (12..=255).contains(&psk.len()) {
        Ok(())
    } else {
        Err("snell v6 psk length must be between 12 and 255 bytes".to_owned())
    }
}

enum ReadFrame {
    Salt,
    Header,
    Body { padding: usize, length: usize },
}

pub(super) struct V6Codec {
    psk: Vec<u8>,
    profile: Option<Profile>,
    mode: V6Mode,
    reading: ReadFrame,
    read_cipher: Option<Cipher>,
    read_seq: u32,
    writer: Option<Writer>,
}

pub(super) type V6Stream<IO> = Framed<IO, V6Codec>;

pub(super) fn stream<IO>(io: IO, mode: V6Mode, psk: Vec<u8>) -> V6Stream<IO> {
    let profile = matches!(mode, V6Mode::Default).then(|| Profile::new(&psk));
    let reading = if matches!(mode, V6Mode::UnsafeRaw) {
        ReadFrame::Header
    } else {
        ReadFrame::Salt
    };
    Framed::new(
        io,
        V6Codec {
            psk,
            profile,
            mode,
            reading,
            read_cipher: None,
            read_seq: 0,
            writer: None,
        },
    )
}

impl V6Codec {
    fn read_prefix_len(&self) -> usize {
        self.profile
            .as_ref()
            .map_or(0, |profile| profile.prefix_len(self.read_seq))
    }

    fn raw(&self) -> bool {
        matches!(self.mode, V6Mode::UnsafeRaw)
    }
}

impl Codec for V6Codec {
    fn input_len(&self) -> usize {
        match self.reading {
            ReadFrame::Salt => self
                .profile
                .as_ref()
                .map_or(SALT_LEN, |profile| profile.salt_block_len),
            ReadFrame::Header if self.raw() => HEADER_LEN,
            ReadFrame::Header => self.read_prefix_len() + SEALED_HEADER_LEN,
            ReadFrame::Body { padding, length: 0 } => padding,
            ReadFrame::Body { padding, length } => {
                padding + length + if self.raw() { 0 } else { TAG_LEN }
            }
        }
    }

    fn expects_body(&self) -> bool {
        matches!(self.reading, ReadFrame::Body { .. })
    }

    fn decode(&mut self, wire: &mut [u8]) -> io::Result<Option<Bytes>> {
        match self.reading {
            ReadFrame::Salt => {
                let salt;
                let key_salt = if let Some(profile) = &self.profile {
                    salt = profile.extract_salt(wire);
                    salt.as_slice()
                } else {
                    wire
                };
                self.read_cipher = Some(Cipher::new(&self.psk, key_salt)?);
                self.reading = ReadFrame::Header;
            }
            ReadFrame::Header => {
                let prefix = self.read_prefix_len();
                let plain;
                let header = if let Some(cipher) = &mut self.read_cipher {
                    plain = cipher.open(&wire[prefix..], &wire[..prefix])?;
                    plain.as_slice()
                } else {
                    wire
                };
                if header[0] != VERSION || self.profile.is_none() && header[1..3] != [0, 0] {
                    return Err(invalid("snell v6 invalid record header"));
                }
                let padding = usize::from(u16::from_be_bytes([header[3], header[4]]));
                let length = usize::from(u16::from_be_bytes([header[5], header[6]]));
                if self.profile.is_none() && padding != 0 {
                    return Err(invalid("snell v6 unexpected padding in record"));
                }
                self.read_seq = self.read_seq.wrapping_add(1);
                if length == 0 && padding == 0 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, ZeroChunk));
                }
                self.reading = ReadFrame::Body { padding, length };
            }
            ReadFrame::Body { padding, length } => {
                self.reading = ReadFrame::Header;
                if length == 0 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, ZeroChunk));
                }
                let (padding, ciphertext) = wire.split_at_mut(padding);
                if let Some(profile) = &self.profile {
                    profile.mix(self.read_seq.wrapping_sub(1), padding, ciphertext);
                }
                let payload = if let Some(cipher) = &mut self.read_cipher {
                    cipher.open(ciphertext, padding)?
                } else {
                    ciphertext.to_vec()
                };
                return Ok(Some(payload.into()));
            }
        }
        Ok(None)
    }

    fn encode(&mut self, input: &[u8], datagram: bool, wire: &mut Vec<u8>) -> io::Result<usize> {
        if datagram && input.len() > MAX_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snell v6 payload too large",
            ));
        }
        if self.writer.is_none() {
            self.writer = Some(Writer::new(&self.psk, self.raw())?);
        }
        let writer = self.writer.as_mut().expect("initialized before use");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |t| t.as_secs());
        let mut remaining = input;
        loop {
            let limit = self
                .profile
                .as_ref()
                .map_or(MAX_PAYLOAD, |profile| writer.stream_limit(profile, now));
            let len = if datagram {
                remaining.len()
            } else {
                remaining.len().min(limit)
            };
            let (record, tail) = remaining.split_at(len);
            writer.encode(record, self.profile.as_ref(), wire)?;
            remaining = tail;
            if remaining.is_empty() {
                return Ok(input.len());
            }
        }
    }
}

struct Writer {
    cipher: Option<Cipher>,
    salt: Option<[u8; SALT_LEN]>,
    seq: u32,
    chunk_size: usize,
    last_write: Option<u64>,
}

impl Writer {
    fn new(psk: &[u8], raw: bool) -> io::Result<Self> {
        let mut writer = Self {
            cipher: None,
            salt: None,
            seq: 0,
            chunk_size: 0,
            last_write: None,
        };
        if !raw {
            let salt = rand::rng().random::<[u8; SALT_LEN]>();
            writer.cipher = Some(Cipher::new(psk, &salt)?);
            writer.salt = Some(salt);
        }
        Ok(writer)
    }

    fn stream_limit(&mut self, profile: &Profile, now: u64) -> usize {
        if self
            .last_write
            .is_none_or(|last| now.saturating_sub(last) > profile.idle_reset_sec)
        {
            self.chunk_size = profile.chunk_initial;
        }
        let mut limit = profile.chunk_limit(self.seq, self.chunk_size);
        if self.seq == 0 {
            limit = limit.min(profile.first_record_cap);
        }
        self.chunk_size = profile.next_chunk_size(self.chunk_size);
        self.last_write = Some(now);
        limit.clamp(1, MAX_PAYLOAD)
    }

    fn encode(
        &mut self,
        payload: &[u8],
        profile: Option<&Profile>,
        wire: &mut Vec<u8>,
    ) -> io::Result<()> {
        let salt_block_len = self
            .salt
            .as_ref()
            .map_or(0, |_| profile.map_or(SALT_LEN, |p| p.salt_block_len));
        let (prefix_len, padding_len) = profile.map_or((0, 0), |profile| {
            let prefix = profile.prefix_len(self.seq);
            (
                prefix,
                profile.padding_len(self.seq, payload.len(), prefix, salt_block_len),
            )
        });
        if let Some(salt) = self.salt.take() {
            if let Some(profile) = profile {
                let start = wire.len();
                wire.resize(start + salt_block_len, 0);
                profile.write_salt_block(&salt, &mut wire[start..]);
            } else {
                wire.extend_from_slice(&salt);
            }
        }

        let prefix_start = wire.len();
        wire.resize(prefix_start + prefix_len, 0);
        if let Some(profile) = profile {
            profile.fill_padding(self.seq, &mut wire[prefix_start..]);
        }
        let header = make_header(padding_len, payload.len());
        if let Some(cipher) = &mut self.cipher {
            let header = cipher.seal(&header, &wire[prefix_start..])?;
            wire.extend_from_slice(&header);
        } else {
            wire.extend_from_slice(&header);
        }

        let padding_start = wire.len();
        wire.resize(padding_start + padding_len, 0);
        if let Some(profile) = profile {
            profile.fill_padding(self.seq, &mut wire[padding_start..]);
        }
        if !payload.is_empty() {
            if let Some(cipher) = &mut self.cipher {
                let payload = cipher.seal(payload, &wire[padding_start..])?;
                wire.extend_from_slice(&payload);
            } else {
                wire.extend_from_slice(payload);
            }
            if let Some(profile) = profile {
                let (padding, payload) = wire[padding_start..].split_at_mut(padding_len);
                profile.mix(self.seq, padding, payload);
            }
        }
        self.seq = self.seq.wrapping_add(1);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[test]
    fn shaped_records_match_the_pinned_go_wire_vectors() {
        // Fixed test salts across 32 profiles exercise every padding generator and mixer.
        let mut digest = Sha256::new();
        for index in 0..32 {
            let psk = format!("mahoro-v6-reference-key-{index:02}");
            let profile = Profile::new(psk.as_bytes());
            let salt = std::array::from_fn(|i| (index * 7 + i) as u8);
            let mut writer = Writer {
                cipher: Some(Cipher::new(psk.as_bytes(), &salt).unwrap()),
                salt: Some(salt),
                seq: 0,
                chunk_size: 0,
                last_write: None,
            };
            for (seq, size) in [3, 95, 700, 1459, 16383, 0, 6, 1511, 1400, 0, 550, 70]
                .into_iter()
                .enumerate()
            {
                let payload: Vec<_> = (0..size)
                    .map(|i| (index + seq * 17 + i * 29) as u8)
                    .collect();
                let limit = writer.stream_limit(&profile, 100 + (seq as u64 / 4) * 120);
                let mut wire = Vec::new();
                writer.encode(&payload, Some(&profile), &mut wire).unwrap();
                digest.update((limit as u32).to_be_bytes());
                digest.update(wire);
            }
        }
        assert_eq!(
            hex::encode(digest.finalize()),
            "0c0ad70523380ffa094d50d5284c27d98d092839cce51c6e945bee3e212d147d"
        );
    }

    #[tokio::test]
    async fn all_modes_resume_after_an_end_record_with_partial_reads() {
        for mode in [V6Mode::Default, V6Mode::Unshaped, V6Mode::UnsafeRaw] {
            let (tx, rx) = duplex(13);
            let writer = async {
                let mut writer = stream(tx, mode, b"snell-v6-loopback-test".to_vec());
                writer.write_all(b"first").await.unwrap();
                writer.queue_zero_chunk().unwrap();
                writer.flush().await.unwrap();
                writer.write_all(b"second").await.unwrap();
                writer.shutdown().await.unwrap();
            };
            let reader = async {
                let mut reader = stream(rx, mode, b"snell-v6-loopback-test".to_vec());
                let mut data = [0; 5];
                reader.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, b"first");
                let end = reader.read_u8().await.unwrap_err();
                assert!(end.get_ref().is_some_and(|error| error.is::<ZeroChunk>()));
                let mut remaining = Vec::new();
                reader.read_to_end(&mut remaining).await.unwrap();
                assert_eq!(remaining, b"second");
            };
            tokio::join!(writer, reader);
        }
    }
}
