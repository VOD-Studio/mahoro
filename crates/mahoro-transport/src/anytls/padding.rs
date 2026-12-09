use std::collections::HashMap;
use std::io;

use md5::{Digest, Md5};
use sha2::Sha256;
use tokio::io::{AsyncWrite, AsyncWriteExt};

pub const DEFAULT_PADDING_SCHEME: &[u8] = b"stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

const FRAME_HEADER_LEN: usize = 7;

enum Rule {
    Check,
    Size { min: usize, max: usize },
}

impl Rule {
    fn parse(text: &str) -> Option<Self> {
        if text == "c" {
            return Some(Self::Check);
        }
        let (first, second) = text.split_once('-')?;
        let first = first.parse::<i64>().ok()?;
        let second = second.parse::<i64>().ok()?;
        let min = usize::try_from(first.min(second)).ok().filter(|&n| n > 0)?;
        let max = usize::try_from(first.max(second)).ok()?;
        Some(Self::Size { min, max })
    }

    fn size(&self) -> Option<usize> {
        match *self {
            Self::Check => None,
            Self::Size { min, max } if min == max => Some(min),
            Self::Size { min, max } => Some(rand::random_range(min..max)),
        }
    }
}

/// The scheme advertised by an AnyTLS endpoint. Its digest covers the original bytes.
pub struct PaddingScheme {
    raw: Vec<u8>,
    digest: [u8; 16],
    stop: u32,
    records: HashMap<u32, Vec<Rule>>,
}

impl PaddingScheme {
    pub fn parse(raw: &[u8]) -> io::Result<Self> {
        let settings: HashMap<_, _> = raw
            .split(|&byte| byte == b'\n')
            .filter_map(|line| {
                let equals = line.iter().position(|&byte| byte == b'=')?;
                Some((&line[..equals], &line[equals + 1..]))
            })
            .collect();
        let stop = settings
            .get(b"stop".as_slice())
            .and_then(|value| std::str::from_utf8(value).ok())
            .and_then(|value| value.parse::<i64>().ok())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "incorrect padding scheme format",
                )
            })? as u32;
        let records = settings
            .into_iter()
            .filter_map(|(key, value)| {
                let key = std::str::from_utf8(key).ok()?;
                let packet = key.parse::<u32>().ok()?;
                if packet.to_string() != key {
                    return None;
                }
                // Invalid entries within a line are skipped individually.
                let rules = value
                    .split(|&byte| byte == b',')
                    .filter_map(|text| Rule::parse(std::str::from_utf8(text).ok()?))
                    .collect();
                Some((packet, rules))
            })
            .collect();
        Ok(Self {
            raw: raw.to_vec(),
            digest: Md5::digest(raw).into(),
            stop,
            records,
        })
    }

    #[must_use]
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    #[must_use]
    pub fn digest(&self) -> String {
        hex::encode(self.digest)
    }

    #[must_use]
    pub const fn stop(&self) -> u32 {
        self.stop
    }

    /// Encodes the password digest and packet-zero padding sent after the TLS handshake.
    pub fn authentication(&self, password: &[u8]) -> io::Result<Vec<u8>> {
        let size = match self.records.get(&0).and_then(|rules| rules.first()) {
            Some(rule) => rule.size().ok_or_else(invalid_padding_length)?,
            None => 0,
        };
        let length = u16::try_from(size).map_err(|_| invalid_padding_length())?;
        let mut packet = Vec::with_capacity(34 + size);
        packet.extend_from_slice(&Sha256::digest(password));
        packet.extend_from_slice(&length.to_be_bytes());
        packet.resize(34 + size, 0);
        Ok(packet)
    }

    /// Writes one session packet as a series of plaintext records on the TLS stream.
    /// `packet` starts at one after authentication. `payload` contains serialized session frames.
    pub async fn write_record(
        &self,
        stream: &mut (impl AsyncWrite + Unpin),
        packet: u32,
        mut payload: &[u8],
    ) -> io::Result<()> {
        if packet < self.stop
            && let Some(rules) = self.records.get(&packet)
        {
            let mut padded = Vec::new();
            for rule in rules {
                let Some(size) = rule.size() else {
                    if payload.is_empty() {
                        break;
                    }
                    continue;
                };
                if payload.len() > size {
                    let (record, remaining) = payload.split_at(size);
                    stream.write_all(record).await?;
                    payload = remaining;
                } else {
                    let padding = if payload.is_empty() {
                        size
                    } else {
                        size.saturating_sub(payload.len() + FRAME_HEADER_LEN)
                    };
                    if padding == 0 {
                        stream.write_all(payload).await?;
                    } else {
                        let length =
                            u16::try_from(padding).map_err(|_| invalid_padding_length())?;
                        padded.clear();
                        padded.extend_from_slice(payload);
                        padded.extend_from_slice(&[0, 0, 0, 0, 0]);
                        padded.extend_from_slice(&length.to_be_bytes());
                        padded.resize(padded.len() + padding, 0);
                        stream.write_all(&padded).await?;
                    }
                    payload = &[];
                }
                stream.flush().await?;
            }
        }
        if !payload.is_empty() {
            stream.write_all(payload).await?;
            stream.flush().await?;
        }
        Ok(())
    }
}

fn invalid_padding_length() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid AnyTLS padding length")
}
