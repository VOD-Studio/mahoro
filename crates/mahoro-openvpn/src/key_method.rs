//! OpenVPN key-method 2 records exchanged inside the TLS control stream.

mod derive;

use std::io;

use zeroize::{Zeroize, Zeroizing};

use crate::invalid;
pub use derive::{DirectionKeys, SessionKeys, derive_client_keys};

const HEADER: [u8; 5] = [0, 0, 0, 0, 2];
const RANDOM_SIZE: usize = 32;
const PRE_MASTER_SIZE: usize = 48;
const MAX_STRING_SIZE: usize = u16::MAX as usize - 1;

#[derive(Debug, PartialEq, Eq)]
pub struct RandomPair {
    pub first: [u8; RANDOM_SIZE],
    pub second: [u8; RANDOM_SIZE],
}

#[derive(Clone, Copy)]
pub struct ClientRecord<'a> {
    pub pre_master: &'a [u8; PRE_MASTER_SIZE],
    pub random: &'a RandomPair,
    pub options: &'a [u8],
    pub username: &'a [u8],
    pub password: &'a [u8],
    pub peer_info: &'a [u8],
}

pub struct ClientRandoms {
    pre_master: Zeroizing<[u8; PRE_MASTER_SIZE]>,
    random: RandomPair,
}

impl ClientRandoms {
    pub fn generate() -> io::Result<Self> {
        let mut material = Self {
            pre_master: Zeroizing::new([0; PRE_MASTER_SIZE]),
            random: RandomPair {
                first: [0; RANDOM_SIZE],
                second: [0; RANDOM_SIZE],
            },
        };
        for part in [
            material.pre_master.as_mut_slice(),
            material.random.first.as_mut_slice(),
            material.random.second.as_mut_slice(),
        ] {
            getrandom::fill(part).map_err(io::Error::other)?;
        }
        Ok(material)
    }

    pub fn record<'a>(
        &'a self,
        options: &'a [u8],
        peer_info: &'a [u8],
        username: &'a [u8],
        password: &'a [u8],
    ) -> ClientRecord<'a> {
        ClientRecord {
            pre_master: &self.pre_master,
            random: &self.random,
            options,
            username,
            password,
            peer_info,
        }
    }
}

impl Drop for ClientRandoms {
    fn drop(&mut self) {
        self.random.first.zeroize();
        self.random.second.zeroize();
    }
}

impl ClientRecord<'_> {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let strings = [self.options, self.username, self.password, self.peer_info];
        let capacity = HEADER.len()
            + PRE_MASTER_SIZE
            + 2 * RANDOM_SIZE
            + strings
                .iter()
                .map(|field| 2 + field.len().min(MAX_STRING_SIZE) + usize::from(!field.is_empty()))
                .sum::<usize>();
        let mut output = Zeroizing::new(Vec::with_capacity(capacity));
        output.extend_from_slice(&HEADER);
        output.extend_from_slice(self.pre_master);
        output.extend_from_slice(&self.random.first);
        output.extend_from_slice(&self.random.second);
        for field in strings {
            append_string(&mut output, field);
        }
        output
    }
}

#[derive(PartialEq, Eq)]
pub struct ServerRecord<'a> {
    pub random: RandomPair,
    pub options: &'a [u8],
    pub username: &'a [u8],
    pub password: &'a [u8],
    pub peer_info: &'a [u8],
}

impl<'a> ServerRecord<'a> {
    /// Reads the server reply and leaves any subsequent TLS control text in the tail.
    pub fn decode(input: &'a [u8]) -> io::Result<(Self, &'a [u8])> {
        Self::decode_inner(input, true)
    }

    /// A complete four-string record can be consumed before another TLS read.
    pub fn complete_length(input: &'a [u8]) -> Option<usize> {
        Self::decode_inner(input, false)
            .ok()
            .map(|(_, tail)| input.len() - tail.len())
    }

    fn decode_inner(input: &'a [u8], allow_control_tail: bool) -> io::Result<(Self, &'a [u8])> {
        let (header, rest) = input
            .split_first_chunk::<{ HEADER.len() }>()
            .ok_or_else(truncated)?;
        if header[..4] != HEADER[..4] || header[4] & 0x0f != HEADER[4] {
            return Err(invalid("invalid OpenVPN key-method 2 header"));
        }
        let (first, rest) = rest
            .split_first_chunk::<RANDOM_SIZE>()
            .ok_or_else(truncated)?;
        let (second, rest) = rest
            .split_first_chunk::<RANDOM_SIZE>()
            .ok_or_else(truncated)?;
        let (options, mut tail) = read_string(rest)?;
        let mut optional = [&[][..]; 3];
        for slot in &mut optional {
            match read_string(tail) {
                Ok((text, rest)) => {
                    *slot = text;
                    tail = rest;
                }
                Err(_) if allow_control_tail && looks_like_control_text(tail) => break,
                Err(error) => return Err(error),
            }
        }
        let [username, password, peer_info] = optional;
        Ok((
            Self {
                random: RandomPair {
                    first: *first,
                    second: *second,
                },
                options,
                username,
                password,
                peer_info,
            },
            tail,
        ))
    }
}

fn append_string(output: &mut Vec<u8>, value: &[u8]) {
    if value.is_empty() {
        output.extend_from_slice(&0u16.to_be_bytes());
        return;
    }
    let length = value.len().min(MAX_STRING_SIZE);
    output.extend_from_slice(&((length + 1) as u16).to_be_bytes());
    output.extend_from_slice(&value[..length]);
    output.push(0);
}

fn read_string(input: &[u8]) -> io::Result<(&[u8], &[u8])> {
    let (length, rest) = input.split_first_chunk::<2>().ok_or_else(truncated)?;
    let (text, tail) = rest
        .split_at_checked(usize::from(u16::from_be_bytes(*length)))
        .ok_or_else(truncated)?;
    Ok((text.strip_suffix(&[0]).unwrap_or(text), tail))
}

fn looks_like_control_text(mut input: &[u8]) -> bool {
    while let [0, rest @ ..] = input {
        input = rest;
    }
    [
        b"PUSH_REPLY".as_slice(),
        b"AUTH_FAILED",
        b"PUSH_REQUEST",
        b"AUTH_PENDING",
        b"INFO_PRE",
        b"INFO",
        b"RESTART",
        b"HALT",
        b"EXIT",
        b"CR_RESPONSE",
    ]
    .iter()
    .any(|prefix| input.starts_with(prefix))
}

fn truncated() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "truncated OpenVPN key-method 2 record",
    )
}
