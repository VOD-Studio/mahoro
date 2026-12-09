use std::io;
use std::sync::Arc;

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit, StreamCipher};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::{Bytes, BytesMut};
use rc4::Rc4;
use subtle::ConstantTimeEq;

use crate::shadowsocks::evp_bytes_to_key_md5;

use super::aes::{DigestKind, metadata_cipher};
use super::append_random;

pub(super) const MAX_PAYLOAD: usize = 2800;
const FRAME_LIMIT: usize = 4096;
const FRAME_OVERHEAD: usize = 4;

pub(super) struct AuthChain {
    user_id: [u8; 4],
    user_key: Vec<u8>,
    metadata_cipher: Aes128,
    padding: Padding,
    overhead: u16,
}

impl AuthChain {
    pub(super) fn new(use_size_tables: bool, key: &[u8], param: &[u8], obfs_overhead: u16) -> Self {
        let (user_id, user_key) = super::user_param(param)
            .filter(|(_, secret)| !secret.is_empty())
            .map_or_else(
                || (rand::random(), key.to_vec()),
                |(id, key)| (id, key.to_vec()),
            );
        let (salt, padding) = if use_size_tables {
            ("auth_chain_b", Padding::from_key(key))
        } else {
            ("auth_chain_a", Padding::A)
        };
        let metadata_cipher = metadata_cipher(&user_key, salt);
        Self {
            user_id,
            user_key,
            metadata_cipher,
            padding,
            overhead: (FRAME_OVERHEAD as u16).saturating_add(obfs_overhead),
        }
    }

    pub(super) fn start(
        self: &Arc<Self>,
        mut metadata: [u8; 16],
        target: &[u8],
        iv_and_key: &[u8],
    ) -> (Vec<u8>, Stream) {
        let mut frame = Vec::with_capacity(36 + target.len() + 1024);
        frame.extend_from_slice(&rand::random::<[u8; 4]>());
        let client_hash = DigestKind::Md5.tag::<16>(iv_and_key, &frame);
        frame.extend_from_slice(&client_hash[..8]);
        frame.extend_from_slice(&mask_id(self.user_id, &client_hash[8..12]));
        metadata[12..14].copy_from_slice(&self.overhead.to_le_bytes());
        self.metadata_cipher.encrypt_block((&mut metadata).into());
        frame.extend_from_slice(&metadata);
        let server_hash = DigestKind::Md5.tag::<16>(&self.user_key, &frame[12..]);
        frame.extend_from_slice(&server_hash[..4]);

        let key = self.cipher_key(&client_hash);
        let mut mac_key = self.user_key.clone();
        mac_key.extend_from_slice(&[0; 4]);
        let mut stream = Stream {
            auth: self.clone(),
            client: Direction {
                hash: client_hash,
                cipher: new_cipher(&key),
            },
            server: Direction {
                hash: server_hash,
                cipher: new_cipher(&key),
            },
            mac_key,
        };
        stream.encode(&mut frame, target, 1);
        (frame, stream)
    }

    pub(super) fn encode_packet(&self, key: &[u8], body: &mut Vec<u8>) {
        let nonce = rand::random::<[u8; 3]>();
        let hash = DigestKind::Md5.tag::<16>(key, &nonce);
        new_cipher(&self.cipher_key(&hash)).apply_keystream(body);
        append_random(body, datagram_padding(&hash));
        body.extend_from_slice(&nonce);
        body.extend_from_slice(&mask_id(self.user_id, &hash[..4]));
        body.push(DigestKind::Md5.tag::<1>(&self.user_key, body)[0]);
    }

    pub(super) fn decode_packet<'a>(
        &self,
        key: &[u8],
        packet: &'a mut [u8],
    ) -> io::Result<&'a [u8]> {
        if packet.len() < 9 {
            return Err(invalid("short SSR Auth Chain datagram"));
        }
        let (body, tag) = packet.split_at_mut(packet.len() - 1);
        if !bool::from(DigestKind::Md5.tag::<1>(&self.user_key, body).ct_eq(tag)) {
            return Err(invalid("SSR Auth Chain datagram tag mismatch"));
        }
        let (body, nonce) = body.split_at_mut(body.len() - 7);
        let hash = DigestKind::Md5.tag::<16>(key, nonce);
        let size = body
            .len()
            .checked_sub(datagram_padding(&hash))
            .ok_or_else(|| invalid("SSR Auth Chain datagram padding out of bounds"))?;
        let payload = &mut body[..size];
        new_cipher(&self.cipher_key(&hash)).apply_keystream(payload);
        Ok(payload)
    }

    fn cipher_key(&self, hash: &[u8; 16]) -> Vec<u8> {
        let mut password = STANDARD.encode(&self.user_key);
        STANDARD.encode_string(hash, &mut password);
        evp_bytes_to_key_md5(password.as_bytes(), 16)
    }
}

pub(super) struct Stream {
    auth: Arc<AuthChain>,
    client: Direction,
    server: Direction,
    mac_key: Vec<u8>,
}

struct Direction {
    hash: [u8; 16],
    cipher: Rc4,
}

impl Direction {
    fn mask_length(&self, length: u16) -> u16 {
        length ^ u16::from_le_bytes([self.hash[14], self.hash[15]])
    }
}

impl Stream {
    pub(super) fn encode(&mut self, frame: &mut Vec<u8>, data: &[u8], sequence: u32) {
        let start = frame.len();
        let (padding, offset) =
            self.auth
                .padding
                .layout(data.len(), self.auth.overhead, &self.client.hash);
        frame.extend_from_slice(&self.client.mask_length(data.len() as u16).to_le_bytes());
        append_random(frame, offset);
        let data_start = frame.len();
        frame.extend_from_slice(data);
        self.client.cipher.apply_keystream(&mut frame[data_start..]);
        append_random(frame, padding - offset);
        self.client.hash = frame_tag(&mut self.mac_key, sequence, &frame[start..]);
        frame.extend_from_slice(&self.client.hash[..2]);
    }

    pub(super) fn decode(
        &mut self,
        input: &mut BytesMut,
        sequence: u32,
    ) -> io::Result<Option<Bytes>> {
        if input.len() < FRAME_OVERHEAD {
            return Ok(None);
        }
        let length = usize::from(
            self.server
                .mask_length(u16::from_le_bytes([input[0], input[1]])),
        );
        let (padding, offset) =
            self.auth
                .padding
                .layout(length, self.auth.overhead, &self.server.hash);
        if length + padding >= FRAME_LIMIT {
            return Err(invalid("SSR Auth Chain frame length out of bounds"));
        }
        let size = length + padding + FRAME_OVERHEAD;
        if input.len() < size {
            return Ok(None);
        }
        let mut frame = input.split_to(size);
        let tag_offset = size - 2;
        let hash = frame_tag(&mut self.mac_key, sequence, &frame[..tag_offset]);
        if !bool::from(hash[..2].ct_eq(&frame[tag_offset..])) {
            return Err(invalid("SSR Auth Chain frame tag mismatch"));
        }
        let start = 2 + offset;
        let end = start + length;
        self.server.hash = hash;
        self.server.cipher.apply_keystream(&mut frame[start..end]);
        // The first server payload begins with a two-byte MSS field.
        let start = start + if sequence == 1 { 2 } else { 0 };
        if start > end {
            return Err(invalid("short SSR Auth Chain server MSS"));
        }
        Ok(Some(frame.freeze().slice(start..end)))
    }
}

enum Padding {
    A,
    B([Vec<usize>; 2]),
}

impl Padding {
    fn from_key(key: &[u8]) -> Self {
        let mut seed = [0; 16];
        let length = key.len().min(seed.len());
        seed[..length].copy_from_slice(&key[..length]);
        let mut random = XorShift128Plus::from_seed(seed);
        Self::B([(8, 4), (16, 8)].map(|(range, minimum)| {
            let length = random.next() % range + minimum;
            let mut sizes: Vec<_> = (0..length)
                .map(|_| (random.next() % 2340 % 2040 % 1440) as usize)
                .collect();
            sizes.sort_unstable();
            sizes
        }))
    }

    fn layout(&self, length: usize, overhead: u16, hash: &[u8; 16]) -> (usize, usize) {
        if length > 1440 || (length == 1440 && matches!(self, Self::B(_))) {
            return (0, 0);
        }
        let mut seed = *hash;
        seed[..2].copy_from_slice(&(length as u16).to_le_bytes());
        let mut random = XorShift128Plus::from_seed(seed);
        for _ in 0..4 {
            random.next();
        }
        let padding = self.length(length, overhead, &mut random);
        let offset = if length == 0 || padding == 0 {
            0
        } else {
            (random.next() % 8_589_934_609 % padding as u64) as usize
        };
        (padding, offset)
    }

    fn length(&self, length: usize, overhead: u16, random: &mut XorShift128Plus) -> usize {
        if let Self::B(tables) = self {
            let minimum = length + usize::from(overhead);
            for (index, sizes) in tables.iter().enumerate() {
                let first = sizes.partition_point(|&size| size < minimum);
                let pick = (random.next() % sizes.len() as u64) as usize;
                if let Some(&size) = sizes.get(first + pick) {
                    return size - minimum;
                }
                if index == 1 && pick < sizes.len() - 1 {
                    return 0;
                }
            }
        }
        let bound = match length {
            1301.. => 31,
            901.. => 127,
            401.. => 521,
            _ => 1021,
        };
        (random.next() % bound) as usize
    }
}

struct XorShift128Plus([u64; 2]);

impl XorShift128Plus {
    fn from_seed(seed: [u8; 16]) -> Self {
        let (left, right) = seed.split_at(8);
        Self([
            u64::from_le_bytes(left.try_into().expect("eight-byte seed half")),
            u64::from_le_bytes(right.try_into().expect("eight-byte seed half")),
        ])
    }

    fn next(&mut self) -> u64 {
        let [mut left, right] = self.0;
        left ^= left << 23;
        left ^= right ^ (left >> 17) ^ (right >> 26);
        self.0 = [right, left];
        left.wrapping_add(right)
    }
}

fn datagram_padding(hash: &[u8; 16]) -> usize {
    (XorShift128Plus::from_seed(*hash).next() % 127) as usize
}

fn new_cipher(key: &[u8]) -> Rc4 {
    // INFALLIBLE: Auth Chain derives a 16-byte RC4 key.
    Rc4::new_from_slice(key).expect("valid RC4 key length")
}

fn frame_tag(key: &mut [u8], sequence: u32, frame: &[u8]) -> [u8; 16] {
    let offset = key.len() - 4;
    key[offset..].copy_from_slice(&sequence.to_le_bytes());
    DigestKind::Md5.tag::<16>(key, frame)
}

fn mask_id(mut id: [u8; 4], mask: &[u8]) -> [u8; 4] {
    for (byte, &mask) in id.iter_mut().zip(mask) {
        *byte ^= mask;
    }
    id
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
