//! Deterministic Snell v6 profile derivation.

use blake2::{Blake2b256, Digest};

use super::framed::{SALT_LEN, SEALED_HEADER_LEN, TAG_LEN};

// The labels, namespace seeds and padding table match the pinned mihomo profile.
const GOLDEN_GAMMA: u64 = 0x9e3779b97f4a7c15;
const LABEL_PADDING: u32 = 0;
const LABEL_BIT_PERCENT: u32 = 1;
const LABEL_MOTIF: u32 = 2;
const LABEL_MIX_OFFSET: u32 = 3;
const LABEL_SALT: u32 = 3;
const LABEL_PROFILE_ID: u32 = 5;
const LABEL_GENERATOR: u32 = 6;
const LABEL_PAD_MIN: u32 = 7;
const LABEL_PAD_MAX: u32 = 8;
const LABEL_PAD_COUNT: u32 = 9;
const LABEL_PAD_INTERVAL: u32 = 10;
const LABEL_SMALL_LIMIT: u32 = 11;
const LABEL_BIT_MIN: u32 = 12;
const LABEL_BIT_MAX: u32 = 13;
const LABEL_PREFIX_MIN: u32 = 14;
const LABEL_PREFIX_MAX: u32 = 15;
const LABEL_MIX_MODE: u32 = 16;
const LABEL_MIX_ROUNDS: u32 = 17;
const LABEL_MIX_STRIDE: u32 = 18;
const LABEL_MIX_OFFSET_BASE: u32 = 19;
const LABEL_MIX_BLOCK: u32 = 20;
const LABEL_CHUNK_POLICY: u32 = 21;
const LABEL_CHUNK_INITIAL: u32 = 22;
const LABEL_CHUNK_FIRST_CAP: u32 = 22;
const LABEL_CHUNK_MAX: u32 = 23;
const LABEL_CHUNK_STEP: u32 = 24;
const LABEL_CHUNK_JITTER: u32 = 25;
const LABEL_CHUNK_BUCKET: u32 = 26;
const LABEL_IDLE_RESET: u32 = 27;
const LABEL_WRITE_POLICY: u32 = 28;
const LABEL_WRITE_FIRST: u32 = 29;
const LABEL_WRITE_BUCKET: u32 = 30;
const LABEL_WRITE_SEQ: u32 = 31;
const LABEL_WRITE_JITTER: u32 = 32;
const LABEL_RECORD_PREFIX: u32 = 33;
const LABEL_PAYLOAD_PAD: u32 = 34;
const LABEL_WRITE_TARGET: u32 = 35;
const LABEL_WRITE_JITTER_V: u32 = 36;
const LABEL_WRITE_NEXT: u32 = 37;
const LABEL_CHUNK_SIZE: u32 = 38;
const LABEL_CHUNK_JITTER_V: u32 = 39;
const HANDSHAKE_DOMAIN: u32 = 0x7053;
const MIX_HANDSHAKE_DOMAIN: u32 = 0x51a7;
const CHUNK_INITIAL_DOMAIN: u32 = 0xf17c;
const NAMESPACE_SEED_PROFILE: u64 = 0xb46c2e7d9a1538f1;
const NAMESPACE_SEED_PREFIX: u64 = 0x5d9217c083e64ab9;
const NAMESPACE_SEED_MOTIF: u64 = 0xa71f0c54d8396e2b;
const NAMESPACE_SEED_SALT: u64 = 0x3e8a91b52740f6cd;
const NAMESPACE_SEED_MIX: u64 = 0xc9f4260b7d1e835a;
const NAMESPACE_SEED_CHUNK: u64 = 0x62d0b5e19c4a783f;
const NAMESPACE_SEED_WRITE: u64 = 0x917b3c48e6a205d4;
const DOMAIN_MUL: u64 = 0xd6e8feb86659fd93;
const NAMESPACE_ADD: u64 = 0xa0761d6478bd642f;
const COEF_B: u64 = 0x589965cc75374cc3;
const ADD_B: u64 = 0x33a213ec50ffe2e9;
const COEF_A: u64 = 0xe7037ed1a0b428db;
const ADD_A: u64 = 0x8f3907f7b2b80c35;
const SALT_NAMESPACE_XOR: u64 = 0xdaa66d2c7ddf743f;
const MAX_EXTRA_PADDING: usize = 0x02da;

const PROFILE_SEED: [u8; 24] = [
    0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94, 0x33, 0x18, 0xc0, 0x6e,
    0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac,
];

const BIT_ROTATE_TABLE: [u8; 128] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
    0x03, 0x05, 0x09, 0x11, 0x21, 0x41, 0x81, 0x06, 0x0a, 0x12, 0x22, 0x42, 0x82, 0x0c, 0x18, 0x24,
    0x07, 0x0b, 0x13, 0x23, 0x43, 0x83, 0x0d, 0x19, 0x31, 0x61, 0xc1, 0x0e, 0x1c, 0x38, 0x70, 0xe0,
    0x0f, 0x17, 0x27, 0x47, 0x87, 0x1b, 0x33, 0x63, 0xc3, 0x1d, 0x39, 0x71, 0xe1, 0x3c, 0x78, 0xf0,
    0xf8, 0xf4, 0xec, 0xdc, 0xbc, 0x7c, 0xf2, 0xe6, 0xce, 0x9e, 0x3e, 0xf1, 0xe3, 0xc7, 0x8f, 0x1f,
    0xfc, 0xfa, 0xf6, 0xee, 0xde, 0xbe, 0x7e, 0xf9, 0xf5, 0xed, 0xdd, 0xbd, 0x7d, 0xf3, 0xe7, 0xdb,
    0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f,
];
fn affine(value: u64, factor: u64, offset: u64) -> u64 {
    value.wrapping_mul(factor).wrapping_add(offset)
}

fn split_mix(mut value: u64) -> u64 {
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d049bb133111eb);
    value ^ (value >> 31)
}

fn fold(value: u64) -> u32 {
    (value ^ (value >> 32)) as u32
}

fn prf(namespace: u64, label: u32, a: u32, b: u32) -> u32 {
    let value = namespace
        ^ affine(u64::from(b), COEF_B, ADD_B)
        ^ u64::from(label).wrapping_mul(GOLDEN_GAMMA)
        ^ affine(u64::from(a), COEF_A, ADD_A);
    fold(split_mix(value))
}

fn pick(value: u32, low: usize, high: usize) -> usize {
    low + value as usize % (high - low + 1)
}

struct Namespaces {
    profile: u64,
    prefix: u64,
    motif: u64,
    salt: u64,
    mixing: u64,
    chunk: u64,
    write: u64,
}

impl Namespaces {
    fn new(psk: &[u8]) -> Self {
        let mut hash = Blake2b256::new();
        hash.update(PROFILE_SEED);
        hash.update(psk);
        let digest: [u8; 32] = hash.finalize().into();
        let (parts, _) = digest.as_chunks::<8>();
        let s0 = u64::from_le_bytes(parts[0]);
        let s1 = u64::from_le_bytes(parts[1]);
        let s2 = u64::from_le_bytes(parts[2]);
        let s3 = u64::from_le_bytes(parts[3]);
        let common = s0 ^ s1.wrapping_add(GOLDEN_GAMMA) ^ s2.rotate_left(17) ^ s3.rotate_right(11);
        let derive = |label, seed: u64| {
            split_mix(
                u64::from(label).wrapping_mul(DOMAIN_MUL)
                    ^ seed.wrapping_add(NAMESPACE_ADD)
                    ^ common,
            )
        };
        Self {
            profile: derive(LABEL_PROFILE_ID, NAMESPACE_SEED_PROFILE),
            prefix: derive(LABEL_PADDING, NAMESPACE_SEED_PREFIX),
            motif: derive(LABEL_MOTIF, NAMESPACE_SEED_MOTIF),
            salt: derive(LABEL_SALT, NAMESPACE_SEED_SALT),
            mixing: derive(LABEL_MIX_MODE, NAMESPACE_SEED_MIX),
            chunk: derive(LABEL_CHUNK_POLICY, NAMESPACE_SEED_CHUNK),
            write: derive(LABEL_WRITE_POLICY, NAMESPACE_SEED_WRITE),
        }
    }

    fn for_label(&self, label: u32) -> u64 {
        match label {
            LABEL_PADDING | LABEL_BIT_PERCENT | LABEL_PREFIX_MIN | LABEL_PREFIX_MAX
            | LABEL_RECORD_PREFIX | LABEL_PAYLOAD_PAD => self.prefix,
            LABEL_MOTIF => self.motif,
            LABEL_MIX_OFFSET
            | LABEL_MIX_MODE
            | LABEL_MIX_ROUNDS
            | LABEL_MIX_STRIDE
            | LABEL_MIX_OFFSET_BASE
            | LABEL_MIX_BLOCK => self.mixing,
            LABEL_CHUNK_POLICY | LABEL_CHUNK_INITIAL | LABEL_CHUNK_MAX | LABEL_CHUNK_STEP
            | LABEL_CHUNK_JITTER | LABEL_CHUNK_BUCKET | LABEL_CHUNK_SIZE | LABEL_CHUNK_JITTER_V => {
                self.chunk
            }
            LABEL_WRITE_POLICY | LABEL_WRITE_FIRST | LABEL_WRITE_BUCKET | LABEL_WRITE_SEQ
            | LABEL_WRITE_JITTER | LABEL_WRITE_TARGET | LABEL_WRITE_JITTER_V | LABEL_WRITE_NEXT => {
                self.write
            }
            _ => self.profile,
        }
    }

    fn word(&self, label: u32, a: u32, b: u32) -> u32 {
        prf(self.for_label(label), label, a, b)
    }

    fn bytes(&self, label: u32, seq: u32, out: &mut [u8]) {
        let mut seed = self.for_label(label)
            ^ affine(u64::from(seq), DOMAIN_MUL, 0xb57de1f3f82cb33f)
            ^ u64::from(label).wrapping_mul(0xa24baed4963ee407)
            ^ affine(out.len() as u64, 0x165667b19e3779f9, 0x0d4cd3e7b14a36d7);
        for chunk in out.chunks_mut(8) {
            seed = seed.wrapping_add(GOLDEN_GAMMA);
            chunk.copy_from_slice(&split_mix(seed).to_le_bytes()[..chunk.len()]);
        }
    }
}

pub(super) struct Profile {
    namespaces: Namespaces,
    generator: u32,
    pad_min: usize,
    pad_max: usize,
    pad_count: u32,
    pad_interval: u32,
    small_limit: usize,
    bit_min: usize,
    bit_max: usize,
    prefix_min: usize,
    prefix_max: usize,
    mix_mode: u32,
    mix_rounds: u32,
    mix_stride: usize,
    mix_offset: usize,
    mix_block: usize,
    chunk_policy: u32,
    pub(super) chunk_initial: usize,
    pub(super) first_record_cap: usize,
    chunk_max: usize,
    chunk_step: usize,
    chunk_jitter: usize,
    pub(super) idle_reset_sec: u64,
    write_policy: u32,
    write_first: u32,
    chunk_buckets: [usize; 8],
    write_buckets: [usize; 8],
    write_sequence: [usize; 8],
    write_jitter: usize,
    write_jitter_pct: usize,
    printable_weight: usize,
    high_weight: usize,
    other_weight: usize,
    decimal_bias: usize,
    motif_scale: usize,
    motif_period: usize,
    pub(super) salt_block_len: usize,
    salt_locations: [usize; SALT_LEN],
    salt_masks: [u8; SALT_LEN],
}

impl Profile {
    pub(super) fn new(psk: &[u8]) -> Self {
        let ns = Namespaces::new(psk);
        let word = |label, domain| ns.word(label, 0, domain);
        let value = |label, low, high| pick(word(label, 0), low, high);
        let pad_min = value(LABEL_PAD_MIN, 0x18, 0xa0);
        let pad_max = (pad_min + value(LABEL_PAD_MAX, 0xa0, 0x3c0)).min(MAX_EXTRA_PADDING);
        let handshake_min = pick(word(LABEL_PREFIX_MIN, HANDSHAKE_DOMAIN), 0x10, 0x60);
        let handshake_max =
            (handshake_min + pick(word(LABEL_PREFIX_MAX, HANDSHAKE_DOMAIN), 0x10, 0xa0)).min(0x80);
        let salt_block_len = SALT_LEN
            + pick(
                word(LABEL_RECORD_PREFIX, HANDSHAKE_DOMAIN),
                handshake_min.min(handshake_max),
                handshake_max,
            );
        let salt_rounds = pick(word(LABEL_MIX_ROUNDS, MIX_HANDSHAKE_DOMAIN), 1, 4);
        let salt_stride = pick(word(LABEL_MIX_STRIDE, MIX_HANDSHAKE_DOMAIN), 0x11, 0xfb);
        let prefix_min = value(LABEL_PREFIX_MIN, 0x08, 0x50);
        let prefix_max = (prefix_min + value(LABEL_PREFIX_MAX, 0x10, 0xa0)).min(0x80);
        let chunk_initial = value(LABEL_CHUNK_INITIAL, 0x200, 0x05b4);
        let first_record_cap = pick(
            word(LABEL_CHUNK_FIRST_CAP, CHUNK_INITIAL_DOMAIN),
            0x100,
            0x300,
        )
        .min(chunk_initial);
        let chunk_max = value(LABEL_CHUNK_MAX, 0x2000, 0x3fff).max(chunk_initial);
        let salt_locations = salt_permutation(ns.salt, salt_block_len, salt_rounds);
        let salt_masks = std::array::from_fn(|i| {
            (i as u8).wrapping_mul(salt_stride as u8)
                ^ prf(ns.salt, LABEL_MOTIF, MIX_HANDSHAKE_DOMAIN, i as u32) as u8
        });

        Self {
            generator: word(LABEL_GENERATOR, 0) & 3,
            pad_min,
            pad_max,
            pad_count: value(LABEL_PAD_COUNT, 2, 8) as u32,
            pad_interval: value(LABEL_PAD_INTERVAL, 2, 0x0b) as u32,
            small_limit: value(LABEL_SMALL_LIMIT, 0x60, 0x300),
            bit_min: value(LABEL_BIT_MIN, 0x18, 0x29),
            bit_max: value(LABEL_BIT_MAX, 0x3a, 0x4c),
            prefix_min: prefix_min.min(prefix_max),
            prefix_max,
            mix_mode: word(LABEL_MIX_MODE, 0) % 3,
            mix_rounds: value(LABEL_MIX_ROUNDS, 1, 3) as u32,
            mix_stride: value(LABEL_MIX_STRIDE, 2, 13),
            mix_offset: value(LABEL_MIX_OFFSET_BASE, 0, 15),
            mix_block: value(LABEL_MIX_BLOCK, 8, 0x40),
            chunk_policy: word(LABEL_CHUNK_POLICY, 0) % 3,
            chunk_initial,
            first_record_cap,
            chunk_max,
            chunk_step: value(LABEL_CHUNK_STEP, 0x400, 0x1000).min(0x0b68),
            chunk_jitter: value(LABEL_CHUNK_JITTER, 0x10, 0xc0).min(0x0b6),
            idle_reset_sec: value(LABEL_IDLE_RESET, 0x0c, 0x5a) as u64,
            write_policy: word(LABEL_WRITE_POLICY, 0) % 3,
            write_first: value(LABEL_WRITE_FIRST, 4, 8) as u32,
            chunk_buckets: std::array::from_fn(|i| {
                pick(word(LABEL_CHUNK_BUCKET, i as u32), 0x1000, chunk_max)
            }),
            write_buckets: std::array::from_fn(|i| {
                pick(word(LABEL_WRITE_BUCKET, i as u32), 0x140, 0x05b4)
            }),
            write_sequence: std::array::from_fn(|i| {
                pick(word(LABEL_WRITE_SEQ, i as u32), 0x168, 0x05b4)
            }),
            write_jitter: value(LABEL_WRITE_JITTER, 0x08, 0x60),
            write_jitter_pct: pick(word(LABEL_WRITE_POLICY, 0x504c), 8, 0x30),
            printable_weight: pick(word(LABEL_GENERATOR, 1), 0x18, 0x80),
            high_weight: pick(word(LABEL_GENERATOR, 2), 0x10, 0x60),
            other_weight: pick(word(LABEL_GENERATOR, 3), 0x10, 0x60),
            decimal_bias: pick(word(LABEL_GENERATOR, 4), 0, 9),
            motif_scale: pick(word(LABEL_GENERATOR, 5), 1, 8),
            motif_period: pick(word(LABEL_GENERATOR, 6), 7, 0x17),
            salt_block_len,
            salt_locations,
            salt_masks,
            namespaces: ns,
        }
    }

    pub(super) fn prefix_len(&self, seq: u32) -> usize {
        pick(
            self.namespaces.word(LABEL_RECORD_PREFIX, seq, 0),
            self.prefix_min,
            self.prefix_max,
        )
    }

    pub(super) fn chunk_limit(&self, seq: u32, current: usize) -> usize {
        let limit = match self.chunk_policy {
            1 => {
                let index = self.namespaces.word(LABEL_CHUNK_SIZE, seq, current as u32) as usize;
                self.chunk_buckets[index % self.chunk_buckets.len()]
            }
            2 => {
                let value = self
                    .namespaces
                    .word(LABEL_CHUNK_JITTER_V, seq, current as u32);
                current.saturating_add_signed(jitter(value, self.chunk_jitter))
            }
            _ => current,
        };
        limit.clamp(0x40, self.chunk_max)
    }

    pub(super) fn next_chunk_size(&self, current: usize) -> usize {
        (current + self.chunk_step).min(self.chunk_max)
    }

    pub(super) fn padding_len(
        &self,
        seq: u32,
        payload: usize,
        prefix: usize,
        salt_block: usize,
    ) -> usize {
        let mut padding = if seq < self.pad_count
            || (1..=self.small_limit).contains(&payload)
            || seq.is_multiple_of(self.pad_interval)
        {
            pick(
                self.namespaces.word(LABEL_PAYLOAD_PAD, seq, payload as u32),
                self.pad_min,
                self.pad_max,
            )
        } else {
            0
        };
        let tag = if payload == 0 { 0 } else { TAG_LEN };
        let frame = salt_block + prefix + SEALED_HEADER_LEN + padding + payload + tag;
        padding += self
            .write_target(seq, frame)
            .saturating_sub(frame)
            .min(MAX_EXTRA_PADDING);
        if salt_block > 0 {
            let salt_prefix = salt_block - SALT_LEN;
            let threshold_input = payload + if payload == 0 { 0x27 } else { 0x37 };
            let threshold = (threshold_input * 25).div_ceil(75).max(0xc0);
            if salt_prefix + prefix + padding < threshold {
                padding = (threshold - salt_prefix - prefix).min(self.pad_max + MAX_EXTRA_PADDING);
            }
        }
        padding.min(usize::from(u16::MAX))
    }

    fn write_target(&self, seq: u32, frame: usize) -> usize {
        let maximum = usize::from(u16::MAX);
        if frame > 0x05b3 {
            return frame.min(maximum);
        }
        let ns = &self.namespaces;
        let bucket = |label, b| {
            let index = ns.word(label, seq, b) as usize;
            self.write_buckets[index % self.write_buckets.len()]
        };
        let mut target = if seq < self.write_first {
            self.write_sequence[seq as usize]
        } else {
            bucket(LABEL_WRITE_TARGET, frame as u32)
        };
        if self.write_policy == 2 {
            target = target
                .saturating_add_signed(jitter(
                    ns.word(LABEL_WRITE_JITTER_V, seq, 0),
                    self.write_jitter,
                ))
                .max(1);
        }
        let spread = (frame * self.write_jitter_pct / 100).min(MAX_EXTRA_PADDING);
        if ns.word(LABEL_WRITE_TARGET, seq, spread as u32) & 1 == 0 {
            target = (target + spread).min(maximum);
        } else if target > spread / 2 {
            target -= spread / 2;
        }
        while frame > target {
            let next = bucket(LABEL_WRITE_NEXT, target as u32);
            target = if next <= target {
                target + self.pad_max
            } else {
                next
            };
            if target > maximum {
                return maximum;
            }
        }
        target
    }

    pub(super) fn fill_padding(&self, seq: u32, output: &mut [u8]) {
        self.namespaces.bytes(LABEL_PADDING, seq, output);
        match self.generator {
            0 => {
                let count = pick(
                    self.namespaces.word(LABEL_BIT_PERCENT, seq, 0),
                    self.bit_min,
                    self.bit_max,
                );
                let scaled = count * 8;
                let row = match scaled {
                    ..=0x31 => 1,
                    0x32..=0x02ed => ((scaled + 0x32) / 100).max(1),
                    _ => 7,
                };
                for (index, value) in output.iter_mut().enumerate() {
                    let raw = value.wrapping_add(index as u8);
                    let column = usize::from((raw ^ *value) & 15);
                    let rotate = u32::from((raw ^ (*value >> 4)) & 7);
                    *value = BIT_ROTATE_TABLE[row * 16 + column].rotate_left(rotate);
                }
            }
            1 => {
                let total = self.printable_weight + self.high_weight + self.other_weight;
                for (index, value) in output.iter_mut().enumerate() {
                    let bucket = usize::from(*value) % total;
                    *value = if bucket < self.printable_weight {
                        pick(u32::from(value.wrapping_add(index as u8)), 0x20, 0x7e)
                    } else if bucket < self.printable_weight + self.high_weight {
                        pick(u32::from(*value ^ index as u8), 0x80, 0xbf)
                    } else {
                        pick(u32::from(value.wrapping_add((index * 7) as u8)), 0xc0, 0xff)
                    } as u8;
                }
            }
            2 => {
                for (index, value) in output.iter_mut().enumerate() {
                    let low = (usize::from(*value & 0x0f) + self.decimal_bias + (index & 1)) % 10;
                    let high = (usize::from(*value) + ((index & 3) << 4) + 0x30) & 0xf0;
                    *value = (high | low) as u8;
                }
            }
            _ => {
                let mut motif = [0; 32];
                self.namespaces.bytes(LABEL_MOTIF, seq, &mut motif);
                for (index, value) in output.iter_mut().enumerate() {
                    let offset = index % self.motif_period;
                    if offset < self.motif_period - 3 {
                        *value = ((self.motif_scale + 3) * index) as u8
                            ^ motif[index % (self.motif_scale * 4)];
                    } else if offset < self.motif_period - 1 {
                        *value = 0x30 | (*value % 10);
                    }
                }
            }
        }
    }

    pub(super) fn extract_salt(&self, block: &[u8]) -> [u8; SALT_LEN] {
        std::array::from_fn(|i| self.salt_masks[i] ^ block[self.salt_locations[i]])
    }

    pub(super) fn write_salt_block(&self, salt: &[u8; SALT_LEN], block: &mut [u8]) {
        // The salt block uses a sequence reserved separately from the record counter.
        self.fill_padding(u32::MAX, block);
        for (i, byte) in salt.iter().enumerate() {
            block[self.salt_locations[i]] = self.salt_masks[i] ^ byte;
        }
    }

    pub(super) fn mix(&self, seq: u32, padding: &mut [u8], ciphertext: &mut [u8]) {
        // Both sides apply the same byte swaps before authenticating the padding.
        let length = padding.len().min(ciphertext.len());
        for round in 0..self.mix_rounds {
            let stride = self.mix_stride + (round % 3) as usize;
            match self.mix_mode {
                1 => {
                    let first = (round & 1) as usize * self.mix_block;
                    for start in (first..length).step_by(self.mix_block * 2) {
                        let end = start + self.mix_block;
                        if end <= length {
                            padding[start..end].swap_with_slice(&mut ciphertext[start..end]);
                        }
                    }
                }
                mode => {
                    let shift = if mode == 2 {
                        self.namespaces.word(LABEL_MIX_OFFSET, seq, round) as u64
                    } else {
                        0
                    };
                    let first = ((shift + self.mix_offset as u64) % stride as u64) as usize;
                    for index in (first..length).step_by(stride) {
                        std::mem::swap(&mut padding[index], &mut ciphertext[index]);
                    }
                }
            }
        }
    }
}

fn jitter(value: u32, max: usize) -> isize {
    (value as usize % (max * 2 + 1)) as isize - max as isize
}

fn salt_permutation(namespace: u64, length: usize, rounds: usize) -> [usize; SALT_LEN] {
    let mut offsets: Vec<_> = (0..length).collect();
    for round in 0..rounds {
        let domain = u64::from(MIX_HANDSHAKE_DOMAIN) + round as u64;
        let namespace = namespace ^ SALT_NAMESPACE_XOR ^ affine(domain, COEF_A, ADD_A);
        for i in 0..length {
            let value = fold(split_mix(namespace ^ affine(i as u64, COEF_B, ADD_B)));
            let peer = i + value as usize % (length - i);
            offsets.swap(i, peer);
        }
    }
    std::array::from_fn(|i| offsets[i])
}
