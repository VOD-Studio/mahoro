//! 32-bit MurmurHash3 (one-shot and streaming).
//!
//! Ported and gate-verified from `reference/mihomo/common/murmur3/`.

const C1_32: u32 = 0xcc9e_2d51;
const C2_32: u32 = 0x1b87_3593;

/// Computes the 32-bit MurmurHash3 of `data` with seed 0.
#[must_use]
pub fn sum32(data: &[u8]) -> u32 {
    sum32_with_seed(data, 0)
}

/// Computes the 32-bit MurmurHash3 of `data` with the given `seed`.
#[must_use]
pub fn sum32_with_seed(data: &[u8], seed: u32) -> u32 {
    let mut h1 = seed;
    let (chunks, tail) = data.as_chunks::<4>();

    for &chunk in chunks {
        let k1 = u32::from_ne_bytes(chunk);
        h1 = mix_block(h1, k1);
    }

    h1 = mix_tail(h1, tail);
    finalize(h1, data.len() as u32)
}

/// Streaming 32-bit MurmurHash3 hasher mirroring `murmur3.New32` / `New32WithSeed`.
#[derive(Debug, Clone)]
pub struct Murmur32 {
    seed: u32,
    h1: u32,
    clen: usize,
    tail: [u8; 4],
    tail_len: usize,
}

impl Default for Murmur32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Murmur32 {
    /// Creates a new streaming 32-bit MurmurHash3 hasher with seed 0.
    #[must_use]
    pub fn new() -> Self {
        Self::with_seed(0)
    }

    /// Creates a new streaming 32-bit MurmurHash3 hasher with `seed`.
    #[must_use]
    pub fn with_seed(seed: u32) -> Self {
        Self {
            seed,
            h1: seed,
            clen: 0,
            tail: [0; 4],
            tail_len: 0,
        }
    }

    /// Resets the hasher to its initial seeded state.
    pub fn reset(&mut self) {
        self.h1 = self.seed;
        self.clen = 0;
        self.tail_len = 0;
    }

    /// Feeds bytes into the streaming hasher.
    pub fn write(&mut self, mut p: &[u8]) {
        self.clen = self.clen.wrapping_add(p.len());

        if self.tail_len > 0 {
            let need = 4 - self.tail_len;
            if p.len() >= need {
                self.tail[self.tail_len..4].copy_from_slice(&p[..need]);
                let k1 = u32::from_ne_bytes(self.tail);
                self.h1 = mix_block(self.h1, k1);
                self.tail_len = 0;
                p = &p[need..];
            } else {
                self.tail[self.tail_len..self.tail_len + p.len()].copy_from_slice(p);
                self.tail_len += p.len();
                return;
            }
        }

        let (chunks, rem) = p.as_chunks::<4>();
        for &chunk in chunks {
            let k1 = u32::from_ne_bytes(chunk);
            self.h1 = mix_block(self.h1, k1);
        }

        if !rem.is_empty() {
            self.tail[..rem.len()].copy_from_slice(rem);
            self.tail_len = rem.len();
        }
    }

    /// Returns the finalized 32-bit hash without mutating internal state.
    #[must_use]
    pub fn sum32(&self) -> u32 {
        let h1 = mix_tail(self.h1, &self.tail[..self.tail_len]);
        finalize(h1, self.clen as u32)
    }

    /// Returns the finalized 32-bit hash as big-endian bytes (matching Go's `Sum`).
    #[must_use]
    pub fn sum_be_bytes(&self) -> [u8; 4] {
        self.sum32().to_be_bytes()
    }
}

#[inline]
fn mix_block(mut h1: u32, mut k1: u32) -> u32 {
    k1 = k1.wrapping_mul(C1_32);
    k1 = k1.rotate_left(15);
    k1 = k1.wrapping_mul(C2_32);

    h1 ^= k1;
    h1 = h1.rotate_left(13);
    h1.wrapping_mul(5).wrapping_add(0xe654_6b64)
}

#[inline]
fn mix_tail(mut h1: u32, tail: &[u8]) -> u32 {
    let mut k1: u32 = 0;
    match tail.len() {
        3 => {
            k1 ^= u32::from(tail[2]) << 16;
            k1 ^= u32::from(tail[1]) << 8;
            k1 ^= u32::from(tail[0]);
            k1 = k1.wrapping_mul(C1_32).rotate_left(15).wrapping_mul(C2_32);
            h1 ^= k1;
        }
        2 => {
            k1 ^= u32::from(tail[1]) << 8;
            k1 ^= u32::from(tail[0]);
            k1 = k1.wrapping_mul(C1_32).rotate_left(15).wrapping_mul(C2_32);
            h1 ^= k1;
        }
        1 => {
            k1 ^= u32::from(tail[0]);
            k1 = k1.wrapping_mul(C1_32).rotate_left(15).wrapping_mul(C2_32);
            h1 ^= k1;
        }
        _ => {}
    }
    h1
}

#[inline]
fn finalize(mut h1: u32, len: u32) -> u32 {
    h1 ^= len;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85eb_ca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2_ae35);
    h1 ^= h1 >> 16;
    h1
}

#[cfg(test)]
mod tests {
    use super::{Murmur32, sum32, sum32_with_seed};

    #[test]
    fn streaming_matches_one_shot() {
        let data = b"The quick brown fox jumps over the lazy dog";
        for seed in [0_u32, 1, 42, 0xdead_beef] {
            let expected = sum32_with_seed(data, seed);
            for chunk_size in 1..=7 {
                let mut h = Murmur32::with_seed(seed);
                for chunk in data.chunks(chunk_size) {
                    h.write(chunk);
                }
                assert_eq!(h.sum32(), expected);
                assert_eq!(h.sum_be_bytes(), expected.to_be_bytes());
            }
        }
        assert_eq!(sum32(b""), 0);
        assert_eq!(sum32(b"hello"), 0x248b_fa47);
    }
}
