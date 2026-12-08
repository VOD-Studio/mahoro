//! The Rust port of `common/murmur3/`.
//!
//! 32-bit MurmurHash3 matching `common/murmur3/murmur32.go`.

#![forbid(unsafe_code)]

const C1_32: u32 = 0xcc9e_2d51;
const C2_32: u32 = 0x1b87_3593;

/// Port of `Sum32` (`common/murmur3/murmur32.go:99`).
pub fn sum32(data: Vec<i64>) -> Result<i64, String> {
    sum32_with_seed(data, 0)
}

/// Port of `Sum32WithSeed` (`common/murmur3/murmur32.go:101`).
pub fn sum32_with_seed(data: Vec<i64>, seed: i64) -> Result<i64, String> {
    let bytes: Vec<u8> = data.into_iter().map(|b| b as u8).collect();
    Ok(i64::from(hash32_with_seed(&bytes, seed as u32)))
}

fn hash32_with_seed(data: &[u8], seed: u32) -> u32 {
    let mut h1 = seed;
    let (chunks, tail) = data.as_chunks::<4>();

    for &chunk in chunks {
        let mut k1 = u32::from_ne_bytes(chunk);
        k1 = k1.wrapping_mul(C1_32);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2_32);

        h1 ^= k1;
        h1 = h1.rotate_left(13);
        h1 = h1.wrapping_mul(5).wrapping_add(0xe654_6b64);
    }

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

    h1 ^= data.len() as u32;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85eb_ca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2_ae35);
    h1 ^= h1 >> 16;

    h1
}

#[cfg(test)]
mod tests {
    use super::{sum32, sum32_with_seed};

    #[test]
    fn known_murmur3_vectors() {
        assert_eq!(sum32(vec![]), Ok(0));
        assert_eq!(sum32_with_seed(vec![], 1), Ok(0x514e_28b7));
        assert_eq!(
            sum32(b"hello".iter().map(|&b| i64::from(b)).collect()),
            Ok(0x248b_fa47)
        );
        assert_eq!(
            sum32_with_seed(b"hello, world".iter().map(|&b| i64::from(b)).collect(), 42),
            Ok(0x7ec7_c6c2)
        );
    }
}
