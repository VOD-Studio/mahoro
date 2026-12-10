//! Request and response padding (`x-padding-*`).

use rand::RngExt as _;

/// Padding values are measured in HPACK Huffman bytes. `X` and `Z` both take 8 bits, so runs of
/// them keep their length on the wire.
const AVG_HUFFMAN_BYTES_PER_BASE62_CHAR: f64 = 0.8;
const VALIDATION_TOLERANCE: i64 = 2;
const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// RFC 7541 Appendix B code lengths in bits.
const HUFFMAN_CODE_LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

/// Returns the HPACK Huffman encoded length of `value` in bytes.
pub fn huffman_encoded_len(value: &str) -> usize {
    let bits: usize = value
        .bytes()
        .map(|byte| usize::from(HUFFMAN_CODE_LENGTHS[usize::from(byte)]))
        .sum();
    bits.div_ceil(8)
}

/// Generates a padding value of `length` bytes with `repeat-x` (the default) or `tokenish`.
pub fn generate_padding(method: &str, length: i64) -> String {
    let Ok(length) = usize::try_from(length) else {
        return String::new();
    };
    if length == 0 {
        return String::new();
    }
    if method == "tokenish" {
        let value = tokenish(length);
        if !value.is_empty() {
            return value;
        }
    }
    "X".repeat(length)
}

fn tokenish(target: usize) -> String {
    let count = ((target as f64) / AVG_HUFFMAN_BYTES_PER_BASE62_CHAR).ceil() as usize;
    let mut rng = rand::rng();
    let mut value: String = (0..count.max(1))
        .map(|_| char::from(BASE62[rng.random_range(0..BASE62.len())]))
        .collect();
    let mut adjust = 'X';
    for _ in 0..150 {
        let difference = huffman_encoded_len(&value) as i64 - target as i64;
        if difference.abs() <= VALIDATION_TOLERANCE {
            return value;
        }
        if difference < 0 {
            value.push(adjust);
            adjust = if adjust == 'X' { 'Z' } else { 'X' };
        } else {
            if value.len() <= 1 {
                return value;
            }
            value.pop();
        }
    }
    value
}

/// Checks a received padding value against the configured length range.
pub(crate) fn padding_is_valid(value: &str, from: i64, to: i64, method: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    if method == "tokenish" {
        let length = huffman_encoded_len(value) as i64;
        let from = (from - VALIDATION_TOLERANCE).max(0);
        return length >= from && length <= to + VALIDATION_TOLERANCE;
    }
    let length = value.len() as i64;
    length >= from && length <= to
}
