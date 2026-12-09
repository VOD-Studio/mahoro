//! Shared ShadowsocksR digest and padding primitives.

use rand::RngExt;

pub(super) fn append_random(out: &mut Vec<u8>, count: usize) {
    let start = out.len();
    out.resize(start + count, 0);
    rand::rng().fill(&mut out[start..]);
}

pub(super) struct XorShift128Plus([u64; 2]);

impl XorShift128Plus {
    pub(super) fn for_payload(seed: &[u8; 16], length: u16) -> Self {
        let mut normalized = *seed;
        normalized[..2].copy_from_slice(&length.to_le_bytes());
        let mut random = Self::from_seed(&normalized);
        for _ in 0..4 {
            random.next();
        }
        random
    }

    pub(super) fn from_seed(seed: &[u8; 16]) -> Self {
        let (left, right) = seed.split_at(8);
        Self([
            u64::from_le_bytes(left.try_into().expect("eight-byte seed half")),
            u64::from_le_bytes(right.try_into().expect("eight-byte seed half")),
        ])
    }

    pub(super) fn next(&mut self) -> u64 {
        let [mut left, right] = self.0;
        left ^= left << 23;
        left ^= right ^ (left >> 17) ^ (right >> 26);
        self.0 = [right, left];
        left.wrapping_add(right)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!("../../../../rust/app-cases/fixtures/ssr-tools-vectors.txt");

    #[test]
    fn xorshift_matches_the_go_seed_and_payload_vectors() {
        let mut count = 0;
        for line in VECTORS
            .lines()
            .filter_map(|line| line.strip_prefix("shift "))
        {
            let mut fields = line.split_whitespace();
            let seed = hex::decode(fields.next().unwrap()).unwrap();
            let seed = seed[..16].try_into().unwrap();
            let mut random = match fields.next().unwrap() {
                "-" => XorShift128Plus::from_seed(seed),
                length => XorShift128Plus::for_payload(seed, length.parse().unwrap()),
            };
            for expected in fields {
                assert_eq!(
                    random.next(),
                    u64::from_str_radix(expected, 16).unwrap(),
                    "{line}"
                );
            }
            count += 1;
        }
        assert_eq!(count, 72);
    }

    #[test]
    fn random_append_keeps_the_prefix_and_adds_the_go_byte_count() {
        let mut count = 0;
        let prefix = [0, 0x42, 0xff];
        for line in VECTORS
            .lines()
            .filter_map(|line| line.strip_prefix("append "))
        {
            let mut fields = line.split_whitespace();
            let mut output = prefix.to_vec();
            append_random(&mut output, fields.next().unwrap().parse().unwrap());
            assert_eq!(
                output.len(),
                fields.next().unwrap().parse::<usize>().unwrap()
            );
            assert_eq!(
                &output[..prefix.len()],
                hex::decode(fields.next().unwrap()).unwrap()
            );
            count += 1;
        }
        assert_eq!(count, 5);
    }
}
