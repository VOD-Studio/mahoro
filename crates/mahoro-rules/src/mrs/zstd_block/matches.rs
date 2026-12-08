//! The history-free SpeedDefault matcher from klauspost/compress v1.17.9.
//! Copyright 2019+ Klaus Post. See LICENSE in this directory.

const MIN_MATCH: usize = 3;
const LONG_BITS: u32 = 17;
const SHORT_BITS: u32 = 15;
const MIN_BLOCK: usize = 16;
const LOOKAHEAD: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Sequence {
    pub literal_len: u32,
    pub match_base: u32,
    pub offset_code: u32,
}

#[derive(Clone, Copy, Default)]
struct Entry {
    // Store position + 1 so the empty table can be zero-initialized.
    position: u32,
    prefix: u32,
}

impl Entry {
    fn new(pos: usize, input: u64) -> Self {
        Self {
            position: pos as u32 + 1,
            prefix: input as u32,
        }
    }

    fn matched(self, input: u64) -> Option<usize> {
        (self.position != 0 && self.prefix == input as u32).then(|| (self.position - 1) as usize)
    }
}

fn long_hash(input: u64) -> usize {
    (input.wrapping_mul(0xcf1b_bcdc_b7a5_6463) >> (64 - LONG_BITS)) as usize
}

fn short_hash(input: u64) -> usize {
    ((input << 24).wrapping_mul(889_523_592_379) >> (64 - SHORT_BITS)) as usize
}

fn read8(input: &[u8], pos: usize) -> u64 {
    u64::from_le_bytes(input[pos..][..8].try_into().expect("eight input bytes"))
}

fn read4(input: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(input[pos..][..4].try_into().expect("four input bytes"))
}

fn match_len(input: &[u8], pos: usize, candidate: usize) -> usize {
    // The first four bytes have already matched. Use word comparisons for
    // long runs, including overlapping matches.
    let mut n = 4;
    while pos + n + 8 <= input.len() {
        let difference = read8(input, pos + n) ^ read8(input, candidate + n);
        if difference != 0 {
            return n + difference.trailing_zeros() as usize / 8;
        }
        n += 8;
    }
    n + input[pos + n..]
        .iter()
        .zip(&input[candidate + n..])
        .take_while(|(a, b)| a == b)
        .count()
}

fn extend_back(input: &[u8], start: &mut usize, candidate: &mut usize, limit: usize) {
    while *candidate > 0 && *start > limit && input[*candidate - 1] == input[*start - 1] {
        *candidate -= 1;
        *start -= 1;
    }
}

pub(super) fn find(input: &[u8]) -> (Vec<u8>, Vec<Sequence>) {
    if input.len() < MIN_BLOCK {
        return (input.to_vec(), Vec::new());
    }

    // All offsets fit in the reference encoder's 8 MiB window.
    let mut long = vec![Entry::default(); 1 << LONG_BITS];
    let mut short = vec![Entry::default(); 1 << SHORT_BITS];
    let mut literals = Vec::new();
    let mut sequences = Vec::new();
    let mut pos = 0;
    let mut literal_start = 0;
    let mut offset1 = 1;
    let limit = input.len() - LOOKAHEAD;

    'search: while pos < limit {
        let value = read8(input, pos);
        let entry = Entry::new(pos, value);
        let previous_long = std::mem::replace(&mut long[long_hash(value)], entry);
        let previous_short = std::mem::replace(&mut short[short_hash(value)], entry);

        if sequences.len() > 2 {
            let mut start = pos + 1;
            let mut candidate = start - offset1;
            if read4(input, candidate) == (value >> 8) as u32 {
                let end = start + match_len(input, start, candidate);
                extend_back(input, &mut start, &mut candidate, literal_start + 1);
                literals.extend_from_slice(&input[literal_start..start]);
                sequences.push(Sequence {
                    literal_len: (start - literal_start) as u32,
                    match_base: (end - start - MIN_MATCH) as u32,
                    offset_code: 1,
                });
                pos = end;
                literal_start = end;
                continue;
            }
        }

        let mut candidate = if let Some(candidate) = previous_long.matched(value) {
            candidate
        } else if let Some(candidate) = previous_short.matched(value) {
            let following = read8(input, pos + 1);
            let previous = std::mem::replace(
                &mut long[long_hash(following)],
                Entry::new(pos + 1, following),
            );
            if let Some(next) = previous.matched(following) {
                pos += 1;
                next
            } else {
                candidate
            }
        } else {
            pos += 1 + ((pos - literal_start) >> 7);
            continue;
        };

        let mut offset2 = std::mem::replace(&mut offset1, pos - candidate);
        let end = pos + match_len(input, pos, candidate);
        extend_back(input, &mut pos, &mut candidate, literal_start);
        literals.extend_from_slice(&input[literal_start..pos]);
        sequences.push(Sequence {
            literal_len: (pos - literal_start) as u32,
            match_base: (end - pos - MIN_MATCH) as u32,
            offset_code: offset1 as u32 + 3,
        });

        let start = pos;
        pos = end;
        literal_start = end;
        if pos >= limit {
            break;
        }

        let start_value = read8(input, start + 1);
        let end_value = read8(input, end - 2);
        long[long_hash(start_value)] = Entry::new(start + 1, start_value);
        long[long_hash(end_value)] = Entry::new(end - 2, end_value);
        short[short_hash(start_value >> 8)] = Entry::new(start + 2, start_value >> 8);
        short[short_hash(end_value >> 8)] = Entry::new(end - 1, end_value >> 8);

        if sequences.len() <= 2 {
            continue;
        }
        while read4(input, pos - offset2) == read4(input, pos) {
            let value = read8(input, pos);
            let entry = Entry::new(pos, value);
            long[long_hash(value)] = entry;
            // The reference hashes the previously indexed match end here.
            short[short_hash(end_value >> 16)] = entry;
            let len = match_len(input, pos, pos - offset2);
            sequences.push(Sequence {
                literal_len: 0,
                match_base: (len - MIN_MATCH) as u32,
                offset_code: 1,
            });
            pos += len;
            literal_start = pos;
            std::mem::swap(&mut offset1, &mut offset2);
            if pos >= limit {
                break 'search;
            }
        }
    }

    literals.extend_from_slice(&input[literal_start..]);
    (literals, sequences)
}
