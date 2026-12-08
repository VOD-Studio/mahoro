//! The SpeedDefault matcher from klauspost/compress v1.17.9.
//! Copyright 2019+ Klaus Post. See LICENSE in this directory.

use super::WINDOW;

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
    position: u64,
    prefix: u32,
}

impl Entry {
    fn new(pos: u64, input: u64) -> Self {
        Self {
            position: pos + 1,
            prefix: input as u32,
        }
    }

    fn matched(self, input: u64, origin: u64, current: usize) -> Option<usize> {
        if self.prefix != input as u32 || self.position <= origin {
            return None;
        }
        let position = self.position - origin - 1;
        (position < current as u64 && current as u64 - position < WINDOW as u64)
            .then_some(position as usize)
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

fn extend_back(
    input: &[u8],
    start: &mut usize,
    candidate: &mut usize,
    limit: usize,
    oldest: usize,
) {
    while *candidate > oldest && *start > limit && input[*candidate - 1] == input[*start - 1] {
        *candidate -= 1;
        *start -= 1;
    }
}

#[derive(Default)]
pub(super) struct Matcher {
    long: Vec<Entry>,
    short: Vec<Entry>,
}

impl Matcher {
    pub(super) fn find(
        &mut self,
        input: &[u8],
        origin: u64,
        start: usize,
        streaming: bool,
    ) -> (Vec<u8>, Vec<Sequence>) {
        if input.len() - start < MIN_BLOCK {
            return (input[start..].to_vec(), Vec::new());
        }

        if self.long.is_empty() {
            self.long.resize(1 << LONG_BITS, Entry::default());
            self.short.resize(1 << SHORT_BITS, Entry::default());
        }
        let mut literals = Vec::new();
        let mut sequences = Vec::new();
        let mut pos = start;
        let mut literal_start = start;
        // The first three sequences use explicit offsets, replacing both recent
        // offsets before the matcher can use them.
        let mut offset1 = 1;
        let limit = input.len() - LOOKAHEAD;

        'search: while pos < limit {
            let value = read8(input, pos);
            let entry = Entry::new(origin + pos as u64, value);
            let previous_long = std::mem::replace(&mut self.long[long_hash(value)], entry);
            let previous_short = std::mem::replace(&mut self.short[short_hash(value)], entry);

            let can_repeat = sequences.len() > 2;
            if can_repeat {
                let mut start = pos + 1;
                if let Some(mut candidate) = start.checked_sub(offset1)
                    && read4(input, candidate) == (value >> 8) as u32
                {
                    let end = start + match_len(input, start, candidate);
                    extend_back(
                        input,
                        &mut start,
                        &mut candidate,
                        literal_start + 1,
                        pos.saturating_sub(WINDOW),
                    );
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

            let mut candidate = if let Some(candidate) = previous_long.matched(value, origin, pos) {
                candidate
            } else if let Some(candidate) = previous_short.matched(value, origin, pos) {
                let following = read8(input, pos + 1);
                let previous = std::mem::replace(
                    &mut self.long[long_hash(following)],
                    Entry::new(origin + pos as u64 + 1, following),
                );
                if let Some(next) = previous.matched(following, origin, pos + 1) {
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
            let oldest = pos.saturating_sub(WINDOW);
            extend_back(input, &mut pos, &mut candidate, literal_start, oldest);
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
            self.long[long_hash(start_value)] = Entry::new(origin + start as u64 + 1, start_value);
            self.long[long_hash(end_value)] = Entry::new(origin + end as u64 - 2, end_value);
            self.short[short_hash(start_value >> 8)] =
                Entry::new(origin + start as u64 + 2, start_value >> 8);
            self.short[short_hash(end_value >> 8)] =
                Entry::new(origin + end as u64 - 1, end_value >> 8);

            if (streaming && !can_repeat) || (!streaming && sequences.len() <= 2) {
                continue;
            }
            while read4(input, pos - offset2) == read4(input, pos) {
                let value = read8(input, pos);
                let entry = Entry::new(origin + pos as u64, value);
                self.long[long_hash(value)] = entry;
                // The history-free reference path hashes the previously indexed end.
                let short_value = if streaming { value } else { end_value >> 16 };
                self.short[short_hash(short_value)] = entry;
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
}
