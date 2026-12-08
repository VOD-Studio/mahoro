//! Finite-state entropy tables used by the reference Zstandard encoder.
//! Ported from klauspost/compress v1.17.9. Copyright 2019+ Klaus Post.
//! See LICENSE in this directory.

use super::bits::Bits;

const MIN_LOG: u32 = 5;
const MAX_LOG: u32 = 8;
const ROUNDING: [u64; 8] = [0, 473195, 504333, 520860, 550000, 700000, 750000, 830000];

#[derive(Clone, Copy, Default)]
struct Transform {
    bit_delta: u32,
    state_delta: i32,
}

#[derive(Clone)]
pub(super) struct Table {
    pub log: u32,
    states: Vec<u32>,
    transforms: Vec<Transform>,
    norm: Vec<i16>,
}

impl Table {
    pub(super) fn new(norm: &[i16], log: u32) -> Self {
        let size = 1 << log;
        let mut symbols = vec![0; size];
        let mut high = size;
        let mut transforms = Vec::with_capacity(norm.len());
        let mut starts = Vec::with_capacity(norm.len());
        let mut total = 0;

        for (symbol, &count) in norm.iter().enumerate() {
            let weight = u32::from(count.unsigned_abs());
            starts.push(total as usize);
            let transform = if count == 0 {
                Transform::default()
            } else {
                let bits = log - (weight - 1).checked_ilog2().unwrap_or(0);
                Transform {
                    bit_delta: (bits << 16) - (weight << bits),
                    state_delta: total as i32 - weight as i32,
                }
            };
            if count == -1 {
                high -= 1;
                symbols[high] = symbol;
            }
            transforms.push(transform);
            total += weight;
        }
        debug_assert_eq!(total as usize, size);
        let step = (size >> 1) + (size >> 3) + 3;
        let mut position = 0;
        for (symbol, &count) in norm.iter().enumerate() {
            for _ in 0..count {
                symbols[position] = symbol;
                loop {
                    position = (position + step) & (size - 1);
                    if position < high {
                        break;
                    }
                }
            }
        }
        debug_assert_eq!(position, 0);

        let mut states = vec![0; size];
        for (i, symbol) in symbols.into_iter().enumerate() {
            states[starts[symbol]] = (size + i) as u32;
            starts[symbol] += 1;
        }
        Self {
            log,
            states,
            transforms,
            norm: norm.to_vec(),
        }
    }

    pub(super) fn run_length() -> Self {
        Self {
            log: 0,
            states: Vec::new(),
            transforms: Vec::new(),
            norm: Vec::new(),
        }
    }

    pub(super) fn initial(&self, symbol: usize) -> u32 {
        if self.log == 0 {
            return 0;
        }
        let transform = self.transforms[symbol];
        let bits = (transform.bit_delta + (1 << 15)) >> 16;
        let base = ((bits << 16) - transform.bit_delta) >> bits;
        self.states[(base as i32 + transform.state_delta) as usize]
    }

    pub(super) fn encode(&self, bits: &mut Bits<'_>, state: &mut u32, symbol: usize) {
        if self.log != 0 {
            let transform = self.transforms[symbol];
            let width = (*state + transform.bit_delta) >> 16;
            bits.push(*state, width);
            *state = self.states[(((*state >> width) as i32) + transform.state_delta) as usize];
        }
    }

    pub(super) fn cost(&self, counts: &[u32]) -> u32 {
        if counts.len() > self.norm.len() {
            return u32::MAX;
        }
        let mut cost = 0;
        for (symbol, &count) in counts.iter().enumerate().filter(|(_, count)| **count > 0) {
            if self.norm[symbol] == 0 {
                return u32::MAX;
            }
            let delta = self.transforms[symbol].bit_delta;
            let min_bits = (delta >> 16) + 1;
            let distance = (min_bits << 16) - (delta + (1 << self.log));
            // Interpolate in 8-bit fixed point, as the reference does.
            cost += count * ((min_bits << 8) - ((distance << 8) >> self.log));
        }
        cost >> 8
    }
}

pub(super) fn normalize(counts: &[u32], total: u32) -> (Vec<i16>, u32) {
    let minimum = (total.ilog2() + 1).min((counts.len() - 1).ilog2() + 2);
    let maximum = (total - 1).ilog2().wrapping_sub(2);
    let log = maximum.min(MAX_LOG).max(minimum).clamp(MIN_LOG, MAX_LOG);
    normalize_with_log(counts, total, log)
}

pub(super) fn normalize_weights(counts: &[u32], total: u32) -> (Vec<i16>, u32) {
    let min = ((total - 1).ilog2() + 1).min((counts.len() - 1).ilog2() + 2);
    let max = (total - 1).ilog2().wrapping_sub(2).min(6);
    normalize_with_log(counts, total, max.max(min).max(MIN_LOG))
}

fn normalize_with_log(counts: &[u32], total: u32, log: u32) -> (Vec<i16>, u32) {
    let scale = 62 - log;
    let step = (1_u64 << 62) / u64::from(total);
    let rounding_scale = 1_u64 << (scale - 20);
    let low_threshold = total >> log;
    let mut norm = Vec::with_capacity(counts.len());
    let mut remaining = 1_i16 << log;
    let mut largest = 0;
    let mut largest_weight = 0;
    for (symbol, &count) in counts.iter().enumerate() {
        let weight = if count == 0 {
            0
        } else if count <= low_threshold {
            -1
        } else {
            let scaled = u64::from(count) * step;
            let whole = scaled >> scale;
            let mut weight = whole as i16;
            if whole < 8 && scaled - (whole << scale) > rounding_scale * ROUNDING[whole as usize] {
                weight += 1;
            }
            if weight > largest_weight {
                largest = symbol;
                largest_weight = weight;
            }
            weight
        };
        norm.push(weight);
        remaining -= weight.abs();
    }

    if -remaining >= norm[largest] >> 1 {
        normalize_remaining(counts, total, log, &mut norm);
    } else {
        norm[largest] += remaining;
    }
    (norm, log)
}

fn normalize_remaining(counts: &[u32], total: u32, log: u32, norm: &mut [i16]) {
    const UNASSIGNED: i16 = -2;
    let mut remaining_count = total;
    let mut available = 1_u32 << log;
    let low_threshold = total >> log;
    let low_one = (total * 3) >> (log + 1);
    for (&count, weight) in counts.iter().zip(norm.iter_mut()) {
        *weight = match count {
            0 => 0,
            n if n <= low_threshold => -1,
            n if n <= low_one => 1,
            _ => UNASSIGNED,
        };
        if *weight == -1 || *weight == 1 {
            available -= 1;
            remaining_count -= count;
        }
    }
    if available == 0 {
        return;
    }
    if remaining_count / available > low_one {
        let threshold = (remaining_count * 3) / (available * 2);
        for (&count, weight) in counts.iter().zip(norm.iter_mut()) {
            if *weight == UNASSIGNED && count <= threshold {
                *weight = 1;
                available -= 1;
                remaining_count -= count;
            }
        }
    }
    if remaining_count == 0 {
        while available > 0 {
            for weight in norm.iter_mut().filter(|weight| **weight > 0) {
                *weight += 1;
                available -= 1;
                if available == 0 {
                    break;
                }
            }
        }
        return;
    }
    let scale = 62 - log;
    let midpoint = (1_u64 << (scale - 1)) - 1;
    let step = (((1_u64 << scale) * u64::from(available)) + midpoint) / u64::from(remaining_count);
    let mut start = midpoint;
    for (&count, weight) in counts.iter().zip(norm.iter_mut()) {
        if *weight == UNASSIGNED {
            let end = start + u64::from(count) * step;
            *weight = ((end >> scale) - (start >> scale)) as i16;
            start = end;
        }
    }
}

pub(super) fn write_distribution(output: &mut Vec<u8>, norm: &[i16], log: u32) {
    let mut bits = Bits::new(output);
    bits.push(log - MIN_LOG, 4);
    let mut threshold = 1_i32 << log;
    let mut remaining = threshold + 1;
    let mut width = log + 1;
    let mut symbols = norm.iter();
    while remaining > 1 {
        let count = i32::from(*symbols.next().expect("normalized FSE counts"));
        let max = (2 * threshold - 1) - remaining;
        remaining -= count.abs();
        let adjusted = count + 1;
        let encoded = if adjusted >= threshold {
            adjusted + max
        } else {
            adjusted
        };
        bits.push(encoded as u32, width - u32::from(encoded < max));
        while remaining < threshold {
            width -= 1;
            threshold >>= 1;
        }
        if count == 0 {
            let mut zeros = 0;
            while symbols.as_slice().first() == Some(&0) {
                zeros += 1;
                symbols.next();
            }
            for _ in 0..(zeros / 3) {
                bits.push(3, 2);
            }
            bits.push(zeros % 3, 2);
        }
    }
    bits.finish();
}
