use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use super::table::{Layout, NOT_HINT, Table};

pub(super) const MAX_WIRE_BYTES: usize = 32 * 1024;
const PACKED_PROTECTED_PREFIX: usize = 14;
const DECODE_WINDOW: usize = 256;
const ONE: u64 = 1 << 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Pure,
    Packed,
}

pub(super) struct Encoder {
    kind: Kind,
    rng: WireRandom,
    threshold: u64,
    packed_padding: Vec<u8>,
}

impl Encoder {
    pub(super) fn new(kind: Kind, layout: &Layout, min: i32, max: i32) -> Self {
        let mut seed = [0; 8];
        let seed = if getrandom::fill(&mut seed).is_ok() {
            u64::from_be_bytes(seed)
        } else {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |time| time.as_nanos() as u64)
        };
        Self::seeded(kind, layout, min, max, seed)
    }

    pub(super) fn seeded(kind: Kind, layout: &Layout, min: i32, max: i32, seed: u64) -> Self {
        let mut rng = WireRandom(seed);
        let min = min.clamp(0, 100) as u64 * ONE / 100;
        let max = (max.clamp(0, 100) as u64 * ONE / 100).max(min);
        let threshold = if max == min {
            min
        } else {
            min + ((u64::from(rng.next_u32()) * (max - min)) >> 32)
        };
        let packed_padding = if kind == Kind::Packed {
            let mut pool = layout.padding.clone();
            pool.retain(|&byte| byte != layout.marker);
            if pool.is_empty() {
                pool.push(layout.marker);
            }
            pool
        } else {
            Vec::new()
        };
        Self {
            kind,
            rng,
            threshold,
            packed_padding,
        }
    }

    // An intermediate packed batch ends on a three-byte boundary, so only the
    // end of the original write can need a partial group and reset marker.
    pub(super) fn batch_limit(&self) -> usize {
        if self.kind == Kind::Packed {
            (MAX_WIRE_BYTES - 64) / 9 * 3
        } else if self.threshold == 0 {
            MAX_WIRE_BYTES / 4
        } else {
            (MAX_WIRE_BYTES - 1) / 9
        }
    }

    pub(super) fn capacity(&self, len: usize) -> usize {
        if self.kind == Kind::Packed {
            3 * len + 64
        } else if self.threshold == 0 {
            4 * len
        } else {
            9 * len + 1
        }
    }

    pub(super) fn encode(
        &mut self,
        input: &[u8],
        table: &Table,
        wire: &mut [u8],
        first: bool,
        last: bool,
    ) -> usize {
        let mut output = Output { wire, len: 0 };
        match self.kind {
            Kind::Pure => self.pure(input, table, &mut output, last),
            Kind::Packed => self.packed(input, table.layout(), &mut output, first, last),
        }
        output.len
    }

    pub(super) fn close_padding(&mut self) -> Option<u8> {
        if self.kind != Kind::Packed {
            return None;
        }
        self.packed_padding()
    }

    fn pure(&mut self, input: &[u8], table: &Table, output: &mut Output<'_>, last: bool) {
        let layout = table.layout();
        if self.threshold == 0 {
            for &byte in input {
                let hints = pick_puzzle(table, layout, byte, self.rng.next());
                output.extend(&hints);
            }
            return;
        }
        for &byte in input {
            let hints = pick_puzzle(table, layout, byte, self.rng.next());
            self.pure_padding(layout, output);
            for hint in hints {
                self.pure_padding(layout, output);
                output.push(hint);
            }
        }
        if last {
            self.pure_padding(layout, output);
        }
    }

    fn pure_padding(&mut self, layout: &Layout, output: &mut Output<'_>) {
        let draw = self.rng.next();
        if u64::from(draw as u32) < self.threshold {
            output.push(layout.padding[scaled((draw >> 32) as u32, layout.padding.len())]);
        }
    }

    fn packed(
        &mut self,
        input: &[u8],
        layout: &Layout,
        output: &mut Output<'_>,
        first: bool,
        last: bool,
    ) {
        let mut bits = PackedBits::default();
        let mut prefix_len = 0;
        if first {
            prefix_len = input.len().min(PACKED_PROTECTED_PREFIX);
            let mut count = 0;
            // Go draws a fresh random bound for each check of the loop.
            while count < 1 + scaled(self.rng.next_u32(), 2) {
                self.packed_forced_padding(output);
                count += 1;
            }
            let mut gap = 1 + scaled(self.rng.next_u32(), 2);
            let mut since_padding = 0;
            for &byte in &input[..prefix_len] {
                self.packed_byte(byte, layout, output, &mut bits);
                since_padding += 1;
                if since_padding >= gap {
                    self.packed_forced_padding(output);
                    since_padding = 0;
                    gap = 1 + scaled(self.rng.next_u32(), 2);
                }
            }
            while bits.count != 0 && prefix_len < input.len() {
                self.packed_byte(input[prefix_len], layout, output, &mut bits);
                prefix_len += 1;
            }
        }

        let (groups, tail) = input[prefix_len..].as_chunks::<3>();
        for &[a, b, c] in groups {
            let values = [
                a >> 2,
                (a & 3) << 4 | b >> 4,
                (b & 15) << 2 | c >> 6,
                c & 63,
            ];
            if self.threshold == 0 {
                output.extend(&values.map(|value| layout.encode_group[usize::from(value)]));
            } else {
                for value in values {
                    self.packed_group(value, layout, output);
                }
            }
        }
        for &byte in tail {
            self.packed_byte(byte, layout, output, &mut bits);
        }
        if last {
            if bits.count != 0 {
                self.packed_group(bits.value << (6 - bits.count), layout, output);
                output.push(layout.marker);
            }
            if let Some(byte) = self.packed_padding() {
                output.push(byte);
            }
        }
    }

    fn packed_byte(
        &mut self,
        byte: u8,
        layout: &Layout,
        output: &mut Output<'_>,
        bits: &mut PackedBits,
    ) {
        let accumulator = u16::from(bits.value) << 8 | u16::from(byte);
        bits.count += 8;
        while bits.count >= 6 {
            bits.count -= 6;
            let group = (accumulator >> bits.count) as u8 & 63;
            self.packed_group(group, layout, output);
        }
        bits.value = accumulator as u8 & ((1 << bits.count) - 1);
    }

    fn packed_group(&mut self, group: u8, layout: &Layout, output: &mut Output<'_>) {
        if let Some(byte) = self.packed_padding() {
            output.push(byte);
        }
        output.push(layout.encode_group[usize::from(group)]);
    }

    fn packed_padding(&mut self) -> Option<u8> {
        if self.threshold == 0 || u64::from(self.rng.next_u32()) >= self.threshold {
            return None;
        }
        Some(self.pick_packed_padding())
    }

    fn packed_forced_padding(&mut self, output: &mut Output<'_>) {
        output.push(self.pick_packed_padding());
    }

    fn pick_packed_padding(&mut self) -> u8 {
        let length = self.packed_padding.len();
        // Go's Intn does not advance when given a one-byte pool.
        let index = if length <= 1 {
            0
        } else {
            scaled(self.rng.next_u32(), length)
        };
        self.packed_padding[index]
    }
}

fn pick_puzzle(table: &Table, layout: &Layout, byte: u8, draw: u64) -> [u8; 4] {
    let candidates = table.puzzles(byte);
    let hints = &candidates[scaled((draw >> 32) as u32, candidates.len())];
    ORDERS[scaled(draw as u32, ORDERS.len())].map(|index| layout.encode_hint(hints[index]))
}

const ORDERS: [[usize; 4]; 24] = {
    let mut orders = [[0; 4]; 24];
    let (mut i, mut a) = (0, 0);
    while a < 4 {
        let mut b = 0;
        while b < 4 {
            let mut c = 0;
            while c < 4 {
                if a != b && a != c && b != c {
                    orders[i] = [a, b, c, 6 - a - b - c];
                    i += 1;
                }
                c += 1;
            }
            b += 1;
        }
        a += 1;
    }
    orders
};

struct Output<'a> {
    wire: &'a mut [u8],
    len: usize,
}

impl Output<'_> {
    fn push(&mut self, byte: u8) {
        self.wire[self.len] = byte;
        self.len += 1;
    }

    fn extend(&mut self, bytes: &[u8]) {
        self.wire[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }
}

struct WireRandom(u64);

impl WireRandom {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0xa0761d6478bd642f);
        let mixed = u128::from(self.0) * u128::from(self.0 ^ 0xe7037ed1a0b428db);
        (mixed as u64) ^ ((mixed >> 64) as u64)
    }

    fn next_u32(&mut self) -> u32 {
        (self.next() >> 32) as u32
    }
}

fn scaled(value: u32, n: usize) -> usize {
    ((u64::from(value) * n as u64) >> 32) as usize
}

#[derive(Default)]
pub(super) struct PackedBits {
    value: u8,
    count: u8,
}

pub(super) enum Decoder {
    Pure { remaining: [u8; 3], count: usize },
    Packed(PackedBits),
}

impl Decoder {
    pub(super) fn new(kind: Kind) -> Self {
        match kind {
            Kind::Pure => Self::Pure {
                remaining: [0; 3],
                count: 0,
            },
            Kind::Packed => Self::Packed(PackedBits::default()),
        }
    }

    pub(super) fn end_of_input(&mut self) {
        if let Self::Packed(bits) = self {
            *bits = PackedBits::default();
        }
    }

    /// The consumed count includes a whole wire window on puzzle errors, as in Go.
    pub(super) fn decode(
        &mut self,
        table: &Table,
        wire: &[u8],
        output: &mut [u8],
    ) -> (usize, io::Result<usize>) {
        match self {
            Self::Pure { remaining, count } => pure_decode(table, wire, output, remaining, count),
            Self::Packed(bits) => {
                let (consumed, written) = packed_decode(table.layout(), wire, output, bits);
                (consumed, Ok(written))
            }
        }
    }
}

fn pure_decode(
    table: &Table,
    wire: &[u8],
    output: &mut [u8],
    remaining: &mut [u8; 3],
    count: &mut usize,
) -> (usize, io::Result<usize>) {
    let index = &table.layout().hint_index;
    let mut compacted = [0; DECODE_WINDOW + 3];
    let (mut consumed, mut written) = (0, 0);
    while consumed < wire.len() && written < output.len() {
        let width = (wire.len() - consumed)
            .min(DECODE_WINDOW)
            .min((output.len() - written).saturating_mul(4).saturating_add(3) - *count);
        compacted[..*count].copy_from_slice(&remaining[..*count]);
        let mut hints = *count;
        for &byte in &wire[consumed..consumed + width] {
            let hint = index[usize::from(byte)];
            compacted[hints] = hint;
            hints += usize::from(hint != NOT_HINT);
        }
        consumed += width;

        let (puzzles, tail) = compacted[..hints].as_chunks::<4>();
        for &four in puzzles {
            let decoded = table.decode_hints(four);
            match decoded {
                Some(byte) => {
                    output[written] = byte;
                    written += 1;
                }
                None => {
                    *count = 0;
                    return (
                        consumed,
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "INVALID_SUDOKU_MAP_MISS",
                        )),
                    );
                }
            }
        }
        *count = tail.len();
        remaining[..*count].copy_from_slice(tail);
    }
    (consumed, Ok(written))
}

fn packed_decode(
    layout: &Layout,
    wire: &[u8],
    output: &mut [u8],
    bits: &mut PackedBits,
) -> (usize, usize) {
    let mut consumed = 0;
    let mut written = 0;
    while consumed < wire.len() && written < output.len() {
        if bits.count == 0 && wire.len() - consumed >= 4 && output.len() - written >= 3 {
            let values = &wire[consumed..consumed + 4];
            let [a, b, c, d] = [values[0], values[1], values[2], values[3]]
                .map(|value| layout.decode_group[usize::from(value)]);
            if a | b | c | d < 64 {
                output[written..written + 3].copy_from_slice(&[
                    a << 2 | b >> 4,
                    b << 4 | c >> 2,
                    c << 6 | d,
                ]);
                consumed += 4;
                written += 3;
                continue;
            }
        }
        let byte = wire[consumed];
        consumed += 1;
        let group = layout.decode_group[usize::from(byte)];
        if group >= 64 {
            if byte == layout.marker {
                *bits = PackedBits::default();
            }
            continue;
        }
        let accumulator = u16::from(bits.value) << 6 | u16::from(group);
        bits.count += 6;
        if bits.count >= 8 {
            bits.count -= 8;
            output[written] = (accumulator >> bits.count) as u8;
            written += 1;
        }
        bits.value = accumulator as u8 & ((1 << bits.count) - 1);
    }
    (consumed, written)
}
