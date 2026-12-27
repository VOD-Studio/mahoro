//! ASCII handshake codec for Sudoku v2 (`tsudoku`).

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, LazyLock};

use super::super::grid::{ALL as GRIDS, Grid};
use super::{Layout, Padder, Rng, Stream};

const IS_PAD: u8 = 64;
const NOT_HINT: u8 = 0xFF;
const PUZZLE_COUNT: usize = 25_728;

struct HintSet {
    hint: [u8; 64],
    pad: [u8; 32],
    of: [u8; 256],
}

#[derive(Clone, Copy, Default)]
struct GridSet([u64; 5]);

impl GridSet {
    fn and(mut self, other: &Self) -> Self {
        for i in 0..5 {
            self.0[i] &= other.0[i];
        }
        self
    }

    fn count(&self) -> u32 {
        self.0.iter().map(|w| w.count_ones()).sum()
    }
}

struct AsciiTables {
    hint_sets: [HintSet; 2],
    hint_grids: [GridSet; 64],
    puzzles: Vec<u32>,
    puzzle_start: [u32; 289],
}

static ASCII_TABLES: LazyLock<AsciiTables> = LazyLock::new(|| {
    let mut hint_sets = [
        HintSet {
            hint: [0; 64],
            pad: [0; 32],
            of: [NOT_HINT; 256],
        },
        HintSet {
            hint: [0; 64],
            pad: [0; 32],
            of: [NOT_HINT; 256],
        },
    ];
    for (l, h) in hint_sets.iter_mut().enumerate() {
        for i in 0..64usize {
            let cell = (i >> 2) as u8;
            let v = (i & 3) as u8;
            if l == Layout::Dense as usize {
                h.hint[i] = 0x40 | (v << 4) | cell;
                h.pad[i & 31] = 0x20 | ((i & 31) as u8);
            } else {
                h.hint[i] = (v << 5) | cell;
                h.pad[i & 31] = (0x10 << (3 * ((i >> 3) & 1))) | ((i & 7) as u8);
            }
        }
        for (i, &b) in h.hint.iter().enumerate() {
            h.of[usize::from(b)] = i as u8;
        }
        for &b in &h.pad {
            h.of[usize::from(b)] = IS_PAD;
        }
    }
    let dense = &mut hint_sets[Layout::Dense as usize];
    dense.hint[63] = b'\n';
    dense.of[usize::from(b'\n')] = 63;

    let mut hint_grids = [GridSet::default(); 64];
    for (g, grid) in GRIDS.iter().enumerate() {
        for (c, &v) in grid.iter().enumerate() {
            hint_grids[(c << 2) | usize::from(v)].0[g >> 6] |= 1u64 << (g & 63);
        }
    }

    let mut quads: HashMap<Grid, Vec<u16>> = HashMap::with_capacity(12);
    let mut puzzles = Vec::with_capacity(PUZZLE_COUNT);
    let mut puzzle_start = [0u32; 289];
    for (g, grid) in GRIDS.iter().enumerate() {
        let mut name = [0u8; 4];
        for (i, &v) in grid[..4].iter().enumerate() {
            name[usize::from(v)] = i as u8;
        }
        let mut key = [0u8; 16];
        for (c, &v) in grid.iter().enumerate() {
            key[c] = name[usize::from(v)];
        }
        let qs = quads
            .entry(key)
            .or_insert_with(|| quads_of(grid, &hint_grids));
        puzzle_start[g] = puzzles.len() as u32;
        for &q in qs.iter() {
            let mut p = 0u32;
            for i in 0..4usize {
                let c = ((q >> (4 * i)) & 15) as usize;
                let h = ((c as u32) << 2) | u32::from(grid[c]);
                p |= h << (8 * i);
            }
            puzzles.push(p);
        }
    }
    puzzle_start[288] = puzzles.len() as u32;
    debug_assert_eq!(puzzles.len(), PUZZLE_COUNT);

    AsciiTables {
        hint_sets,
        hint_grids,
        puzzles,
        puzzle_start,
    }
});

fn quads_of(grid: &Grid, hint_grids: &[GridSet; 64]) -> Vec<u16> {
    let mut qs = Vec::new();
    for a in 0..16u8 {
        let sa = hint_grids[(usize::from(a) << 2) | usize::from(grid[usize::from(a)])];
        for b in (a + 1)..16 {
            let sb = sa.and(&hint_grids[(usize::from(b) << 2) | usize::from(grid[usize::from(b)])]);
            for c in (b + 1)..16 {
                let sc =
                    sb.and(&hint_grids[(usize::from(c) << 2) | usize::from(grid[usize::from(c)])]);
                for d in (c + 1)..16 {
                    let sd = sc.and(
                        &hint_grids[(usize::from(d) << 2) | usize::from(grid[usize::from(d)])],
                    );
                    if sd.count() == 1 {
                        qs.push(
                            u16::from(a)
                                | (u16::from(b) << 4)
                                | (u16::from(c) << 8)
                                | (u16::from(d) << 12),
                        );
                    }
                }
            }
        }
    }
    qs
}

/// Returns the layout of an ASCII stream from its first byte.
pub fn layout_of(byte: u8) -> Layout {
    if ASCII_TABLES.hint_sets[Layout::Dense as usize].of[usize::from(byte)] != NOT_HINT {
        Layout::Dense
    } else {
        Layout::LowEntropy
    }
}

/// Keyed byte <-> grid mapping for handshake ASCII encoding/decoding.
pub struct Ascii {
    grid: [u16; 256],
    byte_of: [i16; 288],
}

impl Ascii {
    pub fn new(key: &[u8], label: &str) -> Self {
        let mut grid = [0u16; 256];
        let mut byte_of = [-1i16; 288];
        for (b, g) in Stream::new(key, label)
            .perm(288)
            .into_iter()
            .take(256)
            .enumerate()
        {
            grid[b] = g as u16;
            byte_of[g] = b as i16;
        }
        Self { grid, byte_of }
    }

    pub fn encoder(&self, layout: Layout, padding_rate: f64) -> AsciiEncoder<'_> {
        let mut rng = Rng::new();
        let x = rng.next();
        AsciiEncoder {
            ascii: self,
            hints: &ASCII_TABLES.hint_sets[layout as usize],
            lead: layout == Layout::LowEntropy,
            rng,
            pad: Padder::new(padding_rate, x),
        }
    }

    pub fn decoder(&self, layout: Layout) -> AsciiDecoder<'_> {
        AsciiDecoder {
            ascii: self,
            of: &ASCII_TABLES.hint_sets[layout as usize].of,
            set: GridSet::default(),
            hint: 0,
        }
    }

    pub fn owned_decoder(self: &Arc<Self>, layout: Layout) -> OwnedAsciiDecoder {
        OwnedAsciiDecoder {
            ascii: self.clone(),
            of: &ASCII_TABLES.hint_sets[layout as usize].of,
            set: GridSet::default(),
            hint: 0,
        }
    }
}

/// Owned streaming ASCII decoder for stateful async handshake verification.
pub struct OwnedAsciiDecoder {
    ascii: Arc<Ascii>,
    of: &'static [u8; 256],
    set: GridSet,
    hint: usize,
}

impl OwnedAsciiDecoder {
    pub fn decode(&mut self, dst: &mut [u8], src: &[u8]) -> io::Result<(usize, usize)> {
        let mut inner = AsciiDecoder {
            ascii: &self.ascii,
            of: self.of,
            set: self.set,
            hint: self.hint,
        };
        let result = inner.decode(dst, src);
        self.set = inner.set;
        self.hint = inner.hint;
        result
    }
}

pub struct AsciiEncoder<'a> {
    ascii: &'a Ascii,
    hints: &'static HintSet,
    lead: bool,
    rng: Rng,
    pad: Padder,
}

impl AsciiEncoder<'_> {
    pub fn append(&mut self, dst: &mut Vec<u8>, input: &[u8]) {
        let start = dst.len();
        let tables = &*ASCII_TABLES;
        for &b in input {
            let g = usize::from(self.ascii.grid[usize::from(b)]);
            let mut x = self.rng.next();
            let lo = tables.puzzle_start[g] as usize;
            let hi = tables.puzzle_start[g + 1] as usize;
            let q = tables.puzzles[lo + Rng::below(x, hi - lo)];
            let mut h = [
                self.hints.hint[(q & 63) as usize],
                self.hints.hint[((q >> 8) & 63) as usize],
                self.hints.hint[((q >> 16) & 63) as usize],
                self.hints.hint[((q >> 24) & 63) as usize],
            ];
            for i in (1..=3).rev() {
                let j = ((x & 0xff) as usize) % (i + 1);
                x >>= 8;
                h.swap(i, j);
            }
            for c in h {
                while self.pad.gap() == 0 {
                    let px = self.rng.next();
                    self.pad.spent(px);
                    dst.push(self.hints.pad[(px & 31) as usize]);
                }
                self.pad.passed(1);
                dst.push(c);
            }
        }
        if self.lead && dst.len() > start {
            self.lead = false;
            if layout_of(dst[start]) == Layout::Dense {
                let px = self.rng.next();
                dst.insert(start, self.hints.pad[(px & 31) as usize]);
            }
        }
    }
}

pub struct AsciiDecoder<'a> {
    ascii: &'a Ascii,
    of: &'static [u8; 256],
    set: GridSet,
    hint: usize,
}

impl AsciiDecoder<'_> {
    /// Decodes from `src` into `dst` until `dst` is full or `src` is exhausted.
    /// Returns `(written, consumed)`.
    pub fn decode(&mut self, dst: &mut [u8], src: &[u8]) -> io::Result<(usize, usize)> {
        let hint_grids = &ASCII_TABLES.hint_grids;
        let mut n = 0usize;
        let mut used = 0usize;
        while used < src.len() && n < dst.len() {
            let c = self.of[usize::from(src[used])];
            used += 1;
            if c == IS_PAD {
                continue;
            }
            if c == NOT_HINT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "sudoku: malformed ASCII stream",
                ));
            }
            let h = &hint_grids[usize::from(c & 63)];
            if self.hint == 0 {
                self.set = *h;
            } else {
                self.set = self.set.and(h);
            }
            self.hint += 1;
            if self.hint < 4 {
                continue;
            }
            self.hint = 0;
            let mut found: Option<usize> = None;
            for (i, &w) in self.set.0.iter().enumerate() {
                if w != 0 {
                    if found.is_some() || (w & (w - 1)) != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "sudoku: malformed ASCII stream",
                        ));
                    }
                    found = Some((i << 6) | (w.trailing_zeros() as usize));
                }
            }
            let Some(g) = found else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "sudoku: malformed ASCII stream",
                ));
            };
            let byte = self.ascii.byte_of[g];
            if byte < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "sudoku: malformed ASCII stream",
                ));
            }
            dst[n] = byte as u8;
            n += 1;
        }
        Ok((n, used))
    }
}
