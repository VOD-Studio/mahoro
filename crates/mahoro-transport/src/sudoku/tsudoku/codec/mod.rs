//! Sudoku v2 (`tsudoku`) codecs: deterministic PRNG, wire layouts, ASCII handshake,
//! packed data stream, and self-contained datagram codec.

pub mod ascii;
pub mod datagram;
pub mod packed;

use std::sync::LazyLock;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use super::grid::{ALL as GRIDS, Grid};

pub use ascii::{Ascii, AsciiDecoder, AsciiEncoder, layout_of};
pub use datagram::{DatagramEncoder, DatagramsCodec};
pub use packed::{EPOCH_SYMBOLS, PackedDecoder, PackedEncoder};

type HmacSha256 = Hmac<Sha256>;

/// Deterministic byte/integer stream reproducing Go `tsudoku/sudoku.Stream` bit for bit.
///
/// ```text
/// k       = HMAC-SHA256(key, label)
/// block_i = HMAC-SHA256(k, uint64be(i)), i = 0, 1, 2, ...
/// ```
pub struct Stream {
    mac: HmacSha256,
    ctr: u64,
    buf: [u8; 32],
    off: usize,
}

impl Stream {
    pub fn new(key: &[u8], label: &str) -> Self {
        let mut init = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any size");
        init.update(label.as_bytes());
        let derived = init.finalize().into_bytes();
        let mac = HmacSha256::new_from_slice(&derived).expect("HMAC accepts 32-byte key");
        Self {
            mac,
            ctr: 0,
            buf: [0; 32],
            off: 32,
        }
    }

    fn next_u32(&mut self) -> u32 {
        if self.off == 32 {
            let mut m = self.mac.clone();
            m.update(&self.ctr.to_be_bytes());
            self.ctr += 1;
            self.buf.copy_from_slice(&m.finalize().into_bytes());
            self.off = 0;
        }
        let v = u32::from_be_bytes([
            self.buf[self.off],
            self.buf[self.off + 1],
            self.buf[self.off + 2],
            self.buf[self.off + 3],
        ]);
        self.off += 4;
        v
    }

    /// Returns a uniform value in `0..n` via rejection sampling on big-endian `u32` draws.
    pub fn intn(&mut self, n: usize) -> usize {
        debug_assert!(n > 0 && n <= u32::MAX as usize);
        let rem = ((1u64 << 32) % (n as u64)) as u32;
        let limit = 0u32.wrapping_sub(rem);
        loop {
            let v = self.next_u32();
            if limit == 0 || v < limit {
                return (v % (n as u32)) as usize;
            }
        }
    }

    /// Returns a Fisher-Yates permutation of `0..n`.
    pub fn perm(&mut self, n: usize) -> Vec<usize> {
        let mut p: Vec<usize> = (0..n).collect();
        for i in (1..n).rev() {
            let j = self.intn(i + 1);
            p.swap(i, j);
        }
        p
    }
}

/// Wire layout of the ASCII, packed, and datagram codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Layout {
    #[default]
    Dense = 0,
    LowEntropy = 1,
}

/// Direction of a Sudoku v2 session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    /// Client to server.
    Up = 0,
    /// Server to client.
    Down = 1,
}

/// Directional session keys.
#[derive(Clone, Copy)]
pub struct Keys {
    pub up: [u8; 32],
    pub down: [u8; 32],
}

impl Keys {
    pub fn up_only(up: [u8; 32]) -> Self {
        Self { up, down: [0; 32] }
    }

    pub fn of(&self, dir: Dir) -> &[u8; 32] {
        match dir {
            Dir::Up => &self.up,
            Dir::Down => &self.down,
        }
    }

    pub(crate) fn mapping(&self, dir: Dir, label: &str) -> [u16; 288] {
        let suffix = match dir {
            Dir::Up => " up",
            Dir::Down => " down",
        };
        let full = format!("{label}{suffix}");
        let mut grid = [0u16; 288];
        for (i, g) in Stream::new(self.of(dir), &full)
            .perm(288)
            .into_iter()
            .enumerate()
        {
            grid[i] = g as u16;
        }
        grid
    }

    pub(crate) fn templates(&self, dir: Dir, label: &str) -> Templates {
        Templates {
            stream: Stream::new(&self.up, &format!("{label} templates")),
            dir,
        }
    }
}

pub(crate) struct Templates {
    stream: Stream,
    dir: Dir,
}

impl Templates {
    pub(crate) fn next(&mut self) -> usize {
        let up = self.stream.intn(32);
        let down = (up + 1 + self.stream.intn(31)) % 32;
        match self.dir {
            Dir::Up => up,
            Dir::Down => down,
        }
    }
}

/// 32 universal 5-cell templates in lexicographic order.
pub const TEMPLATES: [[u8; 5]; 32] = [
    [0, 1, 4, 10, 15],
    [0, 1, 4, 11, 14],
    [0, 1, 5, 10, 15],
    [0, 1, 5, 11, 14],
    [0, 4, 5, 10, 15],
    [0, 4, 5, 11, 14],
    [0, 5, 10, 11, 14],
    [0, 5, 10, 11, 15],
    [0, 5, 10, 14, 15],
    [0, 5, 11, 14, 15],
    [1, 4, 5, 10, 15],
    [1, 4, 5, 11, 14],
    [1, 4, 10, 11, 14],
    [1, 4, 10, 11, 15],
    [1, 4, 10, 14, 15],
    [1, 4, 11, 14, 15],
    [2, 3, 6, 8, 13],
    [2, 3, 6, 9, 12],
    [2, 3, 7, 8, 13],
    [2, 3, 7, 9, 12],
    [2, 6, 7, 8, 13],
    [2, 6, 7, 9, 12],
    [2, 7, 8, 9, 12],
    [2, 7, 8, 9, 13],
    [2, 7, 8, 12, 13],
    [2, 7, 9, 12, 13],
    [3, 6, 7, 8, 13],
    [3, 6, 7, 9, 12],
    [3, 6, 8, 9, 12],
    [3, 6, 8, 9, 13],
    [3, 6, 8, 12, 13],
    [3, 6, 9, 12, 13],
];

fn project(grid: &Grid, template: &[u8; 5]) -> u16 {
    u16::from(grid[usize::from(template[0])])
        | (u16::from(grid[usize::from(template[1])]) << 2)
        | (u16::from(grid[usize::from(template[2])]) << 4)
        | (u16::from(grid[usize::from(template[3])]) << 6)
        | (u16::from(grid[usize::from(template[4])]) << 8)
}

pub(crate) struct Tables {
    pub alphabet: [u8; 93],
    pub digit: [u8; 256],
    pub projected: [[u16; 288]; 32],
    pub non_grid: [[u16; 736]; 32],
    pub grid_of: [[u16; 1024]; 32],
    pub rank_of: [[u16; 288]; 32],
    pub ranked: [[u16; 1024]; 32],
}

pub(crate) static TABLES: LazyLock<Box<Tables>> = LazyLock::new(|| {
    let mut tables = Box::new(Tables {
        alphabet: [0; 93],
        digit: [0xFF; 256],
        projected: [[0; 288]; 32],
        non_grid: [[0; 736]; 32],
        grid_of: [[288; 1024]; 32],
        rank_of: [[0; 288]; 32],
        ranked: [[288; 1024]; 32],
    });
    let mut n = 0usize;
    for b in 0..=255usize {
        if (b & 0x90) == 0 || (b & 0xF8) == 0x10 || (b & 0xF8) == 0x80 || (0x30..=0x3C).contains(&b)
        {
            tables.alphabet[n] = b as u8;
            tables.digit[b] = n as u8;
            n += 1;
        }
    }
    debug_assert_eq!(n, 93);

    for (t, template) in TEMPLATES.iter().enumerate() {
        for (g, grid) in GRIDS.iter().enumerate() {
            let w = project(grid, template);
            tables.projected[t][g] = w;
            tables.grid_of[t][usize::from(w)] = g as u16;
        }
        let mut ng = 0usize;
        let mut r = 0u16;
        for w in 0..1024usize {
            let g = tables.grid_of[t][w];
            if g == 288 {
                tables.non_grid[t][ng] = w as u16;
                ng += 1;
            } else {
                tables.rank_of[t][usize::from(g)] = r;
                tables.ranked[t][usize::from(r)] = g;
                r += 1;
            }
        }
        debug_assert_eq!(ng, 736);
        debug_assert_eq!(r, 288);
    }
    tables
});

impl Layout {
    pub(crate) fn symbols(self, t: usize) -> &'static [u16; 288] {
        match self {
            Self::Dense => &TABLES.projected[t],
            Self::LowEntropy => &TABLES.rank_of[t],
        }
    }

    pub(crate) fn grids(self, t: usize) -> &'static [u16; 1024] {
        match self {
            Self::Dense => &TABLES.grid_of[t],
            Self::LowEntropy => &TABLES.ranked[t],
        }
    }

    pub(crate) fn non_grid(self, t: usize) -> &'static [u16] {
        match self {
            Self::Dense => &TABLES.non_grid[t],
            Self::LowEntropy => &[],
        }
    }

    #[inline]
    pub(crate) fn encode_group(self, g: u64) -> [u8; 5] {
        match self {
            Self::Dense => {
                let le = g.to_le_bytes();
                [le[0], le[1], le[2], le[3], le[4]]
            }
            Self::LowEntropy => base93(g),
        }
    }

    #[inline]
    pub(crate) fn decode_group(self, b: &[u8]) -> Option<[u16; 4]> {
        match self {
            Self::Dense => {
                let x = le40(b);
                Some([
                    (x & 1023) as u16,
                    ((x >> 10) & 1023) as u16,
                    ((x >> 20) & 1023) as u16,
                    ((x >> 30) & 1023) as u16,
                ])
            }
            Self::LowEntropy => decode_low_group(b),
        }
    }
}

#[inline]
pub(crate) fn le40(b: &[u8]) -> u64 {
    u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])) | (u64::from(b[4]) << 32)
}

#[inline]
pub(crate) fn base93(g: u64) -> [u8; 5] {
    let v = (((g & 1023) * 288 + ((g >> 10) & 1023)) * (288 * 288))
        + ((g >> 20) & 1023) * 288
        + (g >> 30);
    let d4 = (v % 93) as usize;
    let v = v / 93;
    let d3 = (v % 93) as usize;
    let v = v / 93;
    let d2 = (v % 93) as usize;
    let v = v / 93;
    let d1 = (v % 93) as usize;
    let d0 = (v / 93) as usize;
    let alpha = &TABLES.alphabet;
    [alpha[d0], alpha[d1], alpha[d2], alpha[d3], alpha[d4]]
}

const MAX_LOW_VALUE: u64 = 288 * 288 * 288 * 288;

#[inline]
pub(crate) fn decode_low_group(b: &[u8]) -> Option<[u16; 4]> {
    let digit = &TABLES.digit;
    let d0 = digit[usize::from(b[0])];
    let d1 = digit[usize::from(b[1])];
    let d2 = digit[usize::from(b[2])];
    let d3 = digit[usize::from(b[3])];
    let d4 = digit[usize::from(b[4])];
    if (d0 | d1 | d2 | d3 | d4) >= 0x80 {
        return None;
    }
    let v = (u64::from(d0) * 93 + u64::from(d1)) * (93 * 93 * 93)
        + u64::from((u32::from(d2) * 93 + u32::from(d3)) * 93 + u32::from(d4));
    if v >= MAX_LOW_VALUE {
        return None;
    }
    let r3 = (v % 288) as u16;
    let v = v / 288;
    let r2 = (v % 288) as u16;
    let v = v / 288;
    let r1 = (v % 288) as u16;
    let r0 = (v / 288) as u16;
    Some([r0, r1, r2, r3])
}

/// Fast non-cryptographic wyrand PRNG seeded from OS randomness, used only for
/// puzzle and padding choices the peer does not need to reproduce.
#[derive(Clone, Copy)]
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new() -> Self {
        let mut b = [0u8; 8];
        let _ = getrandom::fill(&mut b);
        Self(u64::from_le_bytes(b))
    }

    #[inline]
    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0xa076_1d64_78bd_642f);
        let prod = u128::from(self.0) * u128::from(self.0 ^ 0xe703_7ed1_a0b4_28db);
        (prod as u64) ^ ((prod >> 64) as u64)
    }

    #[inline]
    pub(crate) fn below(x: u64, n: usize) -> usize {
        (((x >> 32) * (n as u64)) >> 32) as usize
    }
}

/// Stratified padding scheduler matching Go `tsudoku/sudoku.padder`.
#[derive(Clone, Copy)]
pub(crate) struct Padder {
    due: i64,
    u: i64,
    inv: i64,
    pub(crate) rate: i64,
}

impl Padder {
    pub(crate) fn new(rate: f64, x: u64) -> Self {
        let rate_fp = (rate.clamp(0.0, 1.0) * 65536.0 + 0.5) as i64;
        let inv = if rate_fp > 0 {
            ((1i64 << 32) + rate_fp - 1) / rate_fp
        } else {
            0
        };
        let u = 1 + ((x >> 48) as i64);
        Self {
            due: u * inv,
            u,
            inv,
            rate: rate_fp,
        }
    }

    #[inline]
    pub(crate) fn gap(&self) -> usize {
        if self.inv == 0 {
            return usize::MAX;
        }
        ((self.due.max(0) + (1i64 << 32) - 1) >> 32) as usize
    }

    #[inline]
    pub(crate) fn passed(&mut self, n: usize) {
        self.due = self.due.saturating_sub((n as i64) << 32);
    }

    #[inline]
    pub(crate) fn spent(&mut self, x: u64) {
        let u = 1 + ((x >> 48) as i64);
        let next = self.due + ((1i64 << 16) + u - self.u) * self.inv;
        let cap = ((1i64 << 16) + u) * self.inv;
        self.due = next.min(cap);
        self.u = u;
    }
}
