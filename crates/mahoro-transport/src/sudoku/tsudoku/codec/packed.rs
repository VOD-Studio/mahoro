//! Packed data-plane codec for Sudoku v2 (`tsudoku`), 4 symbols per 5-byte group.

use std::io;

use super::{Dir, Keys, Layout, Padder, Rng, Templates};

/// Number of symbols (padding included) per template epoch.
pub const EPOCH_SYMBOLS: usize = 1 << 14;
const CHUNK: usize = 256;

/// Encodes one direction of a Sudoku v2 byte stream.
pub struct PackedEncoder {
    grid: [u16; 288],
    ts: Templates,
    layout: Layout,
    enc: [u16; 256],
    pool: [u16; 768],
    pads: usize,
    left: usize,
    rng: Rng,
    pd: Padder,
}

impl PackedEncoder {
    pub fn new(keys: Keys, dir: Dir, layout: Layout, padding_rate: f64) -> Self {
        let mut rng = Rng::new();
        let x = rng.next();
        let mut encoder = Self {
            grid: keys.mapping(dir, "tsudoku packed"),
            ts: keys.templates(dir, "tsudoku packed"),
            layout,
            enc: [0; 256],
            pool: [0; 768],
            pads: 0,
            left: 0,
            rng,
            pd: Padder::new(padding_rate, x),
        };
        encoder.rotate();
        encoder
    }

    fn rotate(&mut self) {
        let t = self.ts.next();
        let sym = self.layout.symbols(t);
        for (b, &g) in self.grid[..256].iter().enumerate() {
            self.enc[b] = sym[usize::from(g)];
        }
        let non_grid = self.layout.non_grid(t);
        let n = non_grid.len();
        self.pool[..n].copy_from_slice(non_grid);
        for (i, &g) in self.grid[256..].iter().enumerate() {
            self.pool[n + i] = sym[usize::from(g)];
        }
        self.pads = n + 32;
        self.left = EPOCH_SYMBOLS;
    }

    pub fn append(&mut self, dst: &mut Vec<u8>, input: &[u8]) {
        self.append_with_tail(dst, input, 0);
    }

    pub fn append_blurred(&mut self, dst: &mut Vec<u8>, input: &[u8]) {
        if input.is_empty() {
            return;
        }
        let x = self.rng.next();
        self.append_with_tail(dst, input, (x >> 56) as isize);
    }

    fn append_with_tail(&mut self, dst: &mut Vec<u8>, mut p: &[u8], mut tail: isize) {
        let extra = ((p.len() as i64 * self.pd.rate) >> 16).max(0) as usize;
        let est_syms = p.len() + tail.max(0) as usize + extra + 6;
        dst.reserve(est_syms.div_ceil(4) * 5);

        while self.pd.rate == 0 && p.len() >= 4 {
            let k = p.len().min(self.left) & !3;
            for chunk in p[..k].as_chunks::<4>().0 {
                let g = u64::from(self.enc[usize::from(chunk[0])])
                    | (u64::from(self.enc[usize::from(chunk[1])]) << 10)
                    | (u64::from(self.enc[usize::from(chunk[2])]) << 20)
                    | (u64::from(self.enc[usize::from(chunk[3])]) << 30);
                dst.extend_from_slice(&self.layout.encode_group(g));
            }
            p = &p[k..];
            self.left -= k;
            if self.left == 0 {
                self.rotate();
            }
        }

        let mut sym = [0u16; CHUNK];
        while !p.is_empty() || tail > 0 {
            let limit = CHUNK.min(self.left);
            let mut before = [0u8; CHUNK];
            let mut n;
            let mut m = 0usize;
            let mut at = 0usize;
            loop {
                n = p.len().min(limit - m);
                let k = at + self.pd.gap().min(n - at);
                if k >= n
                    && !(n == p.len()
                        && (!(n + m).is_multiple_of(4) || (tail > 0 && n + m < limit)))
                {
                    break;
                }
                if k == n {
                    tail -= 1;
                }
                self.pd.passed(k - at);
                at = k;
                let x = self.rng.next();
                self.pd.spent(x);
                let idx = (((x & 0xffff_ffff) * (self.pads as u64)) >> 32) as usize;
                sym[(k + m) & (CHUNK - 1)] = self.pool[idx];
                before[k & (CHUNK - 1)] = before[k & (CHUNK - 1)].wrapping_add(1);
                m += 1;
            }
            self.pd.passed(n - at);
            let mut shift = 0usize;
            for (j, &b) in p[..n].iter().enumerate() {
                shift += usize::from(before[j & (CHUNK - 1)]);
                sym[(j + shift) & (CHUNK - 1)] = self.enc[usize::from(b)];
            }
            p = &p[n..];
            let total = n + m;
            debug_assert!(total.is_multiple_of(4));
            for group in sym[..total].as_chunks::<4>().0 {
                let g = u64::from(group[0])
                    | (u64::from(group[1]) << 10)
                    | (u64::from(group[2]) << 20)
                    | (u64::from(group[3]) << 30);
                dst.extend_from_slice(&self.layout.encode_group(g));
            }
            self.left -= total;
            if self.left == 0 {
                self.rotate();
            }
        }
    }
}

/// Decodes one direction of a Sudoku v2 byte stream.
pub struct PackedDecoder {
    grid: [u16; 288],
    ts: Templates,
    layout: Layout,
    dec: [i16; 1024],
    left: usize,
}

impl PackedDecoder {
    pub fn new(keys: Keys, dir: Dir, layout: Layout) -> Self {
        let mut decoder = Self {
            grid: keys.mapping(dir, "tsudoku packed"),
            ts: keys.templates(dir, "tsudoku packed"),
            layout,
            dec: [-1; 1024],
            left: 0,
        };
        decoder.rotate();
        decoder
    }

    fn rotate(&mut self) {
        let t = self.ts.next();
        self.dec.fill(-1);
        let sym = self.layout.symbols(t);
        for (b, &g) in self.grid[..256].iter().enumerate() {
            self.dec[usize::from(sym[usize::from(g)])] = b as i16;
        }
        self.left = EPOCH_SYMBOLS;
    }

    /// Decodes whole 5-byte groups from `src` into `dst` (may be in-place if decoded
    /// directly via `decode_in_place`). `src.len()` must be a multiple of 5.
    pub fn decode_in_place(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        debug_assert!(buf.len().is_multiple_of(5));
        let mut written = 0usize;
        let mut offset = 0usize;
        while offset + 5 <= buf.len() {
            let Some(syms) = self.layout.decode_group(&buf[offset..offset + 5]) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "sudoku: malformed group",
                ));
            };
            offset += 5;
            for s in syms {
                let v = self.dec[usize::from(s & 1023)];
                if v >= 0 {
                    buf[written] = v as u8;
                    written += 1;
                }
            }
            self.left -= 4;
            if self.left == 0 {
                self.rotate();
            }
        }
        Ok(written)
    }
}
