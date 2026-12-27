//! Self-contained datagram codec for Sudoku v2 (`tsudoku`) native UDP.

use std::io;

use super::{Dir, Keys, Layout, Padder, Rng};

/// Immutable per-direction datagram codec tables.
pub struct DatagramsCodec {
    grid: [u16; 288],
    byte_of: [i16; 289],
    base: usize,
    sel: [usize; 256],
    layout: Layout,
}

impl DatagramsCodec {
    pub fn new(keys: Keys, dir: Dir, layout: Layout) -> Self {
        let grid = keys.mapping(dir, "tsudoku datagram");
        let mut byte_of = [-1i16; 289];
        for (b, &g) in grid[..256].iter().enumerate() {
            byte_of[usize::from(g)] = b as i16;
        }
        let mut ts = keys.templates(dir, "tsudoku datagram");
        let base = ts.next();
        let mut sel = [0usize; 256];
        for slot in &mut sel {
            *slot = ts.next();
        }
        Self {
            grid,
            byte_of,
            base,
            sel,
            layout,
        }
    }

    pub fn encoder(&self, padding_rate: f64) -> DatagramEncoder {
        let mut rng = Rng::new();
        let x = rng.next();
        DatagramEncoder {
            codec: self.clone_tables(),
            rng,
            pd: Padder::new(padding_rate, x),
        }
    }

    fn clone_tables(&self) -> Self {
        Self {
            grid: self.grid,
            byte_of: self.byte_of,
            base: self.base,
            sel: self.sel,
            layout: self.layout,
        }
    }

    /// Decodes a datagram in place in `buf`, returning the decoded plaintext length.
    pub fn decode_in_place(&self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || !buf.len().is_multiple_of(5) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sudoku: bad datagram",
            ));
        }
        let Some(first) = self.layout.decode_group(&buf[..5]) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sudoku: bad datagram",
            ));
        };
        let base_grid = self.layout.grids(self.base)[usize::from(first[0] & 1023)];
        let sel = self.byte_of[usize::from(base_grid)];
        if sel < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sudoku: bad datagram",
            ));
        }
        let tab = self.layout.grids(self.sel[sel as usize]);
        let mut written = 0usize;
        for &s in &first[1..] {
            let v = self.byte_of[usize::from(tab[usize::from(s & 1023)])];
            if v >= 0 {
                buf[written] = v as u8;
                written += 1;
            }
        }
        let mut offset = 5usize;
        while offset + 5 <= buf.len() {
            let Some(syms) = self.layout.decode_group(&buf[offset..offset + 5]) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "sudoku: bad datagram",
                ));
            };
            offset += 5;
            for s in syms {
                let v = self.byte_of[usize::from(tab[usize::from(s & 1023)])];
                if v >= 0 {
                    buf[written] = v as u8;
                    written += 1;
                }
            }
        }
        Ok(written)
    }
}

pub struct DatagramEncoder {
    codec: DatagramsCodec,
    rng: Rng,
    pd: Padder,
}

impl DatagramEncoder {
    pub fn append(&mut self, dst: &mut Vec<u8>, mut p: &[u8]) {
        let l = self.codec.layout;
        let x = self.rng.next();
        let selector_byte = (x & 0xff) as usize;
        let t = self.codec.sel[selector_byte];
        let proj = l.symbols(t);
        let grid = &self.codec.grid;
        let pads = l.non_grid(t);

        let extra = ((p.len() as i64 * self.pd.rate) >> 16).max(0) as usize;
        let est_syms = 7 + p.len() + extra;
        dst.reserve(est_syms.div_ceil(4) * 5);

        let mut acc = u64::from(l.symbols(self.codec.base)[usize::from(grid[selector_byte])]);
        let mut m = 1usize;

        loop {
            let k = self.pd.gap().min(p.len());
            self.pd.passed(k);
            let mut q = &p[..k];
            p = &p[k..];

            while m != 0 && !q.is_empty() {
                acc |= u64::from(proj[usize::from(grid[usize::from(q[0])])]) << (10 * m);
                q = &q[1..];
                m += 1;
                if m == 4 {
                    dst.extend_from_slice(&l.encode_group(acc));
                    acc = 0;
                    m = 0;
                }
            }
            while q.len() >= 4 {
                let g = u64::from(proj[usize::from(grid[usize::from(q[0])])])
                    | (u64::from(proj[usize::from(grid[usize::from(q[1])])]) << 10)
                    | (u64::from(proj[usize::from(grid[usize::from(q[2])])]) << 20)
                    | (u64::from(proj[usize::from(grid[usize::from(q[3])])]) << 30);
                dst.extend_from_slice(&l.encode_group(g));
                q = &q[4..];
            }
            for &b in q {
                acc |= u64::from(proj[usize::from(grid[usize::from(b)])]) << (10 * m);
                m += 1;
            }
            if p.is_empty() && m == 0 {
                break;
            }
            let px = self.rng.next();
            self.pd.spent(px);
            let i = (((px & 0xffff_ffff) * ((pads.len() + 32) as u64)) >> 32) as usize;
            let s = if i < pads.len() {
                pads[i]
            } else {
                proj[usize::from(grid[256 + i - pads.len()])]
            };
            acc |= u64::from(s) << (10 * m);
            m += 1;
            if m == 4 {
                dst.extend_from_slice(&l.encode_group(acc));
                acc = 0;
                m = 0;
            }
        }
    }
}
