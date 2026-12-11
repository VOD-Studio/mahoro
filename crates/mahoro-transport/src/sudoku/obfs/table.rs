use std::io;
use std::sync::{Arc, LazyLock};

use sha2::{Digest, Sha256};

use super::go_shuffle;

pub(super) const NOT_HINT: u8 = 0x80;
const POISON_HINT: u8 = 64;

type Grid = [u8; 16];
type HintSets = [[u64; 5]; 65];

static GRIDS: LazyLock<Vec<Grid>> = LazyLock::new(|| {
    fn visit(grid: &mut Grid, index: usize, grids: &mut Vec<Grid>) {
        if index == grid.len() {
            grids.push(*grid);
            return;
        }
        let (row, col) = (index / 4, index % 4);
        let box_row = row / 2 * 2;
        let box_col = col / 2 * 2;
        for value in 1..=4 {
            if (0..4).any(|i| grid[row * 4 + i] == value || grid[i * 4 + col] == value)
                || (0..4).any(|i| grid[(box_row + i / 2) * 4 + box_col + i % 2] == value)
            {
                continue;
            }
            grid[index] = value;
            visit(grid, index + 1, grids);
            grid[index] = 0;
        }
    }
    let mut grids = Vec::with_capacity(288);
    visit(&mut [0; 16], 0, &mut grids);
    grids
});

/// The layout preferences for the uplink and downlink of a Sudoku connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AsciiMode {
    pub uplink_is_ascii: bool,
    pub downlink_is_ascii: bool,
}

impl AsciiMode {
    pub fn parse(mode: &str) -> io::Result<Self> {
        fn preference(token: &str) -> Option<bool> {
            match token.trim() {
                "ascii" | "prefer_ascii" => Some(true),
                "" | "entropy" | "prefer_entropy" => Some(false),
                _ => None,
            }
        }
        let normalized = simple_lowercase(mode.trim().chars());
        if let Some(is_ascii) = preference(&normalized) {
            return Ok(Self {
                uplink_is_ascii: is_ascii,
                downlink_is_ascii: is_ascii,
            });
        }
        let directions = normalized
            .strip_prefix("up_")
            .and_then(|mode| mode.split_once("_down_"))
            .and_then(|(up, down)| Some((preference(up)?, preference(down)?)));
        directions
            .map(|(uplink_is_ascii, downlink_is_ascii)| Self {
                uplink_is_ascii,
                downlink_is_ascii,
            })
            .ok_or_else(|| invalid_input(format!("invalid ascii mode: {mode}")))
    }

    pub fn canonical(self) -> &'static str {
        match (self.uplink_is_ascii, self.downlink_is_ascii) {
            (true, true) => "prefer_ascii",
            (false, false) => "prefer_entropy",
            (true, false) => "up_ascii_down_entropy",
            (false, true) => "up_entropy_down_ascii",
        }
    }
}

#[derive(Clone)]
pub struct Table {
    layouts: Arc<Layouts>,
    puzzles: Arc<Puzzles>,
    is_downlink: bool,
}

impl PartialEq for Table {
    fn eq(&self, other: &Self) -> bool {
        self.is_downlink == other.is_downlink && Arc::ptr_eq(&self.layouts, &other.layouts)
    }
}

impl Eq for Table {}

impl Table {
    /// Builds a table for the uplink, with an attached reverse direction when needed.
    pub fn new(key: &str, mode: &str, custom_pattern: &str) -> io::Result<Self> {
        let mode = AsciiMode::parse(mode)?;
        let layouts = Arc::new(Layouts::new(key, mode, custom_pattern)?);
        Ok(Self {
            layouts,
            puzzles: Arc::new(Puzzles::new(key)),
            is_downlink: false,
        })
    }

    /// Builds each configured layout using the same key-to-grid mapping.
    pub fn new_set(key: &str, mode: &str, patterns: &[String]) -> io::Result<Vec<Self>> {
        if patterns.is_empty() {
            return Ok(vec![Self::new(key, mode, "")?]);
        }
        let parsed = AsciiMode::parse(mode).map_err(|error| {
            invalid_input(format!("build table[0] ({:?}): {error}", patterns[0]))
        })?;
        let puzzles = Arc::new(Puzzles::new(key));
        patterns
            .iter()
            .enumerate()
            .map(|(index, pattern)| {
                let layouts = Layouts::new(key, parsed, pattern).map_err(|error| {
                    invalid_input(format!("build table[{index}] ({pattern:?}): {error}"))
                })?;
                Ok(Self {
                    layouts: Arc::new(layouts),
                    puzzles: Arc::clone(&puzzles),
                    is_downlink: false,
                })
            })
            .collect()
    }

    pub fn hint(&self) -> u32 {
        self.layouts.hint
    }

    pub fn is_ascii(&self) -> bool {
        self.layout().is_ascii
    }

    pub fn opposite_direction(&self) -> Self {
        let mut other = self.clone();
        if self.layouts.downlink.is_some() {
            other.is_downlink = !self.is_downlink;
        }
        other
    }

    pub(super) fn layout(&self) -> &Layout {
        if self.is_downlink
            && let Some(layout) = &self.layouts.downlink
        {
            return layout;
        }
        &self.layouts.uplink
    }

    pub(super) fn puzzles(&self, byte: u8) -> &[[u8; 4]] {
        let index = usize::from(byte);
        &self.puzzles.hints[self.puzzles.offsets[index]..self.puzzles.offsets[index + 1]]
    }

    pub(super) fn decode_hints(&self, hints: [u8; 4]) -> Option<u8> {
        decode_hints(&self.puzzles.sets, hints)
    }
}

struct Layouts {
    hint: u32,
    uplink: Layout,
    downlink: Option<Layout>,
}

impl Layouts {
    fn new(key: &str, mode: AsciiMode, pattern: &str) -> io::Result<Self> {
        let up_pattern = if mode.uplink_is_ascii { "" } else { pattern };
        let down_pattern = if mode.downlink_is_ascii { "" } else { pattern };
        let mut fingerprint = Sha256::new();
        fingerprint.update(b"sudoku-table-hint");
        for part in [
            key,
            mode.canonical(),
            &simple_lowercase(up_pattern.trim().chars()),
            &simple_lowercase(down_pattern.trim().chars()),
        ] {
            fingerprint.update([0]);
            fingerprint.update(part);
        }
        let hash = fingerprint.finalize();
        let hint = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]);
        Ok(Self {
            hint,
            uplink: Layout::new(mode.uplink_is_ascii, up_pattern)?,
            downlink: (mode.uplink_is_ascii != mode.downlink_is_ascii)
                .then(|| Layout::new(mode.downlink_is_ascii, down_pattern))
                .transpose()?,
        })
    }
}

pub(super) struct Layout {
    pub(super) hint_index: [u8; 256],
    pub(super) encode_group: [u8; 64],
    pub(super) decode_group: [u8; 256],
    pub(super) padding: Vec<u8>,
    pub(super) marker: u8,
    is_ascii: bool,
}

impl Layout {
    fn new(is_ascii: bool, pattern: &str) -> io::Result<Self> {
        if is_ascii {
            let pad = (0x20..=0x3f).collect();
            return Ok(Self::build(
                true,
                pad,
                0x3f,
                |group| {
                    if group == 63 { b'\n' } else { 0x40 | group }
                },
                |b| (b & 0x40 != 0).then_some(b & 0x3f),
            ));
        }
        if pattern.trim().is_empty() {
            let pad = (0..8).flat_map(|i| [0x80 + i, 0x10 + i]).collect();
            return Ok(Self::build(
                false,
                pad,
                0x80,
                |group| (group & 0x30) << 1 | (group & 0x0f),
                |byte| (byte & 0x90 == 0).then_some((byte >> 1) & 0x30 | (byte & 0x0f)),
            ));
        }
        Self::custom(pattern)
    }

    fn build(
        is_ascii: bool,
        padding: Vec<u8>,
        marker: u8,
        encode: impl Fn(u8) -> u8,
        aliases: impl Fn(u8) -> Option<u8>,
    ) -> Self {
        let mut hint_index = [NOT_HINT; 256];
        let mut decode_group = [u8::MAX; 256];
        for byte in 0..=u8::MAX {
            if let Some(group) = aliases(byte) {
                hint_index[usize::from(byte)] = POISON_HINT;
                decode_group[usize::from(byte)] = group;
            }
        }
        let encode_group = std::array::from_fn(|group| encode(group as u8));
        for (group, &byte) in encode_group.iter().enumerate() {
            hint_index[usize::from(byte)] = hint_index_from_group(group as u8);
            decode_group[usize::from(byte)] = group as u8;
        }
        Self {
            hint_index,
            encode_group,
            decode_group,
            padding,
            marker,
            is_ascii,
        }
    }

    fn custom(raw: &str) -> io::Result<Self> {
        let clean = simple_lowercase(raw.trim().chars().filter(|&ch| ch != ' '));
        if clean.len() != 8 {
            return Err(invalid_input(format!(
                "custom table must have 8 symbols, got {}",
                clean.len()
            )));
        }
        let (mut x, mut p, mut v) = (Vec::new(), Vec::new(), Vec::new());
        for (index, ch) in clean.char_indices() {
            match ch {
                'x' => &mut x,
                'p' => &mut p,
                'v' => &mut v,
                _ => {
                    let literal = reference_rune_literal(ch);
                    return Err(invalid_input(format!(
                        "invalid char {literal} in custom table"
                    )));
                }
            }
            .push(1u8 << (7 - index));
        }
        if x.len() != 2 || p.len() != 2 || v.len() != 4 {
            return Err(invalid_input(
                "custom table must contain exactly 2 x, 2 p, 4 v",
            ));
        }
        let mask = x[0] | x[1];
        p.extend(v);
        let encode = |group: u8| {
            p.iter().enumerate().fold(mask, |byte, (i, &bit)| {
                if group & (1 << (5 - i)) != 0 {
                    byte | bit
                } else {
                    byte
                }
            })
        };
        let mut pad = Vec::new();
        for group in 0..64 {
            let hint = encode(group);
            for &dropped in &x {
                let byte = hint & !dropped;
                if byte.count_ones() >= 5 {
                    pad.push(byte);
                }
            }
        }
        pad.sort_unstable();
        // At least the group with all six variable bits set yields two padding bytes.
        let marker = pad[0];
        Ok(Self::build(false, pad, marker, encode, |_| None))
    }

    pub(super) fn encode_hint(&self, index: u8) -> u8 {
        let group = (index & 3) << 4 | index >> 2;
        self.encode_group[usize::from(group)]
    }
}

fn hint_index_from_group(group: u8) -> u8 {
    (group & 0x0f) << 2 | group >> 4
}

struct Puzzles {
    sets: HintSets,
    hints: Vec<[u8; 4]>,
    offsets: [usize; 257],
}

impl Puzzles {
    fn new(key: &str) -> Self {
        let hash = Sha256::digest(key);
        let seed = i64::from_be_bytes([
            hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
        ]);
        let mut shuffled = GRIDS.clone();
        go_shuffle::shuffle(&mut shuffled, seed);

        let mut sets: HintSets = [[0; 5]; 65];
        for (rank, grid) in shuffled.iter().enumerate() {
            for (pos, &val) in grid.iter().enumerate() {
                sets[pos * 4 + usize::from(val - 1)][rank / 64] |= 1 << (rank % 64);
            }
        }

        let mut offsets = [0; 257];
        let mut hints = Vec::new();
        for (rank, grid) in shuffled.iter().take(256).enumerate() {
            let grid_hints: [u8; 16] = std::array::from_fn(|pos| (pos as u8) * 4 + (grid[pos] - 1));
            for a in 0..13 {
                for b in a + 1..14 {
                    for c in b + 1..15 {
                        for d in c + 1..16 {
                            let group =
                                [grid_hints[a], grid_hints[b], grid_hints[c], grid_hints[d]];
                            if decode_hints(&sets, group).is_some() {
                                hints.push(group);
                            }
                        }
                    }
                }
            }
            offsets[rank + 1] = hints.len();
        }
        Self {
            sets,
            hints,
            offsets,
        }
    }
}

fn decode_hints(sets: &HintSets, hints: [u8; 4]) -> Option<u8> {
    let [a, b, c, d] = hints.map(|hint| &sets[usize::from(hint)]);
    let r0 = a[0] & b[0] & c[0] & d[0];
    let r1 = a[1] & b[1] & c[1] & d[1];
    let r2 = a[2] & b[2] & c[2] & d[2];
    let r3 = a[3] & b[3] & c[3] & d[3];
    let r4 = a[4] & b[4] & c[4] & d[4];
    if r4 != 0 {
        return None;
    }
    let mut found = None;
    for (word, bits) in [r0, r1, r2, r3].into_iter().enumerate() {
        if bits != 0 {
            if found.is_some() || !bits.is_power_of_two() {
                return None;
            }
            found = Some((word * 64 + bits.trailing_zeros() as usize) as u8);
        }
    }
    found
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn simple_lowercase(chars: impl Iterator<Item = char>) -> String {
    // Go lowercases one rune at a time, including U+0130, which maps to 'i'.
    chars
        .map(|ch| ch.to_lowercase().next().unwrap_or(ch))
        .collect()
}

fn reference_rune_literal(ch: char) -> String {
    let special = match ch {
        '\x07' => Some(r"'\a'"),
        '\x08' => Some(r"'\b'"),
        '\x0b' => Some(r"'\v'"),
        '\x0c' => Some(r"'\f'"),
        _ => None,
    };
    if let Some(literal) = special {
        return literal.to_owned();
    }
    let printed = format!("{ch:?}");
    if !printed.starts_with("'\\u{") {
        return printed;
    }
    let value = u32::from(ch);
    match value {
        0..=0x1f | 0x7f => format!("'\\x{value:02x}'"),
        0x20..=0xffff => format!("'\\u{value:04x}'"),
        _ => format!("'\\U{value:08x}'"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_match_pinned_go_puzzles_padding_and_hints() {
        // SHA-256 of the pinned Go EncodeTable in byte and puzzle order.
        let cases = [
            (
                "seed",
                "",
                "",
                false,
                false,
                0x6cf7d00f,
                "80108111821283138414851586168717",
                "6d475211383b05ef13ffea15ab52bb23df8e64e320eb6a5b634d6ba0d0196c94",
            ),
            (
                "seed",
                "prefer_ASCII",
                "ignored",
                false,
                true,
                0xfbd534e2,
                "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
                "c6c6e0abe8a65e3d86437d63b2993688d9b9a43ffcdd88286bd0af6d08505c87",
            ),
            (
                "真实密钥",
                "up_ascii_down_entropy",
                " XpX VV pVV ",
                false,
                true,
                0x60825c7f,
                "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
                "f2262bee7b0a3cd3e60a69256895ea693fbf331c7f8ddc9ad0177f308b231f7b",
            ),
            (
                "真实密钥",
                "up_ascii_down_entropy",
                " XpX VV pVV ",
                true,
                false,
                0x60825c7f,
                "2f373b3d3e3f676b6d6e6f73757677797a7b7c7d7e7f8f979b9d9e9fc7cbcdcecfd3d5d6d7d9dadbdcdddedf",
                "b470451033b25084f0e3cde92f5605df932b9bb08e6f8f0fa82c4f5954834007",
            ),
            (
                "another key",
                "up_entropy_down_ascii",
                "vxpvxvvp",
                false,
                false,
                0x062de606,
                "1f2f3b3d3e3f5767737576778f9b9d9e9fabadaeafb9babbbcbdbebfc7d3d5d6d7e3e5e6e7f1f2f3f4f5f6f7",
                "ba6222fdc25445c819211eb4ecf6a4c49552710b7aabd295f3a915dd96be65e2",
            ),
            (
                "another key",
                "up_entropy_down_ascii",
                "vxpvxvvp",
                true,
                true,
                0x062de606,
                "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
                "e03d5f8a8cb571f572a9bc742675f2457fc2f23fc88fc350a615d2dedab3412f",
            ),
        ];
        for (key, mode, pattern, down, ascii, fingerprint, padding, digest) in cases {
            let table = Table::new(key, mode, pattern).unwrap();
            let table = if down {
                table.opposite_direction()
            } else {
                table
            };
            let layout = table.layout();
            assert_eq!(table.hint(), fingerprint);
            assert_eq!(table.is_ascii(), ascii);
            assert_eq!(hex::encode(&layout.padding), padding);
            let mut hashed = Sha256::new();
            for byte in 0..=u8::MAX {
                for puzzle in table.puzzles(byte) {
                    let encoded = puzzle.map(|hint| layout.encode_hint(hint));
                    hashed.update(encoded);
                    let received = encoded.map(|value| layout.hint_index[usize::from(value)]);
                    assert_eq!(table.decode_hints(received), Some(byte));
                }
            }
            assert_eq!(
                hex::encode(hashed.finalize()),
                digest,
                "{key}, {mode}, {down}"
            );
        }
    }

    #[test]
    fn mode_and_custom_table_validation_follow_the_reference() {
        let cases = [
            ("", "prefer_entropy"),
            (" Prefer_Entropy ", "prefer_entropy"),
            ("ascii", "prefer_ascii"),
            (
                "up_prefer_ascii_down_prefer_entropy",
                "up_ascii_down_entropy",
            ),
            ("up_  entropy_down_PREFER_ASCII", "up_entropy_down_ascii"),
            ("up__down_", "prefer_entropy"),
            ("up_ASCİİ_down_entropy", "up_ascii_down_entropy"),
        ];
        for (source, canonical) in cases {
            assert_eq!(AsciiMode::parse(source).unwrap().canonical(), canonical);
        }
        assert_eq!(
            AsciiMode::parse("up_ascii_down_binary")
                .unwrap_err()
                .to_string(),
            "invalid ascii mode: up_ascii_down_binary",
        );
        for (pattern, error) in [
            ("xxppv", "custom table must have 8 symbols, got 5"),
            ("xxppvvvb", "invalid char 'b' in custom table"),
            (
                "xxxpvvvv",
                "custom table must contain exactly 2 x, 2 p, 4 v",
            ),
            ("xxppv\u{00a0}v", r"invalid char '\u00a0' in custom table"),
            ("xxppv\x07vv", r"invalid char '\a' in custom table"),
        ] {
            let result = Table::new("seed", "up_ascii_down_entropy", pattern);
            assert_eq!(result.err().unwrap().to_string(), error);
            assert!(Table::new("seed", "prefer_ascii", pattern).is_ok());
        }
        let symmetric = Table::new("seed", "prefer_ascii", "").unwrap();
        assert!(symmetric == symmetric.opposite_direction());
        let asymmetric = Table::new("seed", "up_ascii_down_entropy", "xpxvvpvv").unwrap();
        let opposite = asymmetric.opposite_direction();
        assert!(asymmetric != opposite);
        assert!(asymmetric == opposite.opposite_direction());
        assert_eq!(asymmetric.hint(), opposite.hint());
        let tables = Table::new_set(
            "seed",
            "up_ascii_down_entropy",
            &["xpxvvpvv".to_owned(), "vxpvxvvp".to_owned()],
        )
        .unwrap();
        assert_ne!(tables[0].hint(), tables[1].hint());
    }
}
