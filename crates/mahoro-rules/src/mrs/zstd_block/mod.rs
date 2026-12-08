//! Zstandard block encoding with the reference's default compression settings.
//! Ported from klauspost/compress v1.17.9. See LICENSE in this directory.

mod bits;
mod fse;
mod huffman;
mod matches;
mod sequences;

use huffman::{Huffman, Literals};
use matches::Matcher;

pub(super) const WINDOW_LOG: u32 = 23;
const WINDOW: usize = 1 << WINDOW_LOG;

fn header(last: bool, block_type: u32, size: usize) -> [u8; 3] {
    let value = (((size as u32) << 3) | (block_type << 1) | u32::from(last)).to_le_bytes();
    [value[0], value[1], value[2]]
}

pub(super) fn write_single(output: &mut Vec<u8>, input: &[u8]) {
    BlockEncoder::default().write(output, input, 0, 0, false, true);
}

#[derive(Default)]
pub(super) struct Stream {
    blocks: BlockEncoder,
    history: Vec<u8>,
    origin: u64,
}

impl Stream {
    pub(super) fn write(&mut self, output: &mut Vec<u8>, input: &[u8], last: bool) {
        if self.history.len() + input.len() > 2 * WINDOW {
            let expired = self.history.len() - WINDOW;
            self.history.copy_within(expired.., 0);
            self.history.truncate(WINDOW);
            self.origin += expired as u64;
        }
        let start = self.history.len();
        self.history.extend_from_slice(input);
        self.blocks
            .write(output, &self.history, self.origin, start, true, last);
    }
}

#[derive(Default)]
struct BlockEncoder {
    matcher: Matcher,
    huffman: Huffman,
    tables: sequences::Tables,
}

impl BlockEncoder {
    fn write(
        &mut self,
        output: &mut Vec<u8>,
        history: &[u8],
        origin: u64,
        start: usize,
        streaming: bool,
        last: bool,
    ) {
        let input = &history[start..];
        let (literals, sequences) = self.matcher.find(history, origin, start, streaming);
        if let [sequence] = &sequences[..]
            && literals.len() <= 1
            && sequence.literal_len as usize == literals.len()
            && sequence.offset_code == 4
        {
            output.extend_from_slice(&header(last, 1, input.len()));
            output.push(input[0]);
            return;
        }
        if !sequences.is_empty() && input.len() - literals.len() >= 16 + (input.len() >> 6) {
            let start = output.len();
            output.extend_from_slice(&[0; 3]);
            self.write_literals(output, &literals);
            let tables = sequences::write(output, &sequences, &self.tables);
            let size = output.len() - start - 3;
            if size < input.len() {
                output[start..start + 3].copy_from_slice(&header(last, 2, size));
                sequences::update(&mut self.tables, tables);
                return;
            }
            output.truncate(start);
            self.huffman.clear();
        }

        output.extend_from_slice(&header(last, 0, input.len()));
        output.extend_from_slice(input);
    }

    fn write_literals(&mut self, output: &mut Vec<u8>, literals: &[u8]) {
        let len = literals.len() as u64;
        let (value, width) = if len < 16 {
            (len << 3, 1)
        } else if len < 2048 {
            ((len << 4) | 4, 2)
        } else {
            ((len << 4) | 12, 3)
        };

        let encoding = self.huffman.compress(literals);
        if let Literals::Compressed {
            ref bytes,
            treeless,
        } = encoding
        {
            let packed_size = bytes.len() as u64;
            let (sizes, packed_width) = if len < 1024 {
                ((packed_size << 14) | (len << 4), 3)
            } else if len < 16384 {
                ((packed_size << 18) | (len << 4) | 8, 4)
            } else {
                ((packed_size << 22) | (len << 4) | 12, 5)
            };
            if bytes.len() + packed_width < literals.len() + width {
                let packed_header = sizes | (2 + u64::from(treeless));
                output.extend_from_slice(&packed_header.to_le_bytes()[..packed_width]);
                output.extend_from_slice(bytes);
                return;
            }
        }
        let repeated = matches!(encoding, Literals::Repeat);
        output.extend_from_slice(&(value | u64::from(repeated)).to_le_bytes()[..width]);
        output.extend_from_slice(if repeated { &literals[..1] } else { literals });
    }
}
