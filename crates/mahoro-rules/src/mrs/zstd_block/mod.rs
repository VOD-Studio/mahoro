//! Single Zstandard block encoding with the reference's default compression settings.
//! Ported from klauspost/compress v1.17.9. See LICENSE in this directory.

mod bits;
mod fse;
mod huffman;
mod matches;
mod sequences;

use huffman::Literals;

fn header(output: &mut Vec<u8>, last: bool, block_type: u32, size: usize) {
    let value = ((size as u32) << 3) | (block_type << 1) | u32::from(last);
    output.extend_from_slice(&value.to_le_bytes()[..3]);
}

pub(super) fn write(output: &mut Vec<u8>, input: &[u8]) {
    let (literals, sequences) = matches::find(input);
    if let [sequence] = &sequences[..]
        && literals.len() <= 1
        && sequence.literal_len as usize == literals.len()
        && sequence.offset_code == 4
    {
        header(output, true, 1, input.len());
        output.push(input[0]);
        return;
    }
    if !sequences.is_empty() && input.len() - literals.len() >= 16 + (input.len() >> 6) {
        let start = output.len();
        output.extend_from_slice(&[0; 3]);
        write_literals(output, &literals);
        sequences::write(output, &sequences);
        let size = output.len() - start - 3;
        if size < input.len() {
            let value = ((size as u32) << 3) | 5;
            output[start..start + 3].copy_from_slice(&value.to_le_bytes()[..3]);
            return;
        }
        output.truncate(start);
    }

    header(output, true, 0, input.len());
    output.extend_from_slice(input);
}

fn write_literals(output: &mut Vec<u8>, literals: &[u8]) {
    let len = literals.len() as u64;
    let (value, width) = if len < 16 {
        (len << 3, 1)
    } else if len < 2048 {
        ((len << 4) | 4, 2)
    } else {
        ((len << 4) | 12, 3)
    };

    let encoding = huffman::compress(literals);
    if let Literals::Compressed(ref bytes) = encoding {
        let packed_size = bytes.len() as u64;
        let (packed_header, packed_width) = if len < 1024 {
            ((packed_size << 14) | (len << 4) | 2, 3)
        } else if len < 16384 {
            ((packed_size << 18) | (len << 4) | 10, 4)
        } else {
            ((packed_size << 22) | (len << 4) | 14, 5)
        };
        if bytes.len() + packed_width < literals.len() + width {
            output.extend_from_slice(&packed_header.to_le_bytes()[..packed_width]);
            output.extend_from_slice(bytes);
            return;
        }
    }
    let repeated = matches!(encoding, Literals::Repeat);
    output.extend_from_slice(&(value | u64::from(repeated)).to_le_bytes()[..width]);
    output.extend_from_slice(if repeated { &literals[..1] } else { literals });
}
