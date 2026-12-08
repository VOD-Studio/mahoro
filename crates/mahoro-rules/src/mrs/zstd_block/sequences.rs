//! Zstandard sequence headers and reverse bitstream in reference order.
//! Ported from klauspost/compress v1.17.9. Copyright 2019+ Klaus Post.
//! See LICENSE in this directory.

use std::borrow::Cow;

use super::bits::Bits;
use super::fse::{self, Table};
use super::matches::Sequence;

const LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
const ML_BASE: [u32; 53] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31, 32, 34, 36, 38, 40, 44, 48, 56, 64, 80, 96, 128, 256, 512, 1024, 2048,
    4096, 8192, 16384, 32768, 65536,
];
const LL_BITS: [u32; LL_BASE.len()] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
const ML_BITS: [u32; ML_BASE.len()] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

const LL_NORM: [i16; LL_BASE.len()] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
const OF_NORM: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];
const ML_NORM: [i16; ML_BASE.len()] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];

struct Codes {
    lit: usize,
    offset: usize,
    length: usize,
}

impl Codes {
    fn new(seq: &Sequence) -> Self {
        Self {
            lit: LL_BASE.partition_point(|&base| base <= seq.literal_len) - 1,
            offset: seq.offset_code.ilog2() as usize,
            length: ML_BASE.partition_point(|&base| base <= seq.match_base) - 1,
        }
    }

    fn write_extra_bits(&self, bits: &mut Bits<'_>, seq: &Sequence) {
        bits.push(seq.literal_len, LL_BITS[self.lit]);
        bits.push(seq.match_base, ML_BITS[self.length]);
        bits.push(seq.offset_code, self.offset as u32);
    }
}

struct Coder<'a> {
    mode: u8,
    table: Cow<'a, Table>,
    header: Vec<u8>,
}

impl<'a> Coder<'a> {
    fn new(
        counts: &[u32],
        total: u32,
        predefined: &[i16],
        predefined_log: u32,
        previous: Option<&'a Table>,
    ) -> Self {
        let last = counts
            .iter()
            .rposition(|&count| count > 0)
            .expect("sequences");
        if counts[last] == total {
            return Self {
                mode: 1,
                table: Cow::Owned(Table::run_length()),
                header: vec![last as u8],
            };
        }
        let counts = &counts[..=last];
        let (norm, log) = fse::normalize(counts, total);
        let table = Table::new(&norm, log);
        let default_table = Table::new(predefined, predefined_log);
        let header_size = (((counts.len() as u32 * log) >> 3) + 3) * 8;
        let cost = table.cost(counts) + header_size;
        let cost_with_penalty = cost + ((cost + 2 * 8 * 16) >> 4);
        let default_cost = default_table.cost(counts);
        let previous_cost = previous.map_or(u32::MAX, |table| table.cost(counts));
        if default_cost <= previous_cost && default_cost <= cost_with_penalty {
            return Self {
                mode: 0,
                table: Cow::Owned(default_table),
                header: Vec::new(),
            };
        }
        if let Some(previous) = previous
            && previous_cost <= cost_with_penalty
        {
            return Self {
                mode: 3,
                table: Cow::Borrowed(previous),
                header: Vec::new(),
            };
        }
        let mut header = Vec::new();
        fse::write_distribution(&mut header, &norm, log);
        Self {
            mode: 2,
            table: Cow::Owned(table),
            header,
        }
    }

    fn table_update(self) -> TableUpdate {
        match self.mode {
            2 => TableUpdate::Remember(self.table.into_owned()),
            3 => TableUpdate::Keep,
            _ => TableUpdate::Forget,
        }
    }
}

pub(super) enum TableUpdate {
    Remember(Table),
    Keep,
    Forget,
}

pub(super) type Tables = [Option<Table>; 3];

pub(super) fn write(
    output: &mut Vec<u8>,
    sequences: &[Sequence],
    previous: &Tables,
) -> [TableUpdate; 3] {
    let count = sequences.len();
    match count {
        0..128 => output.push(count as u8),
        128..0x7f00 => output.extend_from_slice(&[128 + (count >> 8) as u8, count as u8]),
        _ => {
            output.push(255);
            output.extend_from_slice(&((count - 0x7f00) as u16).to_le_bytes());
        }
    }

    let mut lit_counts = [0; LL_NORM.len()];
    let mut offset_counts = [0; OF_NORM.len()];
    let mut length_counts = [0; ML_NORM.len()];
    let codes: Vec<_> = sequences.iter().map(Codes::new).collect();
    for code in &codes {
        lit_counts[code.lit] += 1;
        offset_counts[code.offset] += 1;
        length_counts[code.length] += 1;
    }
    let lit = Coder::new(&lit_counts, count as u32, &LL_NORM, 6, previous[0].as_ref());
    let offset = Coder::new(
        &offset_counts,
        count as u32,
        &OF_NORM,
        5,
        previous[1].as_ref(),
    );
    let length = Coder::new(
        &length_counts,
        count as u32,
        &ML_NORM,
        6,
        previous[2].as_ref(),
    );
    output.push((lit.mode << 6) | (offset.mode << 4) | (length.mode << 2));
    output.extend_from_slice(&lit.header);
    output.extend_from_slice(&offset.header);
    output.extend_from_slice(&length.header);

    let mut bits = Bits::new(output);
    let mut entries = codes.iter().zip(sequences).rev();
    let (last, sequence) = entries.next().expect("sequences");
    let mut lit_state = lit.table.initial(last.lit);
    let mut offset_state = offset.table.initial(last.offset);
    let mut length_state = length.table.initial(last.length);
    last.write_extra_bits(&mut bits, sequence);
    for (code, sequence) in entries {
        offset
            .table
            .encode(&mut bits, &mut offset_state, code.offset);
        length
            .table
            .encode(&mut bits, &mut length_state, code.length);
        lit.table.encode(&mut bits, &mut lit_state, code.lit);
        code.write_extra_bits(&mut bits, sequence);
    }
    bits.push(length_state, length.table.log);
    bits.push(offset_state, offset.table.log);
    bits.push(lit_state, lit.table.log);
    bits.finish_reverse();
    [
        lit.table_update(),
        offset.table_update(),
        length.table_update(),
    ]
}

pub(super) fn update(previous: &mut Tables, updates: [TableUpdate; 3]) {
    for (current, update) in previous.iter_mut().zip(updates) {
        match update {
            TableUpdate::Remember(table) => *current = Some(table),
            TableUpdate::Keep => {}
            TableUpdate::Forget => *current = None,
        }
    }
}
