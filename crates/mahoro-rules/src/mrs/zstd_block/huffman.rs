//! Huffman literal encoder from klauspost/compress v1.17.9.
//! Copyright 2019+ Klaus Post. See LICENSE in this directory.

use super::bits::Bits;
use super::fse::{self, Table};

const MAX_CODE_BITS: usize = 11;
const FOUR_STREAMS: usize = 1024;

#[derive(Clone, Copy, Default)]
struct Code {
    value: u32,
    width: usize,
}

pub(super) enum Literals {
    Raw,
    Repeat,
    Compressed { bytes: Vec<u8>, treeless: bool },
}

#[derive(Default)]
pub(super) struct Huffman {
    previous: Option<Box<[Code; 256]>>,
}

impl Huffman {
    pub(super) fn clear(&mut self) {
        self.previous = None;
    }

    pub(super) fn compress(&mut self, input: &[u8]) -> Literals {
        if input.len() <= 16 {
            return Literals::Raw;
        }
        let mut counts = [0_u32; 256];
        for &byte in input {
            counts[usize::from(byte)] += 1;
        }
        let most = *counts.iter().max().expect("256 symbols") as usize;
        if most == input.len() {
            return Literals::Repeat;
        }
        if most == 1 || most < (input.len() >> 7) {
            return Literals::Raw;
        }
        let last = counts
            .iter()
            .rposition(|&count| count > 0)
            .expect("literals");
        let (codes, log) = make_codes(&counts, last, input.len());
        let wanted = input.len() - (input.len() >> 4);

        // The reference compares data sizes before writing either tree. It
        // retains the previous codes on ties and omits their tree from the block.
        if let Some(previous) = &self.previous
            && let Some(previous_size) = estimate_size(previous, &counts)
            && previous_size <= estimate_size(&codes, &counts).expect("new Huffman codes")
        {
            let mut bytes = Vec::new();
            write_streams(&mut bytes, input, previous);
            return if bytes.len() < wanted {
                Literals::Compressed {
                    bytes,
                    treeless: true,
                }
            } else {
                Literals::Raw
            };
        }

        let Some(mut bytes) = write_tree(&codes[..last], log) else {
            return Literals::Raw;
        };
        write_streams(&mut bytes, input, &codes);
        if bytes.len() >= wanted {
            Literals::Raw
        } else {
            self.previous = Some(Box::new(codes));
            Literals::Compressed {
                bytes,
                treeless: false,
            }
        }
    }
}

fn estimate_size(codes: &[Code; 256], counts: &[u32; 256]) -> Option<usize> {
    let mut bits = 0;
    for (code, &count) in codes.iter().zip(counts) {
        if count != 0 && code.width == 0 {
            return None;
        }
        bits += code.width * count as usize;
    }
    Some(bits.div_ceil(8))
}

fn write_streams(output: &mut Vec<u8>, input: &[u8], codes: &[Code; 256]) {
    if input.len() < FOUR_STREAMS {
        write_stream(output, input, codes);
        return;
    }

    let table_offset = output.len();
    output.extend_from_slice(&[0; 6]);
    let stream_size = input.len().div_ceil(4);
    for (i, stream) in input.chunks(stream_size).enumerate() {
        let start = output.len();
        write_stream(output, stream, codes);
        if i < 3 {
            let size = (output.len() - start) as u16;
            let offset = table_offset + 2 * i;
            output[offset..offset + 2].copy_from_slice(&size.to_le_bytes());
        }
    }
}

fn write_stream(output: &mut Vec<u8>, input: &[u8], codes: &[Code; 256]) {
    let mut bits = Bits::new(output);
    for &byte in input.iter().rev() {
        let code = codes[usize::from(byte)];
        bits.push(code.value, code.width as u32);
    }
    bits.finish_reverse();
}

fn write_tree(codes: &[Code], log: usize) -> Option<Vec<u8>> {
    let weights: Vec<u8> = codes
        .iter()
        .map(|code| {
            if code.width == 0 {
                0
            } else {
                (log + 1 - code.width) as u8
            }
        })
        .collect();
    if let Some(encoded) = compress_weights(&weights)
        && encoded.len() < weights.len().div_ceil(2)
    {
        let mut output = vec![encoded.len() as u8];
        output.extend_from_slice(&encoded);
        return Some(output);
    }
    if weights.len() > 128 {
        return None;
    }
    let mut output = vec![128 | (weights.len() - 1) as u8];
    for pair in weights.chunks(2) {
        output.push((pair[0] << 4) | pair.get(1).copied().unwrap_or(0));
    }
    Some(output)
}

fn compress_weights(weights: &[u8]) -> Option<Vec<u8>> {
    if weights.len() <= 2 {
        return None;
    }
    let mut counts = [0; MAX_CODE_BITS + 1];
    for &weight in weights {
        counts[weight as usize] += 1;
    }
    let most = *counts.iter().max().expect("weight symbols");
    if most == weights.len() as u32 || most <= 1 || most < (weights.len() as u32 >> 7) {
        return None;
    }
    let last = counts
        .iter()
        .rposition(|&count| count > 0)
        .expect("weights");
    let counts = &counts[..=last];
    let (norm, log) = fse::normalize_weights(counts, weights.len() as u32);
    let table = Table::new(&norm, log);
    let mut output = Vec::new();
    fse::write_distribution(&mut output, &norm, log);
    let mut bits = Bits::new(&mut output);
    let mut states = [0; 2];
    let remaining = weights.len() - 2;
    states[remaining % 2] = table.initial(weights[remaining] as usize);
    states[(remaining + 1) % 2] = table.initial(weights[remaining + 1] as usize);
    for (i, &weight) in weights[..remaining].iter().enumerate().rev() {
        table.encode(&mut bits, &mut states[i % 2], weight as usize);
    }
    bits.push(states[1], log);
    bits.push(states[0], log);
    bits.finish_reverse();
    (output.len() < weights.len()).then_some(output)
}

#[derive(Clone, Copy)]
struct Node {
    count: u32,
    parent: usize,
    width: usize,
    symbol: usize,
}

fn make_codes(counts: &[u32; 256], last: usize, size: usize) -> ([Code; 256], usize) {
    let mut nodes: Vec<_> = counts
        .iter()
        .enumerate()
        .filter(|(_, count)| **count != 0)
        .map(|(symbol, &count)| Node {
            count,
            parent: 0,
            width: 0,
            symbol,
        })
        .collect();
    // The reference bucket sort preserves symbol order within equal counts.
    nodes.sort_by_key(|node| (std::cmp::Reverse(node.count), node.symbol));
    let leaves = nodes.len();
    let mut last_leaf = Some(leaves - 1);
    let mut first_parent = leaves;
    for _ in 1..leaves {
        let left = pop_node(&nodes, &mut last_leaf, &mut first_parent);
        let right = pop_node(&nodes, &mut last_leaf, &mut first_parent);
        let parent = nodes.len();
        let count = nodes[left].count + nodes[right].count;
        nodes[left].parent = parent;
        nodes[right].parent = parent;
        nodes.push(Node {
            count,
            parent: 0,
            width: 0,
            symbol: 0,
        });
    }
    for index in (0..(nodes.len() - 1)).rev() {
        nodes[index].width = nodes[nodes[index].parent].width + 1;
    }
    nodes.truncate(leaves);

    let min_bits = (size.ilog2() + 1).min(last.ilog2() + 2);
    let max_bits = (size - 1).ilog2() - 1;
    let limit = (max_bits.max(min_bits) as usize).clamp(5, MAX_CODE_BITS);
    let log = limit_depth(&mut nodes, limit);
    let mut num_by_width = [0; MAX_CODE_BITS + 1];
    for node in &nodes {
        num_by_width[node.width] += 1;
    }
    let mut values = [0; MAX_CODE_BITS + 1];
    let mut next = 0;
    for width in (1..=log).rev() {
        values[width] = next;
        next = (next + num_by_width[width]) >> 1;
    }
    let mut codes = [Code::default(); 256];
    for node in nodes {
        codes[node.symbol].width = node.width;
    }
    for code in &mut codes {
        if code.width != 0 {
            code.value = values[code.width];
            values[code.width] += 1;
        }
    }
    (codes, log)
}

fn pop_node(nodes: &[Node], last_leaf: &mut Option<usize>, first_parent: &mut usize) -> usize {
    let parent_count = nodes.get(*first_parent).map_or(u32::MAX, |node| node.count);
    if let Some(leaf) = *last_leaf
        && nodes[leaf].count < parent_count
    {
        *last_leaf = leaf.checked_sub(1);
        return leaf;
    }
    let index = *first_parent;
    *first_parent += 1;
    index
}

fn limit_depth(leaves: &mut [Node], limit: usize) -> usize {
    let largest = leaves.last().expect("Huffman leaves").width;
    if largest <= limit {
        return largest;
    }

    // Clamping long codes consumes excess Kraft weight. Recover it by
    // lengthening shorter codes with the reference's frequency-based rank choice.
    let unit = 1 << (largest - limit);
    let mut cost = 0_i32;
    for leaf in leaves
        .iter_mut()
        .rev()
        .take_while(|node| node.width > limit)
    {
        cost += unit - (1 << (largest - leaf.width));
        leaf.width = limit;
    }
    cost >>= largest - limit;

    let mut rank_end = [None; MAX_CODE_BITS + 2];
    for (index, leaf) in leaves.iter().enumerate().rev() {
        if leaf.width < limit {
            rank_end[limit - leaf.width].get_or_insert(index);
        }
    }
    while cost > 0 {
        let mut rank = cost.ilog2() as usize + 1;
        while rank > 1 {
            if let Some(high) = rank_end[rank]
                && rank_end[rank - 1].is_none_or(|low| leaves[high].count <= 2 * leaves[low].count)
            {
                break;
            }
            rank -= 1;
        }
        while rank_end[rank].is_none() {
            rank += 1;
        }
        cost -= 1 << (rank - 1);
        let index = rank_end[rank].expect("populated Huffman rank");
        rank_end[rank - 1].get_or_insert(index);
        leaves[index].width += 1;
        rank_end[rank] = index
            .checked_sub(1)
            .filter(|&i| leaves[i].width == limit - rank);
    }

    while cost < 0 {
        let index = rank_end[1].map_or_else(
            || {
                leaves
                    .iter()
                    .position(|node| node.width == limit)
                    .expect("long codes")
            },
            |i| i + 1,
        );
        leaves[index].width -= 1;
        rank_end[1] = Some(index);
        cost += 1;
    }
    limit
}
