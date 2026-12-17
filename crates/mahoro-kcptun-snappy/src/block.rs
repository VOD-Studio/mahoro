// The match selection and copy grouping follow golang/snappy v1.0.0.
// Copyright 2011 and 2016 The Snappy-Go Authors. See LICENSE.

use std::mem;

use crate::{BLOCK_SIZE, DecodeError};

pub(super) fn compress(input: &[u8], output: &mut Vec<u8>, positions: &mut Vec<u16>) {
    output.clear();
    write_varint(input.len(), output);
    if input.len() < 17 {
        write_literal(input, output);
        return;
    }

    let table_size = input.len().next_power_of_two().clamp(256, 16_384);
    positions.clear();
    positions.resize(table_size, 0);
    let shift = 32 - table_size.ilog2();
    let limit = input.len() - 15;
    let mut literal_start = 0;
    let mut position = 1;

    'scan: loop {
        // Increase the scan stride during literal runs, then reset after a match.
        let mut skip = 32;
        let mut candidate = loop {
            let step = skip >> 5;
            if position + step > limit {
                break 'scan;
            }
            let word = word_at(input, position);
            let earlier = record_position(positions, shift, word, position);
            if word == word_at(input, earlier) {
                break earlier;
            }
            position += step;
            skip += step;
        };

        write_literal(&input[literal_start..position], output);
        loop {
            let offset = position - candidate;
            let start = position;
            position += 4;
            while position < input.len() && input[position] == input[position - offset] {
                position += 1;
            }
            write_copy(offset, position - start, output);
            literal_start = position;
            if position >= limit {
                break 'scan;
            }

            record_position(positions, shift, word_at(input, position - 1), position - 1);
            let word = word_at(input, position);
            candidate = record_position(positions, shift, word, position);
            if word != word_at(input, candidate) {
                position += 1;
                break;
            }
        }
    }
    write_literal(&input[literal_start..], output);
}

fn record_position(positions: &mut [u16], shift: u32, word: u32, position: usize) -> usize {
    let hash = word.wrapping_mul(0x1e35_a7bd) >> shift;
    usize::from(mem::replace(&mut positions[hash as usize], position as u16))
}

fn word_at(input: &[u8], position: usize) -> u32 {
    u32::from_le_bytes(*input[position..].first_chunk().unwrap())
}

fn write_varint(mut value: usize, output: &mut Vec<u8>) {
    while value >= 128 {
        output.push(value as u8 | 0x80);
        value >>= 7;
    }
    output.push(value as u8);
}

fn write_literal(bytes: &[u8], output: &mut Vec<u8>) {
    let Some(length) = bytes.len().checked_sub(1) else {
        return;
    };
    let length = length as u16;
    match length {
        0..=59 => output.push((length as u8) << 2),
        60..=255 => output.extend_from_slice(&[60 << 2, length as u8]),
        _ => {
            output.push(61 << 2);
            output.extend_from_slice(&length.to_le_bytes());
        }
    }
    output.extend_from_slice(bytes);
}

fn write_copy(offset: usize, mut length: usize, output: &mut Vec<u8>) {
    let offset = offset as u16;
    let [low, high] = offset.to_le_bytes();
    while length >= 68 {
        output.extend_from_slice(&[(63 << 2) | 2, low, high]);
        length -= 64;
    }
    // Leave at least four bytes for the final copy, which may fit the shorter tag.
    if length > 64 {
        output.extend_from_slice(&[(59 << 2) | 2, low, high]);
        length -= 60;
    }
    if length < 12 && offset < 2048 {
        output.extend_from_slice(&[(high << 5) | (((length - 4) as u8) << 2) | 1, low]);
    } else {
        output.extend_from_slice(&[(((length - 1) as u8) << 2) | 2, low, high]);
    }
}

pub(super) fn decompress(input: &[u8], output: &mut Vec<u8>) -> Result<(), DecodeError> {
    let (expected, mut rest) = decoded_size(input).ok_or(DecodeError::Corrupt)?;
    output.clear();
    output.reserve(expected);
    while let Some((&tag, body)) = rest.split_first() {
        rest = body;
        let remaining = expected - output.len();
        let parameter = usize::from(tag >> 2);
        if tag & 3 == 0 {
            let length = if parameter < 60 {
                parameter + 1
            } else {
                let length = read_le(&mut rest, parameter - 59)?;
                length.checked_add(1).ok_or(DecodeError::Corrupt)?
            };
            let (literal, rest_after) =
                rest.split_at_checked(length).ok_or(DecodeError::Corrupt)?;
            if length > remaining {
                return Err(DecodeError::Corrupt);
            }
            output.extend_from_slice(literal);
            rest = rest_after;
            continue;
        }

        let (length, offset) = match tag & 3 {
            1 => (
                4 + (parameter & 7),
                ((parameter & 0x38) << 5) | read_le(&mut rest, 1)?,
            ),
            2 => (1 + parameter, read_le(&mut rest, 2)?),
            _ => (1 + parameter, read_le(&mut rest, 4)?),
        };
        if offset == 0 || offset > output.len() || length > remaining {
            return Err(DecodeError::Corrupt);
        }
        let from = output.len() - offset;
        let target = output.len() + length;
        while output.len() < target {
            let available = output.len() - from;
            let needed = target - output.len();
            output.extend_from_within(from..from + available.min(needed));
        }
    }
    if output.len() == expected {
        Ok(())
    } else {
        Err(DecodeError::Corrupt)
    }
}

fn decoded_size(input: &[u8]) -> Option<(usize, &[u8])> {
    let mut value = 0u64;
    for (index, &byte) in input.iter().take(10).enumerate() {
        if index == 9 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte < 128 {
            return (value <= BLOCK_SIZE as u64).then(|| (value as usize, &input[index + 1..]));
        }
    }
    None
}

fn read_le(input: &mut &[u8], width: usize) -> Result<usize, DecodeError> {
    let (prefix, rest) = input.split_at_checked(width).ok_or(DecodeError::Corrupt)?;
    let mut bytes = [0; 4];
    bytes[..width].copy_from_slice(prefix);
    *input = rest;
    usize::try_from(u32::from_le_bytes(bytes)).map_err(|_| DecodeError::Corrupt)
}
