//! Optional protobuf fields from Mieru v3.41.0 pkg/appctl/proto/base.proto.
//! Match the Go decoder's merging of repeated submessages and skipping of
//! unknown fields, including known field numbers sent with another wire type.

use base64::engine::general_purpose::{GeneralPurpose, PAD};
use base64::{Engine, alphabet};
use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};

const INVALID_WIRE: &str =
    "proto.Unmarshal() failed: proto:\u{a0}cannot parse invalid wire-format data";

#[derive(Default)]
pub(super) struct Fields {
    pub seed: Option<i32>,
    pub unlock_all: bool,
    pub fragment: Option<bool>,
    pub sleep_ms: Option<i32>,
    pub fragment_target: Option<i32>,
    pub fragment_min_len: Option<i32>,
    pub fragment_max_len: Option<i32>,
    pub fragment_max_fragments: Option<i32>,
    pub nonce: Option<i32>,
    pub apply_all: Option<bool>,
    pub min_nonce: Option<i32>,
    pub max_nonce: Option<i32>,
    pub prefixes: Vec<String>,
    pub middle: Option<i32>,
    pub end: Option<i32>,
    pub mode: Option<i32>,
    pub rotation: Option<i32>,
}

impl Fields {
    pub fn parse(input: &str) -> Result<Self, String> {
        let data = GeneralPurpose::new(
            &alphabet::STANDARD,
            PAD.with_decode_allow_trailing_bits(true),
        )
        .decode(input.replace(['\r', '\n'], ""))
        .map_err(|_| {
            format!(
                "decode base64 string failed: illegal base64 data at input byte {}",
                invalid_offset(input)
            )
        })?;
        let mut fields = Self::default();
        fields.merge(0, &data)?;
        Ok(fields)
    }

    fn merge(&mut self, parent: u32, mut input: &[u8]) -> Result<(), &'static str> {
        while !input.is_empty() {
            let (field, wire) = decode_key(&mut input).map_err(|_| INVALID_WIRE)?;
            match wire {
                WireType::Varint => {
                    let value = decode_varint(&mut input).map_err(|_| INVALID_WIRE)?;
                    let number = Some(value as i32);
                    match (parent, field) {
                        (0, 1) => self.seed = number,
                        (0, 2) => self.unlock_all = value != 0,
                        (3, 1) => self.fragment = Some(value != 0),
                        (3, 2) => self.sleep_ms = number,
                        (3, 3) => self.fragment_target = number,
                        (3, 4) => self.fragment_min_len = number,
                        (3, 5) => self.fragment_max_len = number,
                        (3, 6) => self.fragment_max_fragments = number,
                        (4, 1) => self.nonce = number,
                        (4, 2) => self.apply_all = Some(value != 0),
                        (4, 3) => self.min_nonce = number,
                        (4, 4) => self.max_nonce = number,
                        (5, 1) => self.middle = number,
                        (5, 2) => self.end = number,
                        (6, 1) => self.mode = number,
                        (6, 2) => self.rotation = number,
                        _ => {}
                    }
                }
                WireType::LengthDelimited => {
                    let size =
                        prost::decode_length_delimiter(&mut input).map_err(|_| INVALID_WIRE)?;
                    let (data, rest) = input.split_at_checked(size).ok_or(INVALID_WIRE)?;
                    input = rest;
                    match (parent, field) {
                        (0, 3..=6) => self.merge(field, data)?,
                        (4, 5) => self.prefixes.push(std::str::from_utf8(data)
                            .map_err(|_| "proto.Unmarshal() failed: string field contains invalid UTF-8")?.to_owned()),
                        _ => {}
                    }
                }
                _ => skip_field(wire, field, &mut input, DecodeContext::default())
                    .map_err(|_| INVALID_WIRE)?,
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<Vec<Vec<u8>>, String> {
        check_range("TCPFragment maxSleepMs", self.sleep_ms, 100)?;
        if let Some(target) = self.fragment_target
            && !(0..=1).contains(&target)
        {
            return Err(format!("TCPFragment target {target} is invalid"));
        }
        check_range("TCPFragment minLen", self.fragment_min_len, 1024)?;
        check_range("TCPFragment maxLen", self.fragment_max_len, 1024)?;
        if let (Some(min), Some(max)) = (self.fragment_min_len, self.fragment_max_len)
            && min > 0
            && max > 0
            && min > max
        {
            return Err(format!(
                "TCPFragment minLen {min} is greater than maxLen {max}"
            ));
        }
        if let Some(max_fragments) = self.fragment_max_fragments {
            if max_fragments < 0 {
                return Err(format!(
                    "TCPFragment maxFragments {max_fragments} is negative"
                ));
            }
            if max_fragments == 1 {
                return Err(format!(
                    "TCPFragment maxFragments {max_fragments} must be 0 or at least 2"
                ));
            }
            if max_fragments > 16 {
                return Err(format!(
                    "TCPFragment maxFragments {max_fragments} exceeds maximum value 16"
                ));
            }
        }
        check_range("NoncePattern minLen", self.min_nonce, 12)?;
        check_range("NoncePattern maxLen", self.max_nonce, 12)?;
        if let (Some(min), Some(max)) = (self.min_nonce, self.max_nonce)
            && min > max
        {
            return Err(format!(
                "NoncePattern minLen {min} is greater than maxLen {max}"
            ));
        }
        let prefixes = self.prefixes.iter().enumerate().map(|(i, value)| {
            let bytes = decode_hex(value).map_err(|reason| format!("NoncePattern customHexStrings[{i}] {value:?} is not a valid hex string: encoding/hex: {reason}"))?;
            if bytes.len() > 12 {
                return Err(format!("NoncePattern customHexStrings[{i}] decoded length {} exceeds maximum 12 bytes", bytes.len()));
            }
            Ok(bytes)
        }).collect::<Result<_,_>>()?;
        check_range("PaddingPattern maxMiddlePaddingLen", self.middle, 255)?;
        check_range("PaddingPattern maxEndPaddingLen", self.end, 255)?;
        if let Some(mode) = self.mode
            && !(0..=4).contains(&mode)
        {
            return Err(format!("LowEntropyPattern mode {mode} is invalid"));
        }
        if let Some(rotation) = self.rotation
            && !((0..=15).contains(&rotation)
                || ((16..=240).contains(&rotation) && rotation % 16 == 0))
        {
            return Err(format!(
                "LowEntropyPattern maskRotation {rotation} is invalid"
            ));
        }
        Ok(prefixes)
    }
}

fn check_range(name: &str, value: Option<i32>, maximum: i32) -> Result<(), String> {
    if let Some(n) = value {
        if n < 0 {
            return Err(format!("{name} {n} is negative"));
        }
        if n > maximum {
            return Err(format!("{name} {n} exceeds maximum value {maximum}"));
        }
    }
    Ok(())
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    let mut data = Vec::with_capacity(value.len() / 2);
    let mut bytes = value.bytes().map(|b| {
        let c = char::from(b);
        c.to_digit(16).map(|n| n as u8).ok_or_else(|| {
            if c.is_control() {
                format!("invalid byte: U+{b:04X}")
            } else {
                format!("invalid byte: U+{b:04X} '{c}'")
            }
        })
    });
    while let Some(high) = bytes.next() {
        let high = high?;
        let low = bytes.next().ok_or("odd length hex string")??;
        data.push((high << 4) | low);
    }
    Ok(data)
}

fn invalid_offset(input: &str) -> usize {
    let mut digits = 0;
    let mut bytes = input
        .bytes()
        .enumerate()
        .filter(|&(_, b)| !matches!(b, b'\r' | b'\n'));
    while let Some((offset, byte)) = bytes.next() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' => digits = (digits + 1) % 4,
            b'=' if digits >= 2 => {
                if digits == 2 {
                    match bytes.next() {
                        Some((_, b'=')) => {}
                        Some((index, _)) => return index - 1,
                        None => return input.len(),
                    }
                }
                return bytes.next().map_or(input.len(), |(index, _)| index);
            }
            _ => return offset,
        }
    }
    input.len() - digits
}
