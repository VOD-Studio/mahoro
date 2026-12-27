//! Weak option decoding with the pinned Go field paths and conversion errors.
//! Each caller chooses whether to normalize proxy and inbound key aliases.

use super::{DynValue, GoIntError, StructureDecoder, parse_go_int};
use crate::diagnostic;

pub fn decode_text(fields: &StructureDecoder<'_>, key: &str, path: &str) -> Result<String, String> {
    decode_text_or(fields, key, path, "")
}

pub fn decode_text_or(
    fields: &StructureDecoder<'_>,
    key: &str,
    path: &str,
    default: &str,
) -> Result<String, String> {
    fields
        .get_string_opt(key)
        .map(|value| value.unwrap_or_else(|| default.to_owned()))
        .map_err(|_| type_mismatch(path, "string", fields.get(key)))
}

pub fn collect_error<T: Default>(errors: &mut Vec<String>, result: Result<T, String>) -> T {
    result.unwrap_or_else(|error| {
        errors.push(error);
        T::default()
    })
}

fn type_mismatch(key: &str, expected: &str, actual: Option<&DynValue>) -> String {
    format!(
        "'{key}' expected type '{expected}', got unconvertible type '{}'",
        go_kind(actual),
    )
}

pub fn decode_flag(
    fields: &StructureDecoder<'_>,
    key: &str,
    default: bool,
) -> Result<bool, String> {
    fields
        .get_bool_opt(key)
        .map(|enabled| enabled.unwrap_or(default))
        .map_err(|_| type_mismatch(key, "bool", fields.get(key)))
}

pub fn go_kind(actual: Option<&DynValue>) -> &'static str {
    match actual {
        None | Some(DynValue::Null) => "nil",
        Some(DynValue::Bool(_)) => "bool",
        Some(DynValue::Int(_)) => "int",
        Some(DynValue::Uint(_)) => "uint64",
        Some(DynValue::Float(_)) => "float64",
        Some(DynValue::String(_) | DynValue::ByteString(_)) => "string",
        Some(DynValue::Seq(_)) => "[]interface {}",
        Some(DynValue::Map(_)) => "map[string]interface {}",
    }
}

pub fn decode_string_list(
    fields: &StructureDecoder<'_>,
    key: &str,
) -> Result<Option<Vec<String>>, String> {
    let entries = match fields.get(key) {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Seq(entries)) => entries,
        _ => return Err(format!("'{key}' is not a slice")),
    };
    if let Some((index, item)) = entries.iter().enumerate().find(|(_, item)| {
        matches!(
            item,
            DynValue::Bool(_) | DynValue::Map(_) | DynValue::Seq(_)
        )
    }) {
        return Err(type_mismatch(
            &format!("{key}[{index}]"),
            "string",
            Some(item),
        ));
    }
    fields
        .get_string_slice_opt(key)
        .map_err(|error| error.to_string())
}

pub fn decode_int(fields: &StructureDecoder<'_>, key: &str) -> Result<i64, String> {
    decode_int_or(fields, key, 0)
}

pub fn decode_int_or(
    fields: &StructureDecoder<'_>,
    key: &str,
    default: i64,
) -> Result<i64, String> {
    let value = fields.get(key);
    if let Some(DynValue::String(text)) = value {
        return parse_go_int(text)
            .and_then(|mark| isize::try_from(mark).map_err(|_| GoIntError::Range))
            .map(|mark| mark as i64)
            .map_err(|reason| {
                format!(
                    "cannot parse '{key}' as int: strconv.ParseInt: parsing {}: {reason}",
                    diagnostic::quote(text),
                )
            });
    }
    fields
        .get_i64_opt(key)
        .map(|value| value.unwrap_or(default))
        .map_err(|_| type_mismatch(key, "int", value))
}

pub fn decode_f64(fields: &StructureDecoder<'_>, key: &str) -> Result<f64, String> {
    decode_f64_or(fields, key, 0.0)
}

pub fn decode_f64_or(
    fields: &StructureDecoder<'_>,
    key: &str,
    default: f64,
) -> Result<f64, String> {
    let value = fields.get(key);
    if let Some(DynValue::String(text)) = value {
        return text.parse::<f64>().map_err(|_| {
            format!(
                "cannot parse '{key}' as int: strconv.ParseFloat: parsing {}: invalid syntax",
                diagnostic::quote(text),
            )
        });
    }
    fields
        .get_f64_opt(key)
        .map(|value| value.unwrap_or(default))
        .map_err(|_| type_mismatch(key, "float64", value))
}

/// Decode an unsigned field of width `bits`. Numeric scalars narrow at the
/// destination width, while strings are checked against the width during parsing.
pub fn unsigned(value: Option<&DynValue>, path: &str, bits: u32) -> Result<u64, String> {
    let mask = u64::MAX >> (64 - bits);
    match value {
        None | Some(DynValue::Null) => Ok(0),
        Some(DynValue::Int(number)) => Ok(*number as u64 & mask),
        Some(DynValue::Uint(number)) => Ok(*number & mask),
        Some(DynValue::Float(number)) => Ok(*number as i64 as u64 & mask),
        Some(DynValue::String(text)) => {
            super::parse_go_uint_with_limit(text, mask).map_err(|reason| {
                format!(
                    "cannot parse '{path}' as int: strconv.ParseUint: parsing {}: {reason}",
                    diagnostic::quote(text),
                )
            })
        }
        _ => Err(format!(
            "'{path}' expected type 'uint{bits}', got unconvertible type '{}'",
            go_kind(value)
        )),
    }
}
