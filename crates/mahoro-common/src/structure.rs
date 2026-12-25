//! Weak-typed dynamic value and structure decoder mirroring `reference/mihomo/common/structure/`.
//!
//! Preserves mihomo's exact coercion rules (`docs/research/yaml-and-structure.md`):
//! - `int*` accepts `int`, `uint`, `float` (truncated), and `string` (base-0: `0x`/`0o`/`0b`/`0`).
//! - `uint*` accepts `uint`, `int` (wrapping), `float`, and `string` (base-0).
//! - `bool` accepts `bool`, `int != 0`, `uint != 0` — rejects `string` and `float`.
//! - `string` accepts `string`, `int`, `uint`, `float` — rejects `bool`.
//! - `Vec<u8>` accepts byte sequences or standard Base64 strings.
//! - `Null` values preserve pre-populated defaults instead of overwriting.
//! - Optional key replacement (`_` → `-`) + ASCII case-insensitive fallback for `proxy`/`inbound`.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

pub mod fields;

/// Untyped dynamic value produced by YAML/JSON/subscription parsing (`map[string]any` equivalent).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DynValue {
    /// YAML `null` / `~`.
    Null,
    /// Boolean scalar.
    Bool(bool),
    /// Signed 64-bit integer.
    Int(i64),
    /// Unsigned 64-bit integer.
    Uint(u64),
    /// 64-bit float.
    Float(f64),
    /// UTF-8 string.
    String(String),
    /// Go string bytes from a subscription field that is not valid UTF-8.
    #[serde(skip_deserializing, serialize_with = "serialize_byte_string")]
    ByteString(Vec<u8>),
    /// Sequence of dynamic values.
    Seq(Vec<DynValue>),
    /// Order-preserving string-keyed map.
    Map(IndexMap<String, DynValue>),
}

fn serialize_byte_string<S: serde::Serializer>(
    bytes: &[u8],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&String::from_utf8_lossy(bytes))
}

/// Errors produced by [`StructureDecoder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StructureError {
    /// Required field missing from map.
    UnsetField(String),
    /// Type mismatch or failed weak coercion.
    TypeMismatch {
        /// Field name.
        field: String,
        /// Human-readable reason.
        reason: String,
    },
}

impl fmt::Display for StructureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsetField(field) => write!(f, "unset field: {field}"),
            Self::TypeMismatch { field, reason } => {
                write!(f, "cannot decode field '{field}': {reason}")
            }
        }
    }
}

impl std::error::Error for StructureError {}

/// Weak-typed decoder view over an [`IndexMap<String, DynValue>`] mirroring `structure.Decoder`.
#[derive(Debug, Clone, Copy)]
pub struct StructureDecoder<'a> {
    map: &'a IndexMap<String, DynValue>,
    weak: bool,
    replace_underscore: bool,
}

impl<'a> StructureDecoder<'a> {
    /// Creates a weak-typed decoder without key replacement (used for `group`, `provider`, `obfs`).
    #[must_use]
    pub const fn new_weak(map: &'a IndexMap<String, DynValue>) -> Self {
        Self {
            map,
            weak: true,
            replace_underscore: false,
        }
    }

    /// Creates a weak-typed decoder with `_` → `-` normalization (used for `proxy`, `inbound`).
    #[must_use]
    pub const fn new_proxy_or_inbound(map: &'a IndexMap<String, DynValue>) -> Self {
        Self {
            map,
            weak: true,
            replace_underscore: true,
        }
    }

    /// Looks up `key`: exact match first, then optional `_`→`-` + ASCII case-insensitive fallback.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&'a DynValue> {
        if let Some(v) = self.map.get(key) {
            return Some(v);
        }
        // Most optional fields are absent. Compare borrowed keys on a miss
        // instead of allocating a normalized copy of every key in the map.
        for (candidate, value) in self.map {
            if candidate.len() != key.len() {
                continue;
            }
            let matches = if self.replace_underscore {
                candidate.bytes().zip(key.bytes()).all(|(a, b)| {
                    a.eq_ignore_ascii_case(&b) || matches!((a, b), (b'_', b'-') | (b'-', b'_'))
                })
            } else {
                candidate.eq_ignore_ascii_case(key)
            };
            if matches {
                return Some(value);
            }
        }
        None
    }

    /// Decodes an optional `i64` (`None` or `Null` returns `Ok(None)` so caller keeps default).
    pub fn get_i64_opt(&self, key: &str) -> Result<Option<i64>, StructureError> {
        let Some(val) = self.get(key) else {
            return Ok(None);
        };
        if matches!(val, DynValue::Null) {
            return Ok(None);
        }
        decode_i64(key, val, self.weak).map(Some)
    }

    /// Decodes a required `i64`.
    pub fn get_i64(&self, key: &str) -> Result<i64, StructureError> {
        self.get_i64_opt(key)?
            .ok_or_else(|| StructureError::UnsetField(key.to_owned()))
    }

    /// Decodes an optional `f64` (`None` or `Null` returns `Ok(None)` so caller keeps default).
    pub fn get_f64_opt(&self, key: &str) -> Result<Option<f64>, StructureError> {
        let Some(val) = self.get(key) else {
            return Ok(None);
        };
        if matches!(val, DynValue::Null) {
            return Ok(None);
        }
        decode_f64(key, val, self.weak).map(Some)
    }

    /// Decodes an optional `u64` (`None` or `Null` preserves default).
    pub fn get_u64_opt(&self, key: &str) -> Result<Option<u64>, StructureError> {
        let Some(val) = self.get(key) else {
            return Ok(None);
        };
        if matches!(val, DynValue::Null) {
            return Ok(None);
        }
        decode_u64(key, val, self.weak).map(Some)
    }

    /// Decodes a required `u64`.
    pub fn get_u64(&self, key: &str) -> Result<u64, StructureError> {
        self.get_u64_opt(key)?
            .ok_or_else(|| StructureError::UnsetField(key.to_owned()))
    }

    /// Decodes an optional `bool` (accepts `bool`, `int != 0`, `uint != 0`; rejects `string`/`float`).
    pub fn get_bool_opt(&self, key: &str) -> Result<Option<bool>, StructureError> {
        let Some(val) = self.get(key) else {
            return Ok(None);
        };
        if matches!(val, DynValue::Null) {
            return Ok(None);
        }
        decode_bool(key, val, self.weak).map(Some)
    }

    /// Decodes an optional `String` (accepts `string`, `int`, `uint`, `float`; rejects `bool`).
    pub fn get_string_opt(&self, key: &str) -> Result<Option<String>, StructureError> {
        let Some(val) = self.get(key) else {
            return Ok(None);
        };
        if matches!(val, DynValue::Null) {
            return Ok(None);
        }
        self.decode_string_value(key, val).map(Some)
    }

    /// Decodes an already selected value using the same string coercion as a named field.
    pub fn decode_string_value(
        &self,
        field: &str,
        value: &DynValue,
    ) -> Result<String, StructureError> {
        decode_string(field, value, self.weak)
    }

    /// Decodes a required `String`.
    pub fn get_string(&self, key: &str) -> Result<String, StructureError> {
        self.get_string_opt(key)?
            .ok_or_else(|| StructureError::UnsetField(key.to_owned()))
    }

    /// Decodes `[]byte` from either a byte sequence or a standard Base64 string.
    pub fn get_bytes_opt(&self, key: &str) -> Result<Option<Vec<u8>>, StructureError> {
        let Some(val) = self.get(key) else {
            return Ok(None);
        };
        match val {
            DynValue::Null => Ok(None),
            DynValue::String(s) => {
                BASE64_STD
                    .decode(s)
                    .map(Some)
                    .map_err(|e| StructureError::TypeMismatch {
                        field: key.to_owned(),
                        reason: format!("invalid base64: {e}"),
                    })
            }
            DynValue::Seq(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let n = decode_u64(key, item, self.weak)?;
                    let b = u8::try_from(n).map_err(|_| StructureError::TypeMismatch {
                        field: key.to_owned(),
                        reason: format!("byte out of range: {n}"),
                    })?;
                    out.push(b);
                }
                Ok(Some(out))
            }
            _ => Err(StructureError::TypeMismatch {
                field: key.to_owned(),
                reason: "expected base64 string or byte slice".to_owned(),
            }),
        }
    }

    /// Decodes a polymorphic `string` or `[]string` field (used by `hosts`, `nameserver-policy`).
    pub fn get_string_slice_opt(&self, key: &str) -> Result<Option<Vec<String>>, StructureError> {
        let Some(val) = self.get(key) else {
            return Ok(None);
        };
        match val {
            DynValue::Null => Ok(None),
            DynValue::Seq(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    if matches!(item, DynValue::Null) && self.weak {
                        out.push(String::new());
                    } else {
                        out.push(decode_string(key, item, self.weak)?);
                    }
                }
                Ok(Some(out))
            }
            other => Ok(Some(vec![decode_string(key, other, self.weak)?])),
        }
    }

    /// Decodes a sequence of unsigned 16-bit values with Go's weak integer coercion.
    pub fn get_u16_slice_opt(&self, key: &str) -> Result<Option<Vec<u16>>, StructureError> {
        let items = match self.get(key) {
            None | Some(DynValue::Null) => return Ok(None),
            Some(DynValue::Seq(items)) => items,
            Some(_) => {
                return Err(StructureError::TypeMismatch {
                    field: key.to_owned(),
                    reason: "expected a sequence".to_owned(),
                });
            }
        };
        let mut values = Vec::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            if self.weak && matches!(item, DynValue::Null) {
                values.push(0);
                continue;
            }
            let field = format!("{key}[{index}]");
            let value = decode_u64(&field, item, self.weak)?;
            if (!self.weak || matches!(item, DynValue::String(_))) && value > u64::from(u16::MAX) {
                return Err(StructureError::TypeMismatch {
                    field,
                    reason: "exceeds the 16-bit range".to_owned(),
                });
            }
            values.push(value as u16);
        }
        Ok(Some(values))
    }
}

fn decode_i64(field: &str, val: &DynValue, weak: bool) -> Result<i64, StructureError> {
    match val {
        DynValue::Int(n) => Ok(*n),
        DynValue::Uint(n) if weak => Ok(*n as i64),
        DynValue::Float(f) if weak => Ok(*f as i64),
        DynValue::String(s) if weak => parse_go_int(s).map_err(|_| StructureError::TypeMismatch {
            field: field.to_owned(),
            reason: format!("cannot parse {s:?} as int"),
        }),
        _ => Err(StructureError::TypeMismatch {
            field: field.to_owned(),
            reason: "expected integer".to_owned(),
        }),
    }
}

fn decode_f64(field: &str, val: &DynValue, weak: bool) -> Result<f64, StructureError> {
    match val {
        DynValue::Float(f) => Ok(*f),
        DynValue::Uint(n) => Ok(*n as f64),
        DynValue::Int(n) if weak => Ok(*n as f64),
        DynValue::String(s) if weak => s.parse::<f64>().map_err(|_| StructureError::TypeMismatch {
            field: field.to_owned(),
            reason: format!("cannot parse {s:?} as float"),
        }),
        _ => Err(StructureError::TypeMismatch {
            field: field.to_owned(),
            reason: "expected float".to_owned(),
        }),
    }
}

fn decode_u64(field: &str, val: &DynValue, weak: bool) -> Result<u64, StructureError> {
    match val {
        DynValue::Uint(n) => Ok(*n),
        DynValue::Int(n) if *n >= 0 => Ok(*n as u64),
        DynValue::Int(n) if weak => Ok(*n as u64),
        DynValue::Float(f) if weak => Ok(*f as u64),
        DynValue::String(s) if weak => parse_go_uint(s).map_err(|_| StructureError::TypeMismatch {
            field: field.to_owned(),
            reason: format!("cannot parse {s:?} as uint"),
        }),
        _ => Err(StructureError::TypeMismatch {
            field: field.to_owned(),
            reason: "expected unsigned integer".to_owned(),
        }),
    }
}

fn decode_bool(field: &str, val: &DynValue, weak: bool) -> Result<bool, StructureError> {
    match val {
        DynValue::Bool(b) => Ok(*b),
        DynValue::Int(n) if weak => Ok(*n != 0),
        DynValue::Uint(n) if weak => Ok(*n != 0),
        _ => Err(StructureError::TypeMismatch {
            field: field.to_owned(),
            reason: "expected bool (or int in weak mode)".to_owned(),
        }),
    }
}

fn decode_string(field: &str, val: &DynValue, weak: bool) -> Result<String, StructureError> {
    match val {
        DynValue::String(s) => Ok(s.clone()),
        DynValue::Int(n) if weak => Ok(n.to_string()),
        DynValue::Uint(n) if weak => Ok(n.to_string()),
        DynValue::Float(f) if weak => Ok(go_scientific(*f)),
        _ => Err(StructureError::TypeMismatch {
            field: field.to_owned(),
            reason: "expected string".to_owned(),
        }),
    }
}

fn go_scientific(value: f64) -> String {
    if value.is_infinite() {
        return if value.is_sign_negative() {
            "-Inf"
        } else {
            "+Inf"
        }
        .to_owned();
    }
    let text = format!("{value:E}");
    if let Some((mantissa, exponent)) = text.split_once('E')
        && let Ok(exponent) = exponent.parse::<i32>()
    {
        return format!("{mantissa}E{exponent:+03}");
    }
    text
}

/// Failure from parsing a base-0 Go integer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoIntError {
    /// Input does not match Go's integer literal grammar.
    Syntax,
    /// The integer cannot fit the requested type.
    Range,
}

impl fmt::Display for GoIntError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax => "invalid syntax",
            Self::Range => "value out of range",
        })
    }
}

/// Parses a signed integer with the grammar of `strconv.ParseInt(s, 0, 64)`.
pub fn parse_go_int(s: &str) -> Result<i64, GoIntError> {
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    let mag = parse_go_uint(rest)?;
    if neg {
        if mag == (i64::MAX as u64) + 1 {
            Ok(i64::MIN)
        } else {
            i64::try_from(mag)
                .map(|value| -value)
                .map_err(|_| GoIntError::Range)
        }
    } else {
        i64::try_from(mag).map_err(|_| GoIntError::Range)
    }
}

/// Parses unsigned integer in Go `strconv.ParseUint(s, 0, 64)` base-0 format.
pub fn parse_go_uint(s: &str) -> Result<u64, GoIntError> {
    parse_go_uint_with_limit(s, u64::MAX)
}

/// Parses an unsigned integer as Go `strconv.ParseUint(s, 0, 32)`.
pub fn parse_go_uint32(s: &str) -> Result<u32, GoIntError> {
    parse_go_uint_with_limit(s, u64::from(u32::MAX)).map(|value| value as u32)
}

fn parse_go_uint_with_limit(s: &str, limit: u64) -> Result<u64, GoIntError> {
    let (base, digits, prefix) = match s.as_bytes() {
        [] => return Err(GoIntError::Syntax),
        [b'0', b'x' | b'X', _, ..] => (16, &s[2..], true),
        [b'0', b'o' | b'O', _, ..] => (8, &s[2..], true),
        [b'0', b'b' | b'B', _, ..] => (2, &s[2..], true),
        [b'0', ..] => (8, &s[1..], true),
        _ => (10, s, false),
    };
    let mut value = 0u64;
    let mut follows_digit = prefix;
    let mut bad_separator = false;
    for byte in digits.bytes() {
        if byte == b'_' {
            bad_separator |= !follows_digit;
            follows_digit = false;
        } else {
            let digit = char::from(byte).to_digit(base).ok_or(GoIntError::Syntax)?;
            value = value
                .checked_mul(u64::from(base))
                .and_then(|value| value.checked_add(u64::from(digit)))
                .filter(|value| *value <= limit)
                .ok_or(GoIntError::Range)?;
            follows_digit = true;
        }
    }
    if bad_separator || !follows_digit {
        return Err(GoIntError::Syntax);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::{DynValue, StructureDecoder};
    use crate::yaml;
    use indexmap::IndexMap;

    #[test]
    fn option_keys_prefer_exact_spelling_and_fold_separators_only_for_proxies() {
        let map = IndexMap::from([
            ("Test_KEY".into(), DynValue::Int(1)),
            ("test-key".into(), DynValue::Int(2)),
            ("接口_Key".into(), DynValue::Int(3)),
        ]);
        let proxy = StructureDecoder::new_proxy_or_inbound(&map);
        assert_eq!(proxy.get_i64("test-key").unwrap(), 2);
        assert_eq!(proxy.get_i64("TEST-KEY").unwrap(), 1);
        assert_eq!(proxy.get_i64("接口-key").unwrap(), 3);
        assert_eq!(proxy.get("TEST-KE"), None);
        let group = StructureDecoder::new_weak(&map);
        assert_eq!(group.get_i64("TEST-KEY").unwrap(), 2);
        assert_eq!(group.get("接口-key"), None);
    }

    #[test]
    fn weak_coercion_and_key_replacement_match_mihomo() {
        let raw = r#"
port: "443"
hex_val: "0x10"
oct_val: "010"
auth_str: 12345
flag_int: 1
flag_str: "true"
bool_val: true
raw_bytes: "aGVsbG8="
empty_list: []
null_field: null
"#;
        let map: IndexMap<String, DynValue> = yaml::from_str(raw).unwrap();
        let dec = StructureDecoder::new_proxy_or_inbound(&map);

        assert_eq!(dec.get_u64("port").unwrap(), 443);
        assert_eq!(dec.get_i64("hex-val").unwrap(), 16);
        assert_eq!(dec.get_i64("oct-val").unwrap(), 8);
        assert_eq!(dec.get_string("auth-str").unwrap(), "12345");
        assert_eq!(dec.get_bool_opt("flag-int").unwrap(), Some(true));
        // Mihomo common/structure rejects string -> bool and bool -> string!
        assert!(dec.get_bool_opt("flag-str").is_err());
        assert!(dec.get_string_opt("bool-val").is_err());
        assert_eq!(
            dec.get_bytes_opt("raw-bytes").unwrap(),
            Some(b"hello".to_vec())
        );
        assert_eq!(
            dec.get_string_slice_opt("empty-list").unwrap(),
            Some(vec![])
        );
        assert_eq!(dec.get_string_opt("null-field").unwrap(), None);
    }
}
