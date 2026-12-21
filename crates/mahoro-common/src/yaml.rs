//! Mihomo-compatible YAML parsing helpers backed by `serde-saphyr`.
//!
//! Mirrors `reference/mihomo/common/yaml/yaml.go` (`go.yaml.in/yaml/v3` semantics):
//! - YAML merge keys (`<<: *a` and `<<: [*a, *b]`) enabled.
//! - Duplicate mapping keys rejected by default.
//! - Strict YAML 1.2 booleans (prevents the "Norway problem" on untyped `NO`/`on` scalars).
//! - Legacy YAML 1.1 octal numbers (`0755` alongside `0o755`) enabled.
//! - Unknown struct fields silently ignored so top-level anchor holders (`p: &p`) work.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;

use granit_parser::{Event, Parser};
use serde::de::DeserializeOwned;
use serde_saphyr::{DuplicateKeyPolicy, MergeKeyPolicy, Options};

pub use serde_saphyr::{Error, Spanned, to_string};

mod diagnostic;

/// Failure to read YAML from a byte stream.
#[derive(Debug)]
pub enum ReadError {
    /// Syntax error with the reference diagnostic wording and line number.
    Syntax(String),
    /// Application field error with reference wording.
    Schema(String),
    /// Other decoding or deserialization error.
    Other(String),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(message) | Self::Schema(message) | Self::Other(message) => {
                f.write_str(message)
            }
        }
    }
}

impl std::error::Error for ReadError {}

/// Builds the default mihomo-compatible [`serde_saphyr::Options`].
#[must_use]
pub fn mihomo_yaml_options() -> Options {
    serde_saphyr::options! {
        merge_keys: MergeKeyPolicy::Merge,
        duplicate_keys: DuplicateKeyPolicy::Error,
        strict_booleans: true,
        legacy_octal_numbers: true,
    }
}

/// Deserializes a YAML string using mihomo's YAML v3 compatibility options.
///
/// Mirrors `yaml.Unmarshal`: if multiple `---` documents are present, only the first
/// document is decoded.
pub fn from_str<T: DeserializeOwned>(input: &str) -> Result<T, Error> {
    decode_first(input, mihomo_yaml_options())
}

/// Reads a failed document again for field diagnostics, retaining repeated
/// mapping keys for a visitor that can report both declaration lines.
pub fn diagnostic_fields<T: DeserializeOwned>(input: &str) -> Result<T, Error> {
    let mut opts = mihomo_yaml_options();
    opts.duplicate_keys = DuplicateKeyPolicy::PassThrough;
    decode_first(input, opts)
}

fn decode_first<T: DeserializeOwned>(input: &str, opts: Options) -> Result<T, Error> {
    match serde_saphyr::from_str_with_options(input, opts.clone()) {
        Ok(value) => Ok(value),
        Err(error) if input.contains("---") || input.contains("...") => match first_document(input)
        {
            Some(first) if first.len() < input.len() => {
                serde_saphyr::from_str_with_options(first, opts)
            }
            _ => Err(error),
        },
        Err(error) => Err(error),
    }
}

fn first_document(input: &str) -> Option<&str> {
    let mut parser = Parser::new_from_str(input);
    while let Some(Ok((event, span))) = parser.next_event() {
        if matches!(event, Event::DocumentEnd { .. }) {
            return input.get(..span.end.byte_offset()?);
        }
    }
    None
}

/// Deserializes YAML bytes encoded as UTF-8 or UTF-16 with a byte order mark.
pub fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ReadError> {
    from_slice_with_diagnostic(bytes, |_, _| None)
}

/// Decodes UTF-8 or BOM-marked UTF-16 YAML bytes into text.
pub fn decode_yaml_text(bytes: &[u8]) -> Result<Cow<'_, str>, ReadError> {
    match bytes {
        [0xff, 0xfe, content @ ..] => Ok(Cow::Owned(decode_utf16(content, u16::from_le_bytes)?)),
        [0xfe, 0xff, content @ ..] => Ok(Cow::Owned(decode_utf16(content, u16::from_be_bytes)?)),
        _ => Ok(Cow::Borrowed(std::str::from_utf8(bytes).map_err(
            |error| ReadError::Other(format!("invalid UTF-8 in YAML: {error}")),
        )?)),
    }
}

/// Returns top-level mapping keys in the first YAML document whose value subtree defines
/// at least one YAML anchor (`&anchor`). Used by the linter to distinguish YAML anchor
/// holders (e.g. `p: &base`) from unknown configuration options.
#[must_use]
pub fn anchored_top_level_keys(input: &str) -> HashSet<String> {
    let mut anchored = HashSet::new();
    let mut parser = Parser::new_from_str(input);
    let mut root_started = false;
    let mut depth: usize = 0;
    let mut expecting_key = true;
    let mut current_key: Option<String> = None;
    let mut current_has_anchor = false;

    while let Some(Ok((event, _))) = parser.next_event() {
        match event {
            Event::DocumentEnd { .. } => break,
            Event::MappingStart { anchor_id, .. } => {
                if !root_started {
                    root_started = true;
                    depth = 1;
                    expecting_key = true;
                    continue;
                }
                if anchor_id != 0 && current_key.is_some() {
                    current_has_anchor = true;
                }
                depth += 1;
            }
            Event::MappingEnd { .. } => {
                if !root_started {
                    continue;
                }
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
                if depth == 1 {
                    if !expecting_key {
                        if current_has_anchor && let Some(key) = current_key.take() {
                            anchored.insert(key);
                        } else {
                            current_key = None;
                        }
                        current_has_anchor = false;
                        expecting_key = true;
                    } else {
                        // A complex mapping key finished; next event is its value.
                        expecting_key = false;
                    }
                }
            }
            Event::SequenceStart { anchor_id, .. } => {
                if !root_started {
                    break;
                }
                if anchor_id != 0 && current_key.is_some() {
                    current_has_anchor = true;
                }
                depth += 1;
            }
            Event::SequenceEnd { .. } => {
                if !root_started {
                    continue;
                }
                depth = depth.saturating_sub(1);
                if depth == 1 {
                    if !expecting_key {
                        if current_has_anchor && let Some(key) = current_key.take() {
                            anchored.insert(key);
                        } else {
                            current_key = None;
                        }
                        current_has_anchor = false;
                        expecting_key = true;
                    } else {
                        expecting_key = false;
                    }
                }
            }
            Event::Scalar {
                value, anchor_id, ..
            } => {
                if !root_started {
                    break;
                }
                if depth == 1 {
                    if expecting_key {
                        current_key = Some(value.into_owned());
                        current_has_anchor = false;
                        expecting_key = false;
                    } else {
                        if anchor_id != 0
                            && let Some(key) = current_key.take()
                        {
                            anchored.insert(key);
                        } else {
                            current_key = None;
                        }
                        current_has_anchor = false;
                        expecting_key = true;
                    }
                } else if anchor_id != 0 && current_key.is_some() {
                    current_has_anchor = true;
                }
            }
            Event::Alias { .. } if root_started && depth == 1 => {
                current_key = None;
                current_has_anchor = false;
                expecting_key = !expecting_key;
            }
            _ => {}
        }
    }
    anchored
}

/// As [`from_slice`], with an optional schema-specific diagnostic on failure.
/// Syntax errors in the complete first document take precedence, as in yaml.v3.
pub fn from_slice_with_diagnostic<T: DeserializeOwned>(
    bytes: &[u8],
    diagnostic: impl FnOnce(&str, &Error) -> Option<String>,
) -> Result<T, ReadError> {
    let input = decode_yaml_text(bytes)?;
    from_str(&input).map_err(|error| {
        if let Some(message) = diagnostic::syntax_error(&input) {
            return ReadError::Syntax(message);
        }
        let mut cause = &error;
        while let Error::AliasError { error, .. } | Error::WithSnippet { error, .. } = cause {
            cause = error;
        }
        diagnostic(&input, cause)
            .map_or_else(|| ReadError::Other(error.to_string()), ReadError::Schema)
    })
}

fn decode_utf16(bytes: &[u8], decode_unit: fn([u8; 2]) -> u16) -> Result<String, ReadError> {
    let (units, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(ReadError::Other(
            "invalid UTF-16 in YAML: incomplete code unit".into(),
        ));
    }
    char::decode_utf16(units.iter().copied().map(decode_unit))
        .collect::<Result<String, _>>()
        .map_err(|error| ReadError::Other(format!("invalid UTF-16 in YAML: {error}")))
}

#[cfg(test)]
mod tests {
    use super::from_str;
    use serde::Deserialize;

    #[derive(Debug, Default, Deserialize, PartialEq, Eq)]
    #[serde(default)]
    struct SampleCfg {
        port: u16,
        name: String,
        flag: bool,
    }

    #[test]
    fn supports_merge_keys_unknown_anchor_holders_and_norway_strings() {
        let yaml = r#"
anchor_base: &base
  port: 7890
  name: NO

<<: *base
flag: true
"#;
        let parsed: SampleCfg = from_str(yaml).unwrap();
        assert_eq!(
            parsed,
            SampleCfg {
                port: 7890,
                name: "NO".to_owned(),
                flag: true,
            }
        );
    }

    #[test]
    fn rejects_duplicate_keys() {
        let yaml = "port: 7890\nport: 7891\n";
        assert!(from_str::<SampleCfg>(yaml).is_err());
    }
}
