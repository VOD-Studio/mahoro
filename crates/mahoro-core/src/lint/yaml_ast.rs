//! Spanned YAML AST reader for source-accurate configuration linting.
//!
//! Preserves both `referenced` and `defined` locations across YAML aliases and
//! merge keys (`<<: *anchor`) using `serde-saphyr::Spanned`.

use std::fmt;

use mahoro_common::yaml::{self, Spanned};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

use super::SourceLocation;

/// A mapping key stringified from any YAML scalar so non-string keys never fail AST parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct YamlKey(pub(crate) String);

impl YamlKey {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for YamlKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;

        impl Visitor<'_> for KeyVisitor {
            type Value = YamlKey;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a YAML mapping key")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(YamlKey("null".to_owned()))
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(YamlKey(v.to_string()))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(YamlKey(v.to_string()))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(YamlKey(v.to_string()))
            }

            fn visit_i128<E>(self, v: i128) -> Result<Self::Value, E> {
                Ok(YamlKey(v.to_string()))
            }

            fn visit_u128<E>(self, v: u128) -> Result<Self::Value, E> {
                Ok(YamlKey(v.to_string()))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(YamlKey(v.to_string()))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(YamlKey(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(YamlKey(v))
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(YamlKey(String::from_utf8_lossy(v).into_owned()))
            }
        }

        deserializer.deserialize_any(KeyVisitor)
    }
}

pub(crate) type MapEntry = (Spanned<YamlKey>, Spanned<YamlNode>);

/// Spanned YAML value tree preserving exact key/value locations after alias/merge expansion.
#[derive(Debug, Clone)]
pub(crate) enum YamlNode {
    Null,
    Scalar,
    String(String),
    Seq(Vec<Spanned<YamlNode>>),
    Map(Vec<MapEntry>),
}

impl<'de> Deserialize<'de> for YamlNode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NodeVisitor;

        impl<'de> Visitor<'de> for NodeVisitor {
            type Value = YamlNode;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a YAML node")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(YamlNode::Null)
            }

            fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
                Ok(YamlNode::Scalar)
            }

            fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E> {
                Ok(YamlNode::Scalar)
            }

            fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E> {
                Ok(YamlNode::Scalar)
            }

            fn visit_i128<E>(self, _v: i128) -> Result<Self::Value, E> {
                Ok(YamlNode::Scalar)
            }

            fn visit_u128<E>(self, _v: u128) -> Result<Self::Value, E> {
                Ok(YamlNode::Scalar)
            }

            fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
                Ok(YamlNode::Scalar)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(YamlNode::String(v.to_owned()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(YamlNode::String(v))
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(YamlNode::String(String::from_utf8_lossy(v).into_owned()))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(YamlNode::Seq(items))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    entries.push(entry);
                }
                Ok(YamlNode::Map(entries))
            }
        }

        deserializer.deserialize_any(NodeVisitor)
    }
}

/// Parses the first YAML document into a spanned AST with mihomo merge/duplicate semantics.
pub(crate) fn parse_spanned(input: &str) -> Result<Option<Spanned<YamlNode>>, yaml::Error> {
    if input.bytes().all(|b| b.is_ascii_whitespace()) {
        return Ok(None);
    }
    yaml::from_str::<Option<Spanned<YamlNode>>>(input)
}

/// Converts a `serde-saphyr` span into a 1-based [`SourceLocation`].
pub(crate) fn span_location<T>(spanned: &Spanned<T>) -> Option<SourceLocation> {
    let ref_line = spanned.referenced.line() as usize;
    let ref_col = spanned.referenced.column() as usize;
    let def_line = spanned.defined.line() as usize;
    let def_col = spanned.defined.column() as usize;

    let (line, column) = if ref_line > 0 {
        (ref_line, ref_col.max(1))
    } else if def_line > 0 {
        (def_line, def_col.max(1))
    } else {
        return None;
    };

    let (defined_line, defined_column) =
        if def_line > 0 && (def_line != line || def_col.max(1) != column) {
            (Some(def_line), Some(def_col.max(1)))
        } else {
            (None, None)
        };

    Some(SourceLocation {
        line,
        column,
        defined_line,
        defined_column,
    })
}

/// Normalizes a proxy/inbound key name using mihomo's case-insensitive + underscore-to-hyphen rule.
pub(crate) fn normalize_proxy_key(key: &str) -> String {
    key.chars()
        .map(|ch| {
            if ch == '_' {
                '-'
            } else {
                ch.to_ascii_lowercase()
            }
        })
        .collect()
}

impl YamlNode {
    pub(crate) fn as_map(&self) -> Option<&[MapEntry]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }

    pub(crate) fn as_seq(&self) -> Option<&[Spanned<YamlNode>]> {
        match self {
            Self::Seq(items) => Some(items),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&MapEntry> {
        self.as_map()?.iter().find(|(k, _)| k.value.as_str() == key)
    }

    pub(crate) fn get_ci(&self, key: &str) -> Option<&MapEntry> {
        self.as_map()?
            .iter()
            .find(|(k, _)| k.value.as_str().eq_ignore_ascii_case(key))
    }

    pub(crate) fn get_proxy_key(&self, key: &str) -> Option<&MapEntry> {
        let target = normalize_proxy_key(key);
        self.as_map()?
            .iter()
            .find(|(k, _)| normalize_proxy_key(k.value.as_str()) == target)
    }

    pub(crate) fn key_location(&self, key: &str) -> Option<SourceLocation> {
        self.get(key).and_then(|(k, _)| span_location(k))
    }

    pub(crate) fn value_location(&self, key: &str) -> Option<SourceLocation> {
        self.get(key)
            .and_then(|(k, v)| span_location(v).or_else(|| span_location(k)))
    }

    pub(crate) fn value_location_ci(&self, key: &str) -> Option<SourceLocation> {
        self.get_ci(key)
            .and_then(|(k, v)| span_location(v).or_else(|| span_location(k)))
    }

    pub(crate) fn value_location_proxy(&self, key: &str) -> Option<SourceLocation> {
        self.get_proxy_key(key)
            .and_then(|(k, v)| span_location(v).or_else(|| span_location(k)))
    }

    pub(crate) fn seq_item(&self, index: usize) -> Option<&Spanned<YamlNode>> {
        self.as_seq()?.get(index)
    }

    pub(crate) fn seq_item_location(&self, index: usize) -> Option<SourceLocation> {
        self.seq_item(index).and_then(span_location)
    }
}
