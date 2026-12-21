//! Reuse the configuration decoder's merge, alias, duplicate and document policies.
//! Retain only keys and source coordinates, never scalar values or parser snippets.

use std::fmt;
use std::num::NonZeroU64;

use mahoro_common::yaml::{self, Spanned};
use mahoro_core::config::{ConfigError, RawConfig};
use serde::de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use super::{Error, Report};

#[derive(Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub(super) struct Location {
    pub line: Option<NonZeroU64>,
    pub column: Option<NonZeroU64>,
}

impl Location {
    fn new(line: u64, column: u64) -> Self {
        Self {
            line: NonZeroU64::new(line),
            column: NonZeroU64::new(column),
        }
    }

    fn of<T>(node: &Spanned<T>) -> Self {
        Self::new(node.defined.line(), node.defined.column())
    }
}

#[derive(Default)]
pub(super) struct Node {
    pub at: Location,
    value: Location,
    offset: Option<usize>,
    pub children: Vec<(String, Node)>,
}

impl Node {
    pub fn parse(bytes: &[u8]) -> Self {
        // The typed decode already succeeded; nameserver policy keys can repeat.
        if let Ok(text) = std::str::from_utf8(bytes) {
            yaml::diagnostic_fields(text).unwrap_or_default()
        } else {
            yaml::from_slice(bytes).unwrap_or_default()
        }
    }

    pub fn field(&self, name: &str) -> &Self {
        self.children
            .iter()
            .find(|(key, _)| key == name)
            .map_or(&EMPTY, |(_, node)| node)
    }

    pub fn item(&self, index: usize) -> &Self {
        self.children.get(index).map_or(&EMPTY, |(_, node)| node)
    }

    pub fn declared(&self) -> bool {
        self.at.line.is_some()
    }

    // An otherwise unknown key may just hold an anchor. Inspect the property
    // immediately after the key, not arbitrary '&' characters in URLs or strings.
    pub fn anchor(&self, bytes: &[u8]) -> bool {
        let Some(tail) = self.offset.and_then(|i| bytes.get(i..)) else {
            return false;
        };
        let mut end = tail.iter().copied().skip_while(u8::is_ascii_whitespace);
        if end.next() != Some(b':') {
            return false;
        }
        end.find(|b| !b.is_ascii_whitespace()) == Some(b'&')
    }

    fn path_at(&self, pos: Location, path: &str) -> Option<String> {
        for (index, (key, child)) in self.children.iter().enumerate() {
            let path = if key.is_empty()
                || matches!(
                    path,
                    "sub-rules"
                        | "proxy-providers"
                        | "rule-providers"
                        | "hosts"
                        | "dns.nameserver-policy"
                        | "dns.proxy-server-nameserver-policy"
                ) {
                format!("{path}[{index}]")
            } else {
                field_path(path, key)
            };
            if child.at == pos || child.value == pos {
                return Some(path);
            }
            if let Some(path) = child.path_at(pos, &path) {
                return Some(path);
            }
        }
        None
    }
}

static EMPTY: Node = Node {
    at: Location {
        line: None,
        column: None,
    },
    value: Location {
        line: None,
        column: None,
    },
    offset: None,
    children: Vec::new(),
};

pub(super) fn field_path(parent: &str, key: &str) -> String {
    // Do not print URLs, query strings, embedded newlines or arbitrarily long keys.
    let key = if key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        key
    } else {
        "<key>"
    };
    if parent.is_empty() {
        key.to_owned()
    } else {
        format!("{parent}.{key}")
    }
}

struct ReadNode;

macro_rules! scalar {
    ($($method:ident: $ty:ty),*) => {$(
        fn $method<E>(self, _: $ty) -> Result<Node, E> { Ok(Node::default()) }
    )*};
}

impl<'de> Visitor<'de> for ReadNode {
    type Value = Node;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a YAML configuration node")
    }

    fn visit_unit<E>(self) -> Result<Node, E> {
        Ok(Node::default())
    }

    scalar!(visit_str: &str, visit_bytes: &[u8], visit_bool: bool, visit_i64: i64, visit_u64: u64,
        visit_i128: i128, visit_u128: u128, visit_f64: f64);

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Node, A::Error> {
        let mut node = Node::default();
        while let Some(item) = seq.next_element::<Spanned<Node>>()? {
            let at = Location::of(&item);
            node.children.push((
                String::new(),
                Node {
                    at,
                    value: at,
                    ..item.value
                },
            ));
        }
        Ok(node)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
        let mut node = Node::default();
        while let Some((key, item)) = map.next_entry::<Spanned<String>, Spanned<Node>>()? {
            let span = key.defined.span();
            let offset = span
                .byte_offset()
                .zip(span.byte_len())
                .and_then(|(start, len)| usize::try_from(start.checked_add(len)?).ok());
            let child = Node {
                at: Location::of(&key),
                value: Location::of(&item),
                offset,
                ..item.value
            };
            node.children.push((key.value, child));
        }
        Ok(node)
    }
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(ReadNode)
    }
}

pub(super) fn invalid(report: &mut Report, bytes: &[u8], error: ConfigError) {
    let mut pos = Location::default();
    let mut path = "$".to_owned();
    if let Ok(text) = std::str::from_utf8(bytes)
        && let Err(err) = yaml::from_str::<RawConfig>(text)
        && let Some(at) = err.location()
    {
        pos = Location::new(at.line(), at.column());
        if let Some(p) = Node::parse(bytes).path_at(pos, "") {
            path = p;
        }
    }
    let (code, message) = match error {
        ConfigError::Yaml(yaml::ReadError::Syntax(_)) => (
            "yaml-syntax",
            "Malformed YAML; check indentation, quotes, brackets and aliases.",
        ),
        ConfigError::ReferenceDiagnostic(_) => {
            path = "tun".into();
            pos = Node::parse(bytes).field("tun").at;
            (
                "invalid-option",
                "Invalid TUN route prefix; use an IPv4 or IPv6 CIDR.",
            )
        }
        _ => (
            "yaml-schema",
            "Cannot decode configuration; check field types, allowed values and duplicate keys.",
        ),
    };
    report.add(Error, code, path, pos, message);
}

// Serde derives pass the exact field names (including aliases) to
// deserialize_struct. Capture them without constructing a default or maintaining
// a second list of RawConfig / RawDns / RawTun / ... keys.
pub(super) fn fields<T: DeserializeOwned>() -> &'static [&'static str] {
    match T::deserialize(Schema) {
        Err(Fields(keys)) => keys,
        Ok(_) => &[],
    }
}

struct Schema;
#[derive(Debug)]
struct Fields(&'static [&'static str]);

impl fmt::Display for Fields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected a struct")
    }
}
impl std::error::Error for Fields {}
impl de::Error for Fields {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Self(&[])
    }
}

impl<'de> Deserializer<'de> for Schema {
    type Error = Fields;
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Fields> {
        Err(Fields(fields))
    }
    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Fields> {
        Err(Fields(&[]))
    }
    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes
        byte_buf option unit unit_struct newtype_struct seq tuple tuple_struct map enum
        identifier ignored_any
    }
}
