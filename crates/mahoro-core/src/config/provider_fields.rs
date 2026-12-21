//! Decode every option in declaration order, including fields the selected
//! vehicle will not use. Providers use case-insensitive names without the
//! proxy decoder's underscore aliases.

use indexmap::IndexMap;
use mahoro_common::integer_ranges::parse_unsigned_ranges;
use mahoro_common::structure::fields::{decode_text, go_kind};
use mahoro_common::structure::{DynValue, GoIntError, StructureDecoder, parse_go_int};
use mahoro_rules::mrs::{RuleBehavior, RuleFormat};

use super::{ConfigError, RawConfig, format_diagnostic, quote_diagnostic};

type Options = IndexMap<String, DynValue>;
type Schema = &'static [(&'static str, Field)];

#[derive(Clone, Copy)]
enum Field {
    Text,
    Flag,
    Integer,
    Int64,
    List(&'static Field),
    Struct(Schema, &'static [&'static str]),
    Header,
    Proxy,
    TextUnmarshaler(&'static [&'static str]),
}

use Field::*;

const RULE: Schema = &[
    ("type", Text),
    ("behavior", Text),
    ("path", Text),
    ("url", Text),
    ("proxy", Text),
    ("format", Text),
    ("interval", Integer),
    ("size-limit", Int64),
    ("payload", List(&Text)),
    ("header", Header),
    ("path-in-bundle", Text),
];

const PROXY: Schema = &[
    ("type", Text),
    ("path", Text),
    ("url", Text),
    ("proxy", Text),
    ("interval", Integer),
    ("filter", Text),
    ("exclude-filter", Text),
    ("exclude-type", Text),
    ("dialer-proxy", Text),
    ("size-limit", Int64),
    ("payload", List(&Proxy)),
    ("age-secret-key", Text),
    ("health-check", Struct(HEALTH, &["enable"])),
    ("override", Struct(OVERRIDE, &[])),
    ("header", Header),
];

const HEALTH: Schema = &[
    ("enable", Flag),
    ("url", Text),
    ("interval", Integer),
    ("timeout", Integer),
    ("lazy", Flag),
    ("expected-status", Text),
];

const RENAME: Field = Struct(
    &[("pattern", TextUnmarshaler(&[])), ("target", Text)],
    &["pattern", "target"],
);

const OVERRIDE: Schema = &[
    ("tfo", Flag),
    ("mptcp", Flag),
    ("udp", Flag),
    ("udp-over-tcp", Flag),
    ("up", Text),
    ("down", Text),
    ("dialer-proxy", Text),
    ("skip-cert-verify", Flag),
    ("name-cert-verify", Text),
    ("interface-name", Text),
    ("routing-mark", Integer),
    ("ip-version", Text),
    ("additional-prefix", Text),
    ("additional-suffix", Text),
    ("proxy-name", List(&RENAME)),
    (
        "override-expr",
        List(&TextUnmarshaler(&["source", "statements"])),
    ),
];

fn errors(messages: Vec<String>) -> Result<(), String> {
    if messages.is_empty() {
        Ok(())
    } else {
        Err(format_diagnostic(&messages.join(",")).into_owned())
    }
}

fn structure(
    fields: &StructureDecoder<'_>,
    path: &str,
    schema: Schema,
    required: &[&str],
) -> Result<(), String> {
    let mut messages = Vec::new();
    for &(key, kind) in schema {
        let Some(value) = fields.get(key) else {
            continue;
        };
        let nested;
        let name = if path.is_empty() {
            key
        } else {
            nested = format!("{path}.{key}");
            &nested
        };
        if let Err(message) = kind.check(name, value) {
            messages.push(message);
        }
    }
    // The decoder sorts missing fields separately and appends them after
    // conversion errors. The required field lists above are already sorted.
    let missing: Vec<_> = required
        .iter()
        .copied()
        .filter(|key| fields.get(key).is_none())
        .collect();
    if !missing.is_empty() {
        messages.push(format!("'{path}' has unset fields: {}", missing.join(", ")));
    }
    errors(messages)
}

fn mapping<'a>(path: &str, value: &'a DynValue) -> Result<&'a Options, String> {
    let kind = match value {
        DynValue::Map(entries) => return Ok(entries),
        DynValue::Seq(_) => "slice",
        value => go_kind(Some(value)),
    };
    Err(format!("'{path}' expected a map, got '{kind}'"))
}

impl Field {
    fn check(self, path: &str, value: &DynValue) -> Result<(), String> {
        use DynValue::*;
        if matches!(value, Null) {
            return Ok(());
        }
        let mismatch = |expected: &str| {
            format!(
                "'{path}' expected type '{expected}', got unconvertible type '{}'",
                go_kind(Some(value)),
            )
        };
        match self {
            Text if matches!(value, Bool(_) | Seq(_) | Map(_)) => Err(mismatch("string")),
            Flag if !matches!(value, Bool(_) | Int(_) | Uint(_)) => Err(mismatch("bool")),
            Integer | Int64 => {
                let native = matches!(self, Integer);
                match value {
                    Int(_) | Uint(_) | Float(_) => Ok(()),
                    String(text) => parse_go_int(text)
                        .and_then(|number| {
                            if native && isize::try_from(number).is_err() {
                                Err(GoIntError::Range)
                            } else {
                                Ok(())
                            }
                        })
                        .map_err(|error| format!(
                            "cannot parse '{path}' as int: strconv.ParseInt: parsing {}: {error}",
                            quote_diagnostic(text)
                        )),
                    _ => Err(mismatch(if native { "int" } else { "int64" })),
                }
            }
            List(item) => {
                let Seq(values) = value else {
                    return Err(format!("'{path}' is not a slice"));
                };
                for (i, value) in values.iter().enumerate() {
                    // Most rule payloads are large string lists. Avoid allocating
                    // paths for the common case.
                    if matches!((item, value), (Text, String(_) | ByteString(_))) {
                        continue;
                    }
                    item.check(&format!("{path}[{i}]"), value)?;
                }
                Ok(())
            }
            Struct(schema, required) => {
                let decoder = StructureDecoder::new_weak(mapping(path, value)?);
                structure(&decoder, path, schema, required)
            }
            TextUnmarshaler(required) if matches!(value, Bool(_) | Seq(_) | Map(_)) => {
                // Non-text values fall through to struct decoding in Go.
                let decoder = StructureDecoder::new_weak(mapping(path, value)?);
                structure(&decoder, path, &[], required)
            }
            Header | Proxy => {
                let mut messages = Vec::new();
                for (key, item) in mapping(path, value)? {
                    if matches!(item, Null) {
                        messages.push(format!("filed {path}[{key}] invalid"));
                    } else if matches!(self, Header)
                        && let Err(error) = List(&Text).check(&format!("{path}[{key}]"), item)
                    {
                        messages.push(error);
                    }
                }
                errors(messages)
            }
            _ => Ok(()),
        }
    }
}

pub(super) fn proxy(fields: &StructureDecoder<'_>) -> Result<(), String> {
    structure(fields, "", PROXY, &["type"])?;
    if let Some(DynValue::Map(options)) = fields.get("health-check") {
        let health = StructureDecoder::new_weak(options);
        let expected = decode_text(&health, "expected-status", "health-check.expected-status")?;
        parse_unsigned_ranges(&expected, |code| code as u16)?;
    }
    match decode_text(fields, "type", "type")?.as_str() {
        "file" | "http" | "inline" => Ok(()),
        vehicle => Err(format!("unsupport vehicle type: {vehicle}")),
    }
}

pub(super) fn proxies(raw: &RawConfig) -> Result<(), ConfigError> {
    for (name, options) in &raw.proxy_providers {
        proxy(&StructureDecoder::new_weak(options)).map_err(|error| {
            ConfigError::ReferenceDiagnostic(format!("parse proxy provider {name} error: {error}"))
        })?;
    }
    Ok(())
}

pub(super) fn rule(fields: &StructureDecoder<'_>) -> Result<(), String> {
    structure(fields, "", RULE, &["behavior", "type"])?;
    let behavior = decode_text(fields, "behavior", "behavior")?;
    RuleBehavior::parse(&behavior).map_err(|_| format!("unsupported behavior type: {behavior}"))?;
    let format = decode_text(fields, "format", "format")?;
    RuleFormat::parse(&format).map_err(|_| format!("unsupported format type: {format}"))?;
    match decode_text(fields, "type", "type")?.as_str() {
        "file" | "http" | "inline" => Ok(()),
        vehicle => Err(format!("unsupported vehicle type: {vehicle}")),
    }
}

pub(super) fn rules(raw: &RawConfig) -> Result<(), String> {
    for options in raw.rule_providers.values() {
        rule(&StructureDecoder::new_weak(options))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::parse_and_validate;

    #[test]
    fn nested_field_errors_precede_rules_and_keep_declaration_order() {
        let error = parse_and_validate(
            br#"
proxy-providers:
  p:
    type: inline
    header: {X-Test: ["1", false]}
    health-check: {interval: bad}
    size-limit: false
rules: [invalid]
"#,
        )
        .unwrap_err();
        assert_eq!(
            error.compatibility_diagnostic(),
            Some(concat!(
                "parse proxy provider p error: ",
                "'size-limit' expected type 'int64', got unconvertible type 'bool',",
                "cannot parse 'health-check.interval' as int: strconv.ParseInt: parsing \"bad\": invalid syntax,",
                "'health-check' has unset fields: enable,",
                "'header[X-Test][1]' expected type 'string', got unconvertible type 'bool'"
            ))
        );
    }

    #[test]
    fn rule_options_are_checked_between_listeners_and_rules() {
        let invalid = "rule-providers: {p: {payload: false}}\nrules: [wrong]\n";
        let error = parse_and_validate(invalid.as_bytes()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "'payload' is not a slice,'' has unset fields: behavior, type"
        );
        let both = format!("{invalid}listeners: [{{type: nope}}]");
        assert_eq!(
            parse_and_validate(both.as_bytes()).unwrap_err().to_string(),
            "listener 0: unsupport proxy type: nope"
        );
    }

    #[test]
    fn explicit_null_leaves_the_zero_value_and_satisfies_required_fields() {
        let input = b"rule-providers: {p: {TYPE: inline, behavior: null}}";
        assert_eq!(
            parse_and_validate(input).unwrap_err().to_string(),
            "unsupported behavior type: "
        );
        parse_and_validate(b"proxy-providers: {p: {type: file, health-check: {enable: null}}}")
            .unwrap();
    }
}
