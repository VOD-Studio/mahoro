use std::ops::RangeInclusive;

use indexmap::IndexMap;
use mahoro_common::structure::{DynValue, GoIntError, StructureDecoder, parse_go_int};

use super::{ConfigError, diagnostic, listen_address};

/// Binding and routing options embedded by named inbounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedListenerConfig {
    pub name: String,
    pub listen: String,
    pub ports: Vec<RangeInclusive<u16>>,
    pub proxy: String,
    pub rule: String,
    pub routing_mark: i32,
}

/// Transparent proxy listener declared under `listeners:`.
#[derive(Debug, PartialEq, Eq)]
pub struct NamedTransparentConfig {
    pub listener: NamedListenerConfig,
    pub kind: NamedTransparentKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedTransparentKind {
    Redir,
    TProxy { udp: bool },
}

impl NamedTransparentConfig {
    pub(super) fn parse(
        index: usize,
        mapping: &IndexMap<String, DynValue>,
        kind: &str,
    ) -> Result<Self, ConfigError> {
        let fields = StructureDecoder::new_proxy_or_inbound(mapping);
        let mut errors = Vec::new();
        let kind = if kind == "tproxy" {
            NamedTransparentKind::TProxy {
                udp: collect_error(&mut errors, decode_udp(&fields)),
            }
        } else {
            NamedTransparentKind::Redir
        };
        let listener = NamedListenerConfig::decode(index, &fields, errors, &["name"])?;
        Ok(Self { listener, kind })
    }
}

/// A fixed-target listener declared under `listeners:`.
#[derive(Debug, PartialEq, Eq)]
pub struct NamedTunnelConfig {
    pub name: String,
    pub listen: String,
    pub ports: Vec<RangeInclusive<u16>>,
    pub network: Vec<String>,
    pub target: String,
    pub proxy: String,
    pub rule: String,
    pub routing_mark: i32,
}

impl NamedTunnelConfig {
    pub(super) fn parse(
        index: usize,
        mapping: &IndexMap<String, DynValue>,
    ) -> Result<Self, ConfigError> {
        let fields = StructureDecoder::new_proxy_or_inbound(mapping);
        let mut errors = Vec::new();

        // The reference decoder visits TunnelOption before its embedded BaseOption.
        let network =
            collect_error(&mut errors, decode_string_list(&fields, "network")).unwrap_or_default();
        let target = collect_error(&mut errors, decode_text(&fields, "target", "target"));
        let NamedListenerConfig {
            name,
            listen,
            ports,
            proxy,
            rule,
            routing_mark,
        } = NamedListenerConfig::decode(index, &fields, errors, &["name", "network", "target"])?;
        Ok(Self {
            name,
            listen,
            ports,
            network,
            target,
            proxy,
            rule,
            routing_mark,
        })
    }
}

impl NamedListenerConfig {
    pub(super) fn decode(
        index: usize,
        fields: &StructureDecoder<'_>,
        mut errors: Vec<String>,
        required: &[&str],
    ) -> Result<Self, ConfigError> {
        let invalid =
            |error| ConfigError::ReferenceDiagnostic(format!("listener {index}: {error}"));
        let mut text = |key| collect_error(&mut errors, decode_text(fields, key, key));
        let name = text("name");
        let mut listen = text("listen");
        let port = text("port");
        let rule = text("rule");
        let proxy = text("proxy");
        let routing_mark = collect_error(&mut errors, decode_routing_mark(fields));
        let unset: Vec<_> = required
            .iter()
            .copied()
            .filter(|key| fields.get(key).is_none())
            .collect();
        if !unset.is_empty() {
            errors.push(format!("'' has unset fields: {}", unset.join(", ")));
        }
        if !errors.is_empty() {
            return Err(invalid(
                diagnostic::format_without_arguments(&errors.join(",")).into_owned(),
            ));
        }

        if listen.is_empty() {
            listen = "0.0.0.0".to_owned();
        }
        listen_address::validate(&listen).map_err(invalid)?;
        Ok(Self {
            name,
            listen,
            ports: listener_ports(&port).map_err(invalid)?,
            proxy,
            rule,
            routing_mark,
        })
    }
}

pub(super) fn decode_text(
    fields: &StructureDecoder<'_>,
    key: &str,
    path: &str,
) -> Result<String, String> {
    decode_text_or(fields, key, path, "")
}

pub(super) fn decode_text_or(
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

pub(super) fn collect_error<T: Default>(errors: &mut Vec<String>, result: Result<T, String>) -> T {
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

pub(super) fn decode_udp(fields: &StructureDecoder<'_>) -> Result<bool, String> {
    decode_flag(fields, "udp", true)
}

pub(super) fn decode_flag(
    fields: &StructureDecoder<'_>,
    key: &str,
    default: bool,
) -> Result<bool, String> {
    fields
        .get_bool_opt(key)
        .map(|enabled| enabled.unwrap_or(default))
        .map_err(|_| type_mismatch(key, "bool", fields.get(key)))
}

pub(super) fn go_kind(actual: Option<&DynValue>) -> &'static str {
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

pub(super) fn decode_string_list(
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

fn decode_routing_mark(fields: &StructureDecoder<'_>) -> Result<i32, String> {
    decode_int(fields, "routing-mark").map(|mark| mark as i32)
}

pub(super) fn decode_int(fields: &StructureDecoder<'_>, key: &str) -> Result<i64, String> {
    decode_int_or(fields, key, 0)
}

pub(super) fn decode_int_or(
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

fn listener_ports(raw: &str) -> Result<Vec<RangeInclusive<u16>>, String> {
    let raw = raw.trim();
    let list: Vec<_> = raw.split([',', '/']).collect();
    if list.len() > 28 {
        return Err(
            "intRanges error, too many ranges to use, maximum support 28 ranges".to_owned(),
        );
    }
    let mut ports = Vec::new();
    if raw != "*" {
        for range in list.into_iter().filter(|range| !range.is_empty()) {
            let segment = range.trim();
            let parse = |port: &str| {
                let port = port.trim_matches(['[', ' ', ']']);
                if port.starts_with('+') {
                    return Err(format!("invalid range: {segment}"));
                }
                port.parse::<u64>()
                    .map(|port| port as u16)
                    .map_err(|_| format!("invalid range: {segment}"))
            };
            let (start, end) = if segment.is_empty() {
                (0, 0)
            } else if let Some((start, end)) = segment.split_once('-') {
                (parse(start)?, parse(end)?)
            } else {
                let port = parse(segment)?;
                (port, port)
            };
            ports.push(start.min(end)..=start.max(end));
        }
    }
    if ports.is_empty() {
        ports.push(0..=0);
    }
    Ok(ports)
}
