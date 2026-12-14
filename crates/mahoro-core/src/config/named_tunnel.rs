use std::ops::RangeInclusive;

use indexmap::IndexMap;
pub(super) use mahoro_common::structure::fields::{
    collect_error, decode_flag, decode_int, decode_int_or, decode_string_list, decode_text,
    decode_text_or, go_kind,
};
use mahoro_common::structure::{DynValue, StructureDecoder};

use super::{ConfigError, diagnostic, listen_address};

/// Binding and routing options embedded by named inbounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedListenerConfig {
    pub name: String,
    pub listen: String,
    /// BaseOption compares the decoded text on reload, before expanding ranges.
    pub port: String,
    pub ports: Vec<RangeInclusive<u16>>,
    pub proxy: String,
    pub rule: String,
    pub routing_mark: isize,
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
    pub port: String,
    pub ports: Vec<RangeInclusive<u16>>,
    pub network: Vec<String>,
    pub target: String,
    pub proxy: String,
    pub rule: String,
    pub routing_mark: isize,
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
            port,
            ports,
            proxy,
            rule,
            routing_mark,
        } = NamedListenerConfig::decode(index, &fields, errors, &["name", "network", "target"])?;
        Ok(Self {
            name,
            listen,
            port,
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
            port,
            proxy,
            rule,
            routing_mark,
        })
    }
}

pub(super) fn decode_udp(fields: &StructureDecoder<'_>) -> Result<bool, String> {
    decode_flag(fields, "udp", true)
}

fn decode_routing_mark(fields: &StructureDecoder<'_>) -> Result<isize, String> {
    // Retain the complete Go int for equality. Only the socket option is 32 bits.
    decode_int(fields, "routing-mark").map(|mark| mark as isize)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn tunnel(port: DynValue, mark: i64) -> NamedTunnelConfig {
        let fields = IndexMap::from([
            ("name".to_owned(), DynValue::String("forward".to_owned())),
            ("port".to_owned(), port),
            ("network".to_owned(), DynValue::Seq(Vec::new())),
            (
                "target".to_owned(),
                DynValue::String("127.0.0.1:80".to_owned()),
            ),
            ("routing-mark".to_owned(), DynValue::Int(mark)),
        ]);
        NamedTunnelConfig::parse(0, &fields).unwrap()
    }

    #[test]
    fn equality_compares_decoded_port_text_before_range_expansion() {
        let numeric = tunnel(DynValue::Int(12345), 0);
        assert_eq!(numeric, tunnel(DynValue::String("12345".to_owned()), 0));
        let range = tunnel(DynValue::String("12345-12345".to_owned()), 0);
        assert_eq!(numeric.ports, range.ports);
        assert_ne!(numeric, range);
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn equality_preserves_the_upper_bits_of_a_routing_mark() {
        let zero = tunnel(DynValue::Int(12345), 0);
        let high = tunnel(DynValue::Int(12345), 1 << 32);
        assert_eq!(zero.routing_mark as i32, high.routing_mark as i32);
        assert_ne!(zero, high);
    }
}
