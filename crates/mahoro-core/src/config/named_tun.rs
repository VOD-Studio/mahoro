use indexmap::IndexMap;
use mahoro_common::structure::{
    DynValue, GoIntError, StructureDecoder, parse_go_int, parse_go_uint,
};

use super::named_tunnel::{collect_error, decode_flag, decode_string_list, decode_text, go_kind};
use super::tun::invalid_route_prefix;
use super::{ConfigError, IpPrefix, NamedListenerConfig, RawTun, diagnostic, listen_address};

/// A virtual network interface declared under `listeners:`.
#[derive(Debug, PartialEq, Eq)]
pub struct NamedTunConfig {
    pub listener: NamedListenerConfig,
    pub tun: RawTun,
    pub inet4_address: Vec<String>,
}

impl NamedTunConfig {
    pub(super) fn parse(
        index: usize,
        mapping: &IndexMap<String, DynValue>,
    ) -> Result<Self, ConfigError> {
        let fields = StructureDecoder::new_proxy_or_inbound(mapping);
        let mut errors = Vec::new();
        macro_rules! field {
            (text $key:literal) => {
                field!(decode_text(&fields, $key, $key))
            };
            (flag $key:literal) => {
                field!(decode_flag(&fields, $key, false))
            };
            (list $key:literal) => {
                field!(decode_string_list(&fields, $key)).unwrap_or_default()
            };
            (signed $key:literal, $kind:literal) => {
                field!(signed(fields.get($key), $key, $kind))
            };
            (unsigned $key:literal) => {
                field!(unsigned(
                    fields.get($key),
                    $key,
                    "uint32",
                    u64::from(u32::MAX)
                )) as u32
            };
            (uints $key:literal, $kind:literal, $ty:ty) => {
                field!(decode_list(&fields, $key, |name, value| {
                    unsigned(Some(value), name, $kind, u64::from(<$ty>::MAX))
                        .map(|value| value as $ty)
                }))
            };
            (prefixes $key:literal) => {
                field!(prefixes(&fields, $key))
            };
            ($result:expr) => {
                collect_error(&mut errors, $result)
            };
        }
        let device = field!(text "device");
        let stack = field!(decode_stack(&fields));
        let dns_mode = field!(text "dns-mode");
        let dns_hijack = field!(decode_string_list(&fields, "dns-hijack"))
            .unwrap_or_else(|| vec!["0.0.0.0:53".to_owned()]);
        let auto_route = field!(flag "auto-route");
        let auto_detect_interface = field!(flag "auto-detect-interface");
        let mtu = field!(unsigned "mtu");
        let gso = field!(flag "gso");
        let gso_max_size = field!(unsigned "gso-max-size");
        let inet4_address = field!(prefixes "inet4-address");
        let tun = RawTun {
            enable: true,
            device,
            stack,
            dns_mode,
            dns_hijack,
            auto_route,
            auto_detect_interface,
            mtu,
            gso,
            gso_max_size,
            inet6_address: field!(prefixes "inet6-address"),
            iproute2_table_index: field!(signed "iproute2-table-index", "int"),
            iproute2_rule_index: field!(signed "iproute2-rule-index", "int"),
            auto_redirect: field!(flag "auto-redirect"),
            auto_redirect_input_mark: field!(unsigned "auto-redirect-input-mark"),
            auto_redirect_output_mark: field!(unsigned "auto-redirect-output-mark"),
            auto_redirect_iproute2_fallback_rule_index: field!(signed "auto-redirect-iproute2-fallback-rule-index", "int"),
            loopback_address: field!(decode_list(&fields, "loopback-address", |name, value| {
                decode_netip(&fields, name, value, "Addr", &["addr", "z"], |text| {
                    if !text.is_empty() {
                        listen_address::validate(text)?;
                    }
                    Ok(text.to_owned())
                })
            })),
            strict_route: field!(flag "strict-route"),
            route_address: field!(prefixes "route-address"),
            route_address_set: field!(list "route-address-set"),
            route_exclude_address: field!(prefixes "route-exclude-address"),
            route_exclude_address_set: field!(list "route-exclude-address-set"),
            include_interface: field!(list "include-interface"),
            exclude_interface: field!(list "exclude-interface"),
            include_uid: field!(uints "include-uid", "uint32", u32),
            include_uid_range: field!(list "include-uid-range"),
            exclude_uid: field!(uints "exclude-uid", "uint32", u32),
            exclude_uid_range: field!(list "exclude-uid-range"),
            exclude_src_port: field!(uints "exclude-src-port", "uint16", u16),
            exclude_src_port_range: field!(list "exclude-src-port-range"),
            exclude_dst_port: field!(uints "exclude-dst-port", "uint16", u16),
            exclude_dst_port_range: field!(list "exclude-dst-port-range"),
            include_android_user: field!(decode_list(
                &fields,
                "include-android-user",
                |name, value| { signed(Some(value), name, "int") }
            )),
            include_package: field!(list "include-package"),
            exclude_package: field!(list "exclude-package"),
            include_mac_address: field!(list "include-mac-address"),
            exclude_mac_address: field!(list "exclude-mac-address"),
            endpoint_independent_nat: field!(flag "endpoint-independent-nat"),
            udp_timeout: field!(signed "udp-timeout", "int64"),
            icmp_timeout: field!(signed "icmp-timeout", "int64"),
            disable_icmp_forwarding: field!(flag "disable-icmp-forwarding"),
            congestion_controller: field!(text "congestion-controller"),
            file_descriptor: field!(signed "file-descriptor", "int"),
            inet4_route_address: field!(prefixes "inet4-route-address"),
            inet6_route_address: field!(prefixes "inet6-route-address"),
            inet4_route_exclude_address: field!(prefixes "inet4-route-exclude-address"),
            inet6_route_exclude_address: field!(prefixes "inet6-route-exclude-address"),
            recvmsgx: field!(flag "recvmsgx"),
            sendmsgx: field!(flag "sendmsgx"),
            processors_per_channel: field!(signed "processors-per-channel", "int"),
        };
        let listener = NamedListenerConfig::decode(index, &fields, errors, &["name"])?;
        Ok(Self {
            listener,
            tun,
            inet4_address,
        })
    }
}

fn decode_stack(fields: &StructureDecoder<'_>) -> Result<String, String> {
    let Some(stack) = fields
        .get("stack")
        .filter(|value| !matches!(*value, DynValue::Null))
    else {
        return Ok("mips".to_owned());
    };
    if matches!(
        stack,
        DynValue::Bool(_) | DynValue::Map(_) | DynValue::Seq(_)
    ) {
        return Err(type_error("stack", "constant.TUNStack", stack));
    }
    let name = decode_text(fields, "stack", "stack")?.to_ascii_lowercase();
    match name.as_str() {
        "gvisor" | "system" | "mixed" | "mips" => Ok(name),
        _ => Err("cannot parse 'stack' as constant.TUNStack: invalid tun stack".to_owned()),
    }
}

fn decode_list<T: Default>(
    fields: &StructureDecoder<'_>,
    key: &str,
    mut decode: impl FnMut(&str, &DynValue) -> Result<T, String>,
) -> Result<Vec<T>, String> {
    match fields.get(key) {
        None | Some(DynValue::Null) => Ok(Vec::new()),
        Some(DynValue::Seq(items)) => items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                if matches!(item, DynValue::Null) {
                    Ok(T::default())
                } else {
                    decode(&format!("{key}[{index}]"), item)
                }
            })
            .collect(),
        _ => Err(format!("'{key}' is not a slice")),
    }
}

fn prefixes(fields: &StructureDecoder<'_>, key: &str) -> Result<Vec<String>, String> {
    decode_list(fields, key, |name, value| {
        decode_netip(
            fields,
            name,
            value,
            "Prefix",
            &["bitsPlusOne", "ip"],
            |text| {
                if text.is_empty() {
                    return Ok(String::new());
                }
                text.parse::<IpPrefix>()
                    .map(|prefix| prefix.to_string())
                    .map_err(|_| invalid_route_prefix(text))
            },
        )
    })
}

fn decode_netip(
    fields: &StructureDecoder<'_>,
    name: &str,
    value: &DynValue,
    kind: &str,
    internal_fields: &[&str],
    parse: impl FnOnce(&str) -> Result<String, String>,
) -> Result<String, String> {
    if let DynValue::Map(map) = value {
        // The Go decoder requires these field names but leaves unexported fields at zero.
        let map = StructureDecoder::new_proxy_or_inbound(map);
        let missing: Vec<_> = internal_fields
            .iter()
            .copied()
            .filter(|key| map.get(key).is_none())
            .collect();
        return if missing.is_empty() {
            Ok(String::new())
        } else {
            Err(format!("'{name}' has unset fields: {}", missing.join(", ")))
        };
    }
    let text = fields.decode_string_value(name, value).map_err(|_| {
        let kind = if matches!(value, DynValue::Seq(_)) {
            "slice"
        } else {
            go_kind(Some(value))
        };
        format!("'{name}' expected a map, got '{kind}'")
    })?;
    parse(&text).map_err(|error| format!("cannot parse '{name}' as netip.{kind}: {error}"))
}

fn signed(value: Option<&DynValue>, key: &str, kind: &str) -> Result<i64, String> {
    match value {
        None | Some(DynValue::Null) => Ok(0),
        Some(DynValue::Int(value)) => Ok(*value),
        Some(DynValue::Uint(value)) => Ok(*value as i64),
        Some(DynValue::Float(value)) => Ok(*value as i64),
        Some(DynValue::String(value)) => parse_go_int(value)
            .and_then(|value| {
                if kind == "int" {
                    isize::try_from(value)
                        .map(|value| value as i64)
                        .map_err(|_| GoIntError::Range)
                } else {
                    Ok(value)
                }
            })
            .map_err(|reason| number_error(key, "ParseInt", value, reason)),
        Some(value) => Err(type_error(key, kind, value)),
    }
}

fn unsigned(value: Option<&DynValue>, key: &str, kind: &str, max: u64) -> Result<u64, String> {
    match value {
        None | Some(DynValue::Null) => Ok(0),
        Some(DynValue::Int(value)) => Ok(*value as u64 & max),
        Some(DynValue::Uint(value)) => Ok(*value & max),
        Some(DynValue::Float(value)) => Ok((*value as i64 as u64) & max),
        Some(DynValue::String(value)) => parse_go_uint(value)
            .and_then(|value| (value <= max).then_some(value).ok_or(GoIntError::Range))
            .map_err(|reason| number_error(key, "ParseUint", value, reason)),
        Some(value) => Err(type_error(key, kind, value)),
    }
}

fn number_error(key: &str, operation: &str, value: &str, reason: GoIntError) -> String {
    format!(
        "cannot parse '{key}' as int: strconv.{operation}: parsing {}: {reason}",
        diagnostic::quote(value),
    )
}

fn type_error(key: &str, kind: &str, value: &DynValue) -> String {
    format!(
        "'{key}' expected type '{kind}', got unconvertible type '{}'",
        go_kind(Some(value)),
    )
}
