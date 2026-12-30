//! The option decoder runs before adapter construction. Type dispatch is exact,
//! while option keys accept case differences and underscore aliases.

use indexmap::IndexMap;
use mahoro_common::structure::{DynValue, StructureDecoder};

use mahoro_common::structure::fields::{
    collect_error, decode_flag, decode_int, decode_text, go_kind,
};

use super::{format_diagnostic, named_mieru};

/// Required fields in the order of the pinned outbound option structs.
/// Missing names are sorted only after conversion errors have been collected.
fn required_fields(kind: &str) -> Option<&'static [&'static str]> {
    Some(match kind {
        "ss" => &["name", "server", "port", "password", "cipher"],
        "ssr" => &[
            "name", "server", "port", "password", "cipher", "obfs", "protocol",
        ],
        "vmess" => &["name", "server", "port", "uuid", "alterId", "cipher"],
        "vless" => &["name", "server", "port", "uuid"],
        "snell" => &["name", "server", "port", "psk"],
        "trojan" | "anytls" => &["name", "server", "port", "password"],
        "hysteria" => &["name", "server", "up", "down"],
        "hysteria2" => &["name", "server"],
        "wireguard" => &["name", "private-key"],
        "http" | "socks5" | "tuic" | "shadowquic" | "gost-relay" | "trusttunnel" | "naive" => {
            &["name", "server", "port"]
        }
        "ssh" => &["name", "server", "port", "username"],
        "sudoku" => &["name", "server", "port", "key"],
        "masque" => &["name", "server", "port", "private-key", "public-key"],
        "openvpn" => &["name", "server", "port", "ca"],
        "zerotier" => &["name", "network"],
        "direct" | "dns" | "reject" | "rematch" | "tailscale" | "easytier" => &["name"],
        _ => return None,
    })
}

pub(super) fn prepare(proxy: &mut IndexMap<String, DynValue>) -> Result<(), String> {
    let Some(DynValue::String(kind)) = proxy.get("type") else {
        return Err("missing type".into());
    };
    if kind == "mieru" {
        return named_mieru::prepare_proxy(proxy);
    }
    let Some(required) = required_fields(kind) else {
        return Err(format!("unsupport proxy type: {kind}"));
    };

    let fields = StructureDecoder::new_proxy_or_inbound(proxy);
    let mut errors = Vec::new();
    let mut missing = Vec::new();
    let mut updates = Vec::new();
    for &key in required {
        let Some(value) = fields.get(key) else {
            missing.push(key);
            continue;
        };
        // A present null keeps the Go field's zero value. A missing key is
        // still an error. Keep ordinary values borrowed on the common path.
        let normalized = match key {
            "port" | "alterId" => {
                if proxy.contains_key(key) && matches!(value, DynValue::Int(_)) {
                    continue;
                }
                DynValue::Int(collect_error(&mut errors, decode_int(&fields, key)))
            }
            _ => {
                if proxy.contains_key(key) && matches!(value, DynValue::String(_)) {
                    continue;
                }
                DynValue::String(collect_error(&mut errors, decode_text(&fields, key, key)))
            }
        };
        updates.push((key, normalized));
    }
    // `udp` belongs to individual protocol structs, not the embedded BasicOption.
    match kind.as_str() {
        "zerotier" => mahoro_outbound::outbound::zerotier_field_errors(&fields, &mut errors),
        "socks5" | "ss" | "ssr" | "vmess" | "vless" | "trojan" | "snell" | "anytls"
        | "gost-relay" | "trusttunnel" | "wireguard" | "easytier" | "masque" | "tailscale"
        | "naive" | "openvpn" => {
            collect_error(&mut errors, decode_flag(&fields, "udp", false));
        }
        _ => {}
    }
    for key in [
        "tfo",
        "mptcp",
        "interface-name",
        "routing-mark",
        "ip-version",
        "dialer-proxy",
    ] {
        let Some(value) = fields.get(key) else {
            continue;
        };
        if matches!(value, DynValue::Null) {
            continue;
        }
        let decoded = match key {
            "tfo" | "mptcp" => {
                DynValue::Bool(collect_error(&mut errors, decode_flag(&fields, key, false)))
            }
            "routing-mark" => DynValue::Int(collect_error(&mut errors, decode_int(&fields, key))),
            "ip-version"
                if matches!(
                    value,
                    DynValue::Bool(_) | DynValue::Map(_) | DynValue::Seq(_)
                ) =>
            {
                errors.push(format!(
                    "'ip-version' expected type 'constant.DNSPrefer', got unconvertible type '{}'",
                    go_kind(Some(value))
                ));
                continue;
            }
            _ if proxy.contains_key(key) && matches!(value, DynValue::String(_)) => continue,
            _ => DynValue::String(collect_error(&mut errors, decode_text(&fields, key, key))),
        };
        if !proxy.contains_key(key) || value != &decoded {
            updates.push((key, decoded));
        }
    }
    if !missing.is_empty() {
        missing.sort_unstable();
        errors.push(format!("'' has unset fields: {}", missing.join(", ")));
    }
    if !errors.is_empty() {
        return Err(format_diagnostic(&errors.join(",")).into_owned());
    }
    for (key, value) in updates {
        proxy.insert(key.to_owned(), value);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_precedes_name_and_required_field_checks() {
        for (text, expected) in [
            ("{type: 4}", "missing type"),
            ("{type: HTTP}", "unsupport proxy type: HTTP"),
            (
                "{type: ss, name: S}",
                "'' has unset fields: cipher, password, port, server",
            ),
            (
                "{type: vmess}",
                "'' has unset fields: alterId, cipher, name, port, server, uuid",
            ),
            (
                "{type: http, port: wrong, server: false, tfo: bad}",
                concat!(
                    "'server' expected type 'string', got unconvertible type 'bool',",
                    "cannot parse 'port' as int: strconv.ParseInt: parsing \"wrong\": invalid syntax,",
                    "'tfo' expected type 'bool', got unconvertible type 'string',",
                    "'' has unset fields: name",
                ),
            ),
        ] {
            let mut proxy = mahoro_common::yaml::from_str(text).unwrap();
            assert_eq!(prepare(&mut proxy).unwrap_err(), expected, "{text}");
        }
    }

    #[test]
    fn udp_errors_follow_protocol_fields_and_precede_basic_options() {
        let mut proxy = mahoro_common::yaml::from_str(
            "{type: socks5, server: false, port: 1080, UDP: true, udp: '1', tfo: []}",
        )
        .unwrap();
        assert_eq!(
            prepare(&mut proxy).unwrap_err(),
            concat!(
                "'server' expected type 'string', got unconvertible type 'bool',",
                "'udp' expected type 'bool', got unconvertible type 'string',",
                "'tfo' expected type 'bool', got unconvertible type '[]interface {}',",
                "'' has unset fields: name",
            )
        );
    }

    #[test]
    fn null_and_case_variants_are_distinct_from_unset_options() {
        let mut proxy = mahoro_common::yaml::from_str(
            "{type: http, Name: 123, Server: null, Port: '0x1bb', dialer_proxy: 0}",
        )
        .unwrap();
        prepare(&mut proxy).unwrap();
        assert_eq!(proxy["name"], DynValue::String("123".into()));
        assert_eq!(proxy["server"], DynValue::String(String::new()));
        assert_eq!(proxy["port"], DynValue::Int(443));
        assert_eq!(proxy["dialer-proxy"], DynValue::String("0".into()));
    }
}
