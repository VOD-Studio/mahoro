//! Recover ordered yaml.v3 field diagnostics after the typed decoder fails.
//! Valid configurations never pay for a second schema traversal.

use std::collections::HashMap;
use std::fmt::{self, Write};

use mahoro_common::{
    constant::{FindProcessMode, LogLevel, TunnelMode},
    yaml::{self, Spanned},
};
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::super::diagnostic::quote;

type Entry = (Spanned<String>, Spanned<Value>);

enum Value {
    Null,
    Scalar(&'static str, String),
    Sequence,
    Mapping(Vec<Entry>),
}

struct ReadValue;
impl<'de> Visitor<'de> for ReadValue {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a YAML field")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_str<E: de::Error>(self, s: &str) -> Result<Value, E> {
        Ok(Value::Scalar("str", s.to_owned()))
    }

    fn visit_bool<E>(self, b: bool) -> Result<Value, E> {
        Ok(Value::Scalar("bool", b.to_string()))
    }

    fn visit_i64<E>(self, i: i64) -> Result<Value, E> {
        Ok(Value::Scalar("int", i.to_string()))
    }

    fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
        Ok(Value::Scalar("int", n.to_string()))
    }

    // Above the signed/unsigned 64-bit integer domain the reference
    // resolver next tries a float. Keep the source digits for the preview.
    fn visit_i128<E>(self, n: i128) -> Result<Value, E> {
        let tag = if i64::try_from(n).is_ok() {
            "int"
        } else {
            "float"
        };
        Ok(Value::Scalar(tag, n.to_string()))
    }

    fn visit_u128<E>(self, n: u128) -> Result<Value, E> {
        let tag = if u64::try_from(n).is_ok() {
            "int"
        } else {
            "float"
        };
        Ok(Value::Scalar(tag, n.to_string()))
    }

    fn visit_f64<E>(self, n: f64) -> Result<Value, E> {
        Ok(Value::Scalar("float", n.to_string()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Value::Sequence)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut fields = Vec::new();
        while let Some(entry) = map.next_entry()? {
            fields.push(entry);
        }
        Ok(Value::Mapping(fields))
    }
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        input.deserialize_any(ReadValue)
    }
}

pub(super) fn diagnostic(input: &str) -> Option<String> {
    let root = yaml::diagnostic_fields::<Spanned<Value>>(input).ok()?;
    let mut messages = String::new();
    match check(input, &root, "config.RawConfig", &mut messages) {
        Err(message) => message.map(str::to_owned),
        Ok(()) if messages.is_empty() => None,
        Ok(()) => Some(format!("yaml: unmarshal errors:{messages}")),
    }
}

// yaml.v3 collects type mismatches, but stops immediately on errors reported
// by UnmarshalText. A duplicate key rejects its mapping before its children.
type Check = Result<(), Option<&'static str>>;

fn check(input: &str, node: &Spanned<Value>, expected: &str, messages: &mut String) -> Check {
    let tag = match &node.value {
        Value::Null => return Ok(()),
        Value::Mapping(entries) if expected.starts_with("config.Raw") => {
            if !duplicates(entries, messages)? {
                for (key, item) in entries {
                    if let Some(field) = field_type(expected, &key.value) {
                        check(input, item, field, messages)?;
                    }
                }
            }
            return Ok(());
        }
        Value::Mapping(_) if expected.starts_with("map[") => return Ok(()),
        Value::Mapping(_) => "map",
        Value::Sequence if expected.starts_with("[]") => return Ok(()),
        Value::Sequence => "seq",
        Value::Scalar(tag, value) => {
            match expected {
                "tunnel.TunnelMode" => {
                    TunnelMode::parse(value).map_err(|_| Some("invalid mode"))?;
                }
                "process.FindProcessMode" => {
                    FindProcessMode::parse(value).map_err(|_| Some("invalid find process mode"))?;
                }
                "log.LogLevel" => {
                    LogLevel::parse(value).map_err(|_| Some("invalid log-level"))?;
                }
                "constant.TUNStack" => {
                    super::super::tun::parse_stack(value).map_err(Some)?;
                }
                "constant.DNSMode" => {
                    super::parse_dns_mode(value).map_err(Some)?;
                }
                "constant.FilterMode" => {
                    super::parse_filter_mode(value).map_err(Some)?;
                }
                "string" => {}
                "bool" if *tag == "bool" || super::legacy_bool(value).is_some() => {}
                "int" if *tag == "int" && value.parse::<isize>().is_ok() => {}
                "int"
                    if *tag == "float"
                        && value
                            .parse::<f64>()
                            .is_ok_and(|n| super::integer::from_float(n).is_some()) => {}
                _ => {
                    let line = node.defined.line();
                    let value = if *tag == "str" {
                        value.as_str()
                    } else {
                        numeric_spelling(input, node).unwrap_or(value)
                    };
                    let preview = if value.len() > 10 {
                        format!("{}...", String::from_utf8_lossy(&value.as_bytes()[..7]))
                    } else {
                        value.to_owned()
                    };
                    write!(
                        messages,
                        "\n  line {line}: cannot unmarshal !!{tag} `{preview}` into {expected}"
                    )
                    .unwrap();
                }
            }
            return Ok(());
        }
    };
    let line = node.defined.line();
    write!(
        messages,
        "\n  line {line}: cannot unmarshal !!{tag} into {expected}"
    )
    .unwrap();
    Ok(())
}

// A typed visitor sees 255 for both 0xff and 255. Use the original token
// in diagnostics, including its prefix, underscores and exponent if present.
fn numeric_spelling<'a>(input: &'a str, node: &Spanned<Value>) -> Option<&'a str> {
    let span = node.defined.span();
    let start = usize::try_from(span.byte_offset()?).ok()?;
    let length = usize::try_from(span.byte_len()?).ok()?;
    input
        .get(start..start.checked_add(length)?)
        .filter(|s| !s.is_empty())
}

fn duplicates(fields: &[Entry], messages: &mut String) -> Result<bool, Option<&'static str>> {
    let mut seen = HashMap::<&str, Vec<usize>>::new();
    let mut duplicates = Vec::new();
    for (idx, (key, _)) in fields.iter().enumerate() {
        let earlier = seen.entry(&key.value).or_default();
        // Bound quadratic diagnostics on heavily duplicated untrusted input.
        if duplicates.len() + earlier.len() > 1024 {
            return Err(None);
        }
        duplicates.extend(earlier.iter().map(|&prev| (prev, idx)));
        earlier.push(idx);
    }
    duplicates.sort_unstable();
    for &(prev, idx) in &duplicates {
        let name = quote(&fields[prev].0.value);
        let (first, line) = (fields[prev].0.defined.line(), fields[idx].0.defined.line());
        write!(
            messages,
            "\n  line {line}: mapping key {name} already defined at line {first}"
        )
        .unwrap();
    }
    Ok(!duplicates.is_empty())
}

fn field_type(parent: &str, key: &str) -> Option<&'static str> {
    Some(match (parent, key) {
        ("config.RawConfig", "mode") => "tunnel.TunnelMode",
        ("config.RawConfig", "find-process-mode") => "process.FindProcessMode",
        ("config.RawConfig", "log-level") => "log.LogLevel",
        ("config.RawConfig", "dns") => "config.RawDNS",
        ("config.RawConfig", "tun") => "config.RawTun",
        ("config.RawConfig", "sniffer") => "config.RawSniffer",
        ("config.RawConfig", "proxies" | "listeners" | "proxy-groups") => {
            "[]map[string]interface {}"
        }
        ("config.RawConfig", "rule-providers" | "proxy-providers") => {
            "map[string]map[string]interface {}"
        }
        ("config.RawConfig", "rules" | "authentication") => "[]string",
        ("config.RawConfig", "sub-rules") => "map[string][]string",
        ("config.RawConfig", "hosts") => "map[string]interface {}",
        (
            "config.RawConfig",
            "port"
            | "socks-port"
            | "mixed-port"
            | "redir-port"
            | "tproxy-port"
            | "external-controller-routing-mark"
            | "geo-update-interval"
            | "keep-alive-idle"
            | "keep-alive-interval"
            | "routing-mark",
        ) => "int",
        (
            "config.RawConfig",
            "allow-lan" | "ipv6" | "unified-delay" | "inbound-mptcp" | "inbound-tfo"
            | "geo-auto-update" | "geodata-mode" | "tcp-concurrent" | "etag-support"
            | "disable-keep-alive",
        ) => "bool",
        (
            "config.RawConfig",
            "bind-address"
            | "external-controller"
            | "external-controller-tls"
            | "external-controller-pipe"
            | "external-controller-unix"
            | "secret"
            | "external-ui"
            | "external-ui-url"
            | "external-ui-name"
            | "external-doh-server"
            | "interface-name"
            | "global-client-fingerprint"
            | "global-ua"
            | "geodata-loader"
            | "geosite-matcher"
            | "ss-config"
            | "vmess-config",
        ) => "string",
        ("config.RawTun", "stack") => "constant.TUNStack",
        (
            "config.RawTun",
            "enable"
            | "auto-route"
            | "auto-detect-interface"
            | "auto-redirect"
            | "gso"
            | "strict-route"
            | "endpoint-independent-nat"
            | "disable-icmp-forwarding"
            | "recvmsgx"
            | "sendmsgx",
        ) => "bool",
        ("config.RawTun", "device" | "dns-mode") => "string",
        ("config.RawDNS", "enhanced-mode") => "constant.DNSMode",
        ("config.RawDNS", "fake-ip-filter-mode") => "constant.FilterMode",
        (
            "config.RawDNS",
            "enable"
            | "ipv6"
            | "respect-rules"
            | "use-hosts"
            | "use-system-hosts"
            | "prefer-h3"
            | "fake-ip-disable-mapping"
            | "direct-nameserver-follow-policy"
            | "fallback-lazy-query",
        ) => "bool",
        ("config.RawDNS", "fake-ip-ttl") => "int",
        ("config.RawDNS", "listen" | "fake-ip-range" | "fake-ip-range6") => "string",
        (
            "config.RawDNS",
            "nameserver"
            | "default-nameserver"
            | "fallback"
            | "fake-ip-filter"
            | "direct-nameserver"
            | "proxy-server-nameserver",
        ) => "[]string",
        (
            "config.RawSniffer",
            "enable" | "override-destination" | "force-dns-mapping" | "parse-pure-ip",
        ) => "bool",
        (
            "config.RawSniffer",
            "sniffing" | "force-domain" | "skip-domain" | "skip-src-address" | "skip-dst-address"
            | "port-whitelist",
        ) => "[]string",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::super::super::unmarshal_raw_config;

    #[test]
    fn reports_collection_types_in_field_order_and_at_anchor_locations() {
        for (input, expected) in [
            (
                "port: 0xffffffffffffffff",
                "line 1: cannot unmarshal !!int `0xfffff...` into int",
            ),
            (
                "port: 1.00e+50",
                "line 1: cannot unmarshal !!float `1.00e+50` into int",
            ),
            (
                "port: 18446744073709551616",
                "line 1: cannot unmarshal !!float `1844674...` into int",
            ),
            (
                "mode: []\nlog-level: {}",
                "line 1: cannot unmarshal !!seq into tunnel.TunnelMode\n  line 2: cannot unmarshal !!map into log.LogLevel",
            ),
            (
                "empty: &a []\ntun: {stack: *a}",
                "line 1: cannot unmarshal !!seq into constant.TUNStack",
            ),
            (
                "dns:\n  enhanced-mode:\n    bad: value",
                "line 3: cannot unmarshal !!map into constant.DNSMode",
            ),
            (
                "foo: &x {mode: []}\n<<: *x",
                "line 1: cannot unmarshal !!seq into tunnel.TunnelMode",
            ),
            (
                "mode: bad\nmode: global",
                "line 2: mapping key \"mode\" already defined at line 1",
            ),
            (
                "port: \"80\"\nallow-lan: 1",
                "line 1: cannot unmarshal !!str `80` into int\n  line 2: cannot unmarshal !!int `1` into bool",
            ),
            (
                "[direct]",
                "line 1: cannot unmarshal !!seq into config.RawConfig",
            ),
        ] {
            let error = unmarshal_raw_config(input.as_bytes()).unwrap_err();
            let expected = format!("yaml: unmarshal errors:\n  {expected}");
            assert_eq!(
                error.compatibility_diagnostic(),
                Some(expected.as_str()),
                "{input}: {error}"
            );
        }
    }

    #[test]
    fn custom_text_error_takes_precedence_over_collected_type_errors() {
        let error = unmarshal_raw_config(b"mode: []\nlog-level: oops").unwrap_err();
        assert_eq!(error.compatibility_diagnostic(), Some("invalid log-level"));
    }
}
