//! Positive capabilities, not a blacklist. This is deliberately stricter than
//! the weak, case/underscore-insensitive decoder used by ordinary profiles.

use std::fmt::Write as _;

use super::{Result, Value, diff, valid_value};

const SECTIONS: &[&str] = &[
    "proxies",
    "proxy-groups",
    "rules",
    "sub-rules",
    "mode",
    "unified-delay",
    "dns.nameserver",
];

// Only these fixed labels may appear in diagnostics. A YAML key can itself be
// a destination, subscription URL, password or terminal escape sequence.
pub(super) fn label(key: &str) -> &str {
    match key {
        "dns"
        | "hosts"
        | "ntp"
        | "tun"
        | "iptables"
        | "interface-name"
        | "routing-mark"
        | "port"
        | "socks-port"
        | "mixed-port"
        | "redir-port"
        | "tproxy-port"
        | "ss-config"
        | "vmess-config"
        | "tuic-server"
        | "listeners"
        | "tunnels"
        | "authentication"
        | "skip-auth-prefixes"
        | "lan-allowed-ips"
        | "lan-disallowed-ips"
        | "allow-lan"
        | "bind-address"
        | "external-controller"
        | "external-controller-unix"
        | "external-controller-pipe"
        | "external-controller-tls"
        | "external-controller-cors"
        | "external-controller-routing-mark"
        | "external-doh-server"
        | "secret"
        | "external-ui"
        | "external-ui-url"
        | "tls"
        | "mitm"
        | "http-engine"
        | "map-local"
        | "capture"
        | "rewrite"
        | "scripts"
        | "modules"
        | "proxy-providers"
        | "rule-providers"
        | "geox-url"
        | "geo-auto-update"
        | "profile"
        | "sniffer"
        | "log-level"
        | "ipv6"
        | "allow"
        | "patches"
        | "base"
        | "home" => key,
        _ if SECTIONS.contains(&key) => key,
        _ => "[redacted]",
    }
}

pub(super) fn import(
    profile: &mut Value,
    source: Value,
    grants: &Value,
    report: &mut String,
) -> Result<()> {
    let (Value::Map(base), Value::Map(mut source)) = (profile, source) else {
        return Err("expected profile mappings".into());
    };
    let Value::Seq(grants) = grants else {
        return Err("allow must be a non-empty list".into());
    };
    let mut allowed = Vec::new();
    for grant in grants {
        let Value::String(key) = grant else {
            return Err("expected an exact field name in allow".into());
        };
        let key = key.as_str();
        if (!SECTIONS.contains(&key) && key != "proxy-groups.url") || allowed.contains(&key) {
            return Err("unknown or duplicate grant; see compose --help".into());
        }
        allowed.push(key);
    }
    let probe_urls = allowed.contains(&"proxy-groups.url");
    if allowed.is_empty() || (probe_urls && !allowed.contains(&"proxy-groups")) {
        return Err("allow must select at least one section; URLs require proxy-groups".into());
    }
    for &key in &allowed {
        if key == "proxy-groups.url" {
            continue;
        }
        let (target, incoming, leaf) = if key == "dns.nameserver" {
            let Some(Value::Map(dns)) = source.get_mut("dns") else {
                return Err("missing granted source dns mapping".into());
            };
            let Some(Value::Map(local)) = base.get_mut("dns") else {
                return Err("dns.nameserver requires an existing base dns mapping".into());
            };
            (local, dns, "nameserver")
        } else {
            (&mut *base, &mut source, key)
        };
        let value = incoming
            .shift_remove(leaf)
            .ok_or_else(|| format!("missing granted source field: {key}"))?;
        validate(key, &value, probe_urls)?;
        write!(report, "source {key}: ").unwrap();
        diff(report, target.get(leaf), Some(&value));
        target.insert(leaf.to_owned(), value);
    }
    let mut unknown = 0;
    for (key, value) in source {
        let reason = if SECTIONS.contains(&key.as_str()) {
            "no grant"
        } else if key == "dns" && allowed.contains(&"dns.nameserver") {
            if matches!(value, Value::Map(fields) if fields.is_empty()) {
                continue;
            }
            "only dns.nameserver granted"
        } else if matches!(key.as_str(), "proxy-providers" | "rule-providers") {
            "imports are local-only"
        } else if label(&key) == "[redacted]" {
            unknown += 1;
            continue;
        } else {
            "local-only"
        };
        writeln!(report, "withheld source {key}: {reason}").unwrap();
    }
    if unknown != 0 {
        writeln!(
            report,
            "withheld {unknown} other source fields: not allowlisted"
        )
        .unwrap();
    }
    Ok(())
}

fn validate(key: &str, value: &Value, probe_urls: bool) -> Result<()> {
    if !valid_value(value) {
        return Err(format!("denied null or literal merge key in source {key}"));
    }
    let valid = match (key, value) {
        ("proxies" | "proxy-groups", Value::Seq(items)) => {
            for (i, item) in items.iter().enumerate() {
                let safe = if key == "proxies" {
                    proxy(item)
                } else {
                    group(item, probe_urls)
                };
                if !safe {
                    return Err(format!(
                        "denied source {key}[{i}]: unsafe or unsupported type, option or resource"
                    ));
                }
            }
            true
        }
        ("rules", _) => rules(value),
        ("sub-rules", Value::Map(chains)) => chains.len() <= 64 && chains.values().all(rules),
        ("mode", Value::String(_)) | ("unified-delay", Value::Bool(_)) => true,
        ("dns.nameserver", _) => strings(value),
        _ => false,
    };
    if !valid {
        return Err(format!("invalid or unsupported source {key}"));
    }
    Ok(())
}

fn strings(value: &Value) -> bool {
    matches!(value, Value::Seq(items) if items.iter().all(|item| matches!(item, Value::String(_))))
}

fn rules(value: &Value) -> bool {
    // Logic rules and named chains recurse in the compatibility parser. Keep
    // complexity bounded before invoking it, including in discarded patches.
    matches!(value, Value::Seq(items) if items.iter().all(|item| {
        matches!(item, Value::String(line) if line.matches('(').take(65).count() <= 64)
    }))
}

fn scalar(value: &Value) -> bool {
    matches!(
        value,
        Value::String(_) | Value::Int(_) | Value::Uint(_) | Value::Bool(_)
    )
}

fn group(item: &Value, probe_urls: bool) -> bool {
    let Value::Map(fields) = item else {
        return false;
    };
    fields.iter().all(|(key, value)| match key.as_str() {
        "type" => matches!(value, Value::String(kind) if matches!(kind.as_str(),
            "select" | "url-test" | "load-balance" | "fallback" | "smart")),
        "proxies" | "use" => strings(value),
        "url" => {
            probe_urls
                && matches!(value, Value::String(url) if
            url.starts_with("https://") || url.starts_with("http://"))
        }
        "name" | "default-selected" | "strategy" | "hash-key" | "empty-fallback"
        | "expected-status" | "lazy" | "disable-udp" | "hidden" | "tolerance"
        | "max-failed-times" => scalar(value),
        "interval" | "timeout" => matches!(value, Value::Int(1..=86400) | Value::Uint(1..=86400)),
        _ => false,
    })
}

fn proxy(item: &Value) -> bool {
    let Value::Map(fields) = item else {
        return false;
    };
    fields.iter().all(|(key, value)| match key.as_str() {
        "type" => matches!(value, Value::String(kind) if matches!(kind.as_str(),
            "http" | "socks5" | "ss" | "ssr" | "trojan" | "vmess" | "vless" | "snell"
            | "hysteria2" | "tuic" | "anytls" | "direct" | "reject")),
        "name"
        | "server"
        | "port"
        | "username"
        | "password"
        | "uuid"
        | "token"
        | "psk"
        | "version"
        | "cipher"
        | "alterId"
        | "protocol"
        | "protocol-param"
        | "obfs"
        | "obfs-param"
        | "obfs-password"
        | "udp"
        | "udp-over-tcp"
        | "udp-relay-mode"
        | "udp-over-tcp-version"
        | "packet-encoding"
        | "xudp"
        | "flow"
        | "tls"
        | "sni"
        | "servername"
        | "client-fingerprint"
        | "fingerprint"
        | "ip-version"
        | "tfo"
        | "mptcp"
        | "up"
        | "down"
        | "congestion-controller" => scalar(value),
        "network" => matches!(value, Value::String(network) if matches!(network.as_str(),
            "tcp" | "ws" | "grpc" | "h2" | "http")),
        "skip-cert-verify" => matches!(value, Value::Bool(false)),
        "alpn" => strings(value),
        "reality-opts" | "grpc-opts" | "ws-opts" | "h2-opts" | "http-opts" => transport(key, value),
        _ => false,
    })
}

fn transport(kind: &str, value: &Value) -> bool {
    let Value::Map(options) = value else {
        return false;
    };
    options
        .iter()
        .all(|(key, value)| match (kind, key.as_str()) {
            ("reality-opts", "public-key" | "short-id")
            | ("grpc-opts", "grpc-service-name")
            | ("ws-opts", "path" | "max-early-data" | "early-data-header-name")
            | ("h2-opts", "path")
            | ("http-opts", "method") => scalar(value),
            ("h2-opts", "host") | ("http-opts", "path") => strings(value),
            ("ws-opts" | "http-opts", "headers") => matches!(value, Value::Map(headers) if
            headers.iter().all(|(key, value)| key.eq_ignore_ascii_case("host")
                && (matches!(value, Value::String(_)) || strings(value)))),
            _ => false,
        })
}
