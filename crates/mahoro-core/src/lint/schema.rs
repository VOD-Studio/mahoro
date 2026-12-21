//! Schema lint pass: unknown, misplaced, and unsupported configuration options.

use std::collections::HashSet;

use super::yaml_ast::{YamlNode, normalize_proxy_key, span_location};
use super::{Finding, Severity};

const ROOT_KEYS: &[&str] = &[
    "port",
    "socks-port",
    "redir-port",
    "tproxy-port",
    "mixed-port",
    "ss-config",
    "vmess-config",
    "inbound-tfo",
    "inbound-mptcp",
    "authentication",
    "skip-auth-prefixes",
    "lan-allowed-ips",
    "lan-disallowed-ips",
    "allow-lan",
    "bind-address",
    "mode",
    "unified-delay",
    "log-level",
    "ipv6",
    "external-controller",
    "external-controller-routing-mark",
    "external-controller-pipe",
    "external-controller-unix",
    "external-controller-tls",
    "external-controller-cors",
    "external-ui",
    "external-ui-url",
    "external-ui-name",
    "external-doh-server",
    "secret",
    "interface-name",
    "routing-mark",
    "tunnels",
    "geo-auto-update",
    "geo-update-interval",
    "geodata-mode",
    "geodata-loader",
    "geosite-matcher",
    "tcp-concurrent",
    "find-process-mode",
    "global-client-fingerprint",
    "global-ua",
    "etag-support",
    "keep-alive-idle",
    "keep-alive-interval",
    "disable-keep-alive",
    "proxy-providers",
    "rule-providers",
    "proxies",
    "proxy-groups",
    "rules",
    "sub-rules",
    "listeners",
    "hosts",
    "dns",
    "ntp",
    "tun",
    "tuic-server",
    "iptables",
    "experimental",
    "profile",
    "geox-url",
    "sniffer",
    "tls",
    "mitm",
    "http-engine",
    "rewrite",
    "map-local",
    "capture",
    "scripts",
    "modules",
    "connection-trace",
    "clash-for-android",
];

const DNS_KEYS: &[&str] = &[
    "enable",
    "prefer-h3",
    "ipv6",
    "ipv6-timeout",
    "use-hosts",
    "use-system-hosts",
    "respect-rules",
    "nameserver",
    "fallback",
    "fallback-filter",
    "fallback-lazy-query",
    "listen",
    "listen-routing-mark",
    "enhanced-mode",
    "fake-ip-range",
    "fake-ip-range6",
    "fake-ip-filter",
    "fake-ip-filter-mode",
    "fake-ip-disable-mapping",
    "fake-ip-ttl",
    "default-nameserver",
    "cache-algorithm",
    "cache-max-size",
    "nameserver-policy",
    "proxy-server-nameserver",
    "proxy-server-nameserver-policy",
    "direct-nameserver",
    "direct-nameserver-follow-policy",
];

const FALLBACK_FILTER_KEYS: &[&str] = &["geoip", "geoip-code", "ipcidr", "domain", "geosite"];

const TUN_KEYS: &[&str] = &[
    "enable",
    "device",
    "stack",
    "dns-mode",
    "dns-hijack",
    "auto-route",
    "auto-detect-interface",
    "mtu",
    "gso",
    "gso-max-size",
    "inet6-address",
    "iproute2-table-index",
    "iproute2-rule-index",
    "auto-redirect",
    "auto-redirect-input-mark",
    "auto-redirect-output-mark",
    "auto-redirect-iproute2-fallback-rule-index",
    "loopback-address",
    "strict-route",
    "route-address",
    "route-address-set",
    "route-exclude-address",
    "route-exclude-address-set",
    "include-interface",
    "exclude-interface",
    "include-uid",
    "include-uid-range",
    "exclude-uid",
    "exclude-uid-range",
    "exclude-src-port",
    "exclude-src-port-range",
    "exclude-dst-port",
    "exclude-dst-port-range",
    "include-android-user",
    "include-package",
    "exclude-package",
    "include-mac-address",
    "exclude-mac-address",
    "endpoint-independent-nat",
    "udp-timeout",
    "icmp-timeout",
    "disable-icmp-forwarding",
    "congestion-controller",
    "file-descriptor",
    "inet4-route-address",
    "inet6-route-address",
    "inet4-route-exclude-address",
    "inet6-route-exclude-address",
    "recvmsgx",
    "sendmsgx",
    "processors-per-channel",
];

const SNIFFER_KEYS: &[&str] = &[
    "enable",
    "override-destination",
    "sniffing",
    "force-domain",
    "skip-src-address",
    "skip-dst-address",
    "skip-domain",
    "port-whitelist",
    "force-dns-mapping",
    "parse-pure-ip",
    "sniff",
];

const SNIFF_PROTO_KEYS: &[&str] = &["ports", "override-destination"];

const TLS_KEYS: &[&str] = &[
    "certificate",
    "private-key",
    "client-auth-type",
    "client-auth-cert",
    "ech-key",
    "custom-certifactes",
    "custom-certificates",
];

const NTP_KEYS: &[&str] = &[
    "enable",
    "server",
    "port",
    "interval",
    "dialer-proxy",
    "write-to-system",
];

const IPTABLES_KEYS: &[&str] = &["enable", "inbound-interface", "bypass", "dns-redirect"];

const EXPERIMENTAL_KEYS: &[&str] = &[
    "fingerprints",
    "quic-go-disable-gso",
    "quic-go-disable-ecn",
    "dialer-ip4p-convert",
];

const PROFILE_KEYS: &[&str] = &["store-selected", "store-fake-ip"];

const GEOX_URL_KEYS: &[&str] = &["geoip", "mmdb", "asn", "geosite"];

const TUIC_SERVER_KEYS: &[&str] = &[
    "enable",
    "listen",
    "token",
    "users",
    "certificate",
    "private-key",
    "client-auth-type",
    "client-auth-cert",
    "ech-key",
    "congestion-controller",
    "max-idle-time",
    "authentication-timeout",
    "alpn",
    "max-udp-relay-packet-size",
    "cwnd",
    "bbr-profile",
];

const CORS_KEYS: &[&str] = &["allow-origins", "allow-private-network"];
const CFA_KEYS: &[&str] = &["append-system-dns"];

const MITM_KEYS: &[&str] = &[
    "enable",
    "ca-cert",
    "ca-key",
    "ca-p12",
    "ca-passphrase",
    "hostname",
    "ports",
    "h2",
    "quic-downgrade",
    "skip-cert-verify",
    "client-fingerprint",
    "auto-bypass-on-pinning",
];

const HTTP_ENGINE_KEYS: &[&str] = &["enable", "hostname", "ports", "max-body-size"];

const REWRITE_KEYS: &[&str] = &[
    "id",
    "name",
    "tag",
    "enabled",
    "match",
    "method",
    "status",
    "content-type",
    "action",
    "target",
    "op",
    "header",
    "value",
    "pattern",
    "regex",
    "find",
    "replacement",
    "max-body-size",
];

const MAP_LOCAL_KEYS: &[&str] = &[
    "id",
    "name",
    "tag",
    "enabled",
    "match",
    "method",
    "path",
    "body",
    "body-base64",
    "status",
    "content-type",
    "headers",
    "url-prefix",
];

const CAPTURE_KEYS: &[&str] = &[
    "enable",
    "recording",
    "max-entries",
    "max-memory",
    "max-body-size",
    "max-ws-frames",
    "hostname",
    "include-plaintext",
    "redact-headers",
];

const SCRIPT_KEYS: &[&str] = &[
    "name",
    "type",
    "enabled",
    "match",
    "cron",
    "event",
    "script-path",
    "code",
    "sha256",
    "compat",
    "argument",
    "timeout-ms",
    "timeout",
    "requires-body",
    "max-size",
    "binary-body-mode",
];

const MODULE_KEYS: &[&str] = &[
    "name",
    "path",
    "url",
    "enabled",
    "interval",
    "sha256",
    "arguments",
    "format",
];

const CONNECTION_TRACE_KEYS: &[&str] = &[
    "enable",
    "max-events-per-flow",
    "max-bytes-per-flow",
    "max-flows",
    "max-total-bytes",
    "retention-ttl-ms",
    "max-active-lifetime-ms",
];

const PROXY_PROVIDER_KEYS: &[&str] = &[
    "type",
    "path",
    "url",
    "proxy",
    "interval",
    "filter",
    "exclude-filter",
    "exclude-type",
    "dialer-proxy",
    "size-limit",
    "payload",
    "age-secret-key",
    "health-check",
    "override",
    "header",
];

const PROXY_PROVIDER_HEALTH_KEYS: &[&str] = &[
    "enable",
    "url",
    "interval",
    "timeout",
    "lazy",
    "expected-status",
];

const PROXY_PROVIDER_OVERRIDE_KEYS: &[&str] = &[
    "tfo",
    "mptcp",
    "udp",
    "udp-over-tcp",
    "up",
    "down",
    "dialer-proxy",
    "skip-cert-verify",
    "name-cert-verify",
    "interface-name",
    "routing-mark",
    "ip-version",
    "additional-prefix",
    "additional-suffix",
    "proxy-name",
    "override-expr",
];

const RULE_PROVIDER_KEYS: &[&str] = &[
    "type",
    "behavior",
    "path",
    "url",
    "proxy",
    "format",
    "interval",
    "size-limit",
    "payload",
    "header",
    "path-in-bundle",
];

const PROXY_GROUP_KEYS: &[&str] = &[
    "name",
    "type",
    "proxies",
    "use",
    "url",
    "interval",
    "timeout",
    "max-failed-times",
    "empty-fallback",
    "lazy",
    "disable-udp",
    "filter",
    "exclude-filter",
    "exclude-type",
    "expected-status",
    "include-all",
    "include-all-proxies",
    "include-all-providers",
    "hidden",
    "icon",
    "default-selected",
    "tolerance",
    "strategy",
    "hash-key",
    "interface-name",
    "routing-mark",
];

const TUNNEL_MAPPING_KEYS: &[&str] = &["network", "address", "target", "proxy"];

/// Legacy/client-only root keys ignored or removed by Mihomo/Mahoro.
const UNSUPPORTED_ROOT_KEYS: &[(&str, &str)] = &[
    (
        "script",
        "Legacy top-level `script` routing is unsupported in Mihomo/Mahoro; use `rules` and `sub-rules` (or `scripts` for HTTP MITM scripting).",
    ),
    (
        "cfw-bypass",
        "`cfw-bypass` is a Clash for Windows client setting and is ignored by the Mahoro kernel.",
    ),
    (
        "cfw-latency-url",
        "`cfw-latency-url` is a Clash for Windows client setting and is ignored by the Mahoro kernel.",
    ),
    (
        "cfw-latency-timeout",
        "`cfw-latency-timeout` is a Clash for Windows client setting and is ignored by the Mahoro kernel.",
    ),
    (
        "cfw-conn-break-strategy",
        "`cfw-conn-break-strategy` is a Clash for Windows client setting and is ignored by the Mahoro kernel.",
    ),
    (
        "proxy-group",
        "`proxy-group` is not recognized; Mihomo/Mahoro expects `proxy-groups`.",
    ),
    (
        "rule",
        "`rule` is not recognized; Mihomo/Mahoro expects `rules`.",
    ),
];

/// Runs schema option checks over the spanned YAML root node.
pub(crate) fn check_schema(
    root: &YamlNode,
    anchor_keys: &HashSet<String>,
    findings: &mut Vec<Finding>,
) {
    let Some(entries) = root.as_map() else {
        return;
    };

    for (key_spanned, val_spanned) in entries {
        let key = key_spanned.value.as_str();
        let loc = span_location(key_spanned);

        if ROOT_KEYS.contains(&key) {
            check_root_section(key, &val_spanned.value, findings);
            continue;
        }

        // Top-level YAML anchor holders (e.g. `p: &base`) are an idiomatic Clash/mihomo pattern.
        if anchor_keys.contains(key) {
            continue;
        }

        if let Some((_, reason)) = UNSUPPORTED_ROOT_KEYS.iter().find(|(k, _)| *k == key) {
            findings.push(Finding {
                code: "config.unsupported-option".to_owned(),
                severity: Severity::Warning,
                path: key.to_owned(),
                location: loc,
                message: format!("unsupported top-level option `{key}`"),
                explanation: (*reason).to_owned(),
                related: Vec::new(),
            });
            continue;
        }

        if let Some(target_section) = misplaced_root_target(key) {
            findings.push(Finding {
                code: "config.misplaced-option".to_owned(),
                severity: Severity::Warning,
                path: key.to_owned(),
                location: loc,
                message: format!("option `{key}` is misplaced at top level"),
                explanation: format!(
                    "`{key}` belongs under `{target_section}.{key}` rather than at the top level and will be ignored here."
                ),
                related: Vec::new(),
            });
            continue;
        }

        let suggestion = suggest_key(key, ROOT_KEYS);
        let explanation = match suggestion {
            Some(best) => format!(
                "Top-level option `{key}` is not recognized by Mahoro and is ignored at runtime. Did you mean `{best}`? (If this key is only a YAML template, attach a YAML anchor such as `&{key}`.)"
            ),
            None => format!(
                "Top-level option `{key}` is not recognized by Mahoro and is ignored at runtime. (If this key is only a YAML template, attach a YAML anchor such as `&{key}`.)"
            ),
        };
        findings.push(Finding {
            code: "config.unknown-option".to_owned(),
            severity: Severity::Warning,
            path: key.to_owned(),
            location: loc,
            message: format!("unknown top-level option `{key}`"),
            explanation,
            related: Vec::new(),
        });
    }
}

fn check_root_section(key: &str, value: &YamlNode, findings: &mut Vec<Finding>) {
    match key {
        "dns" => check_dns_section(value, findings),
        "tun" => check_tun_section(value, findings),
        "sniffer" => check_sniffer_section(value, findings),
        "tls" => check_exact_map("tls", value, TLS_KEYS, |_| None, findings),
        "ntp" => check_exact_map("ntp", value, NTP_KEYS, |_| None, findings),
        "iptables" => check_exact_map("iptables", value, IPTABLES_KEYS, |_| None, findings),
        "experimental" => check_experimental_section(value, findings),
        "profile" => check_exact_map("profile", value, PROFILE_KEYS, |_| None, findings),
        "geox-url" => check_exact_map("geox-url", value, GEOX_URL_KEYS, |_| None, findings),
        "tuic-server" => {
            check_exact_map("tuic-server", value, TUIC_SERVER_KEYS, |_| None, findings);
        }
        "external-controller-cors" => {
            check_exact_map(
                "external-controller-cors",
                value,
                CORS_KEYS,
                |_| None,
                findings,
            );
        }
        "clash-for-android" => {
            check_exact_map("clash-for-android", value, CFA_KEYS, |_| None, findings);
        }
        "mitm" => check_exact_map("mitm", value, MITM_KEYS, |_| None, findings),
        "http-engine" => {
            check_exact_map("http-engine", value, HTTP_ENGINE_KEYS, |_| None, findings);
        }
        "capture" => check_exact_map("capture", value, CAPTURE_KEYS, |_| None, findings),
        "rewrite" => check_seq_of_maps("rewrite", value, REWRITE_KEYS, findings),
        "map-local" => check_seq_of_maps("map-local", value, MAP_LOCAL_KEYS, findings),
        "scripts" => check_seq_of_maps("scripts", value, SCRIPT_KEYS, findings),
        "modules" => check_seq_of_maps("modules", value, MODULE_KEYS, findings),
        "connection-trace" => check_exact_map(
            "connection-trace",
            value,
            CONNECTION_TRACE_KEYS,
            |_| None,
            findings,
        ),
        "proxy-providers" => check_proxy_providers(value, findings),
        "rule-providers" => check_rule_providers(value, findings),
        "proxy-groups" => check_proxy_groups(value, findings),
        "proxies" => check_proxies(value, findings),
        "tunnels" => check_tunnels(value, findings),
        "geodata-loader" => {
            if let Some(loader) = value.as_str()
                && !loader.is_empty()
                && !matches!(
                    loader.to_ascii_lowercase().as_str(),
                    "standard" | "memconservative" | "memc"
                )
            {
                findings.push(Finding {
                    code: "config.unsupported-option".to_owned(),
                    severity: Severity::Warning,
                    path: "geodata-loader".to_owned(),
                    location: None,
                    message: format!("unsupported `geodata-loader` value `{loader}`"),
                    explanation: "Valid `geodata-loader` values are `standard` or `memconservative` (`memc`); unknown values fall back to the default loader.".to_owned(),
                    related: Vec::new(),
                });
            }
        }
        "geosite-matcher" => {
            if let Some(matcher) = value.as_str()
                && !matcher.is_empty()
                && !matches!(matcher.to_ascii_lowercase().as_str(), "succinct" | "mph")
            {
                findings.push(Finding {
                    code: "config.unsupported-option".to_owned(),
                    severity: Severity::Warning,
                    path: "geosite-matcher".to_owned(),
                    location: None,
                    message: format!("unsupported `geosite-matcher` value `{matcher}`"),
                    explanation: "Valid `geosite-matcher` values are `succinct` or `mph`; unknown values fall back to `succinct`.".to_owned(),
                    related: Vec::new(),
                });
            }
        }
        _ => {}
    }
}

fn check_dns_section(value: &YamlNode, findings: &mut Vec<Finding>) {
    let Some(entries) = value.as_map() else {
        return;
    };
    for (k, v) in entries {
        let key = k.value.as_str();
        let path = format!("dns.{key}");
        let loc = span_location(k);
        if DNS_KEYS.contains(&key) {
            if key == "fallback-filter" {
                check_exact_map(
                    "dns.fallback-filter",
                    &v.value,
                    FALLBACK_FILTER_KEYS,
                    |k| {
                        if DNS_KEYS.contains(&k) {
                            Some(format!("dns.{k}"))
                        } else {
                            None
                        }
                    },
                    findings,
                );
            } else if key == "cache-algorithm"
                && let Some(algo) = v.value.as_str()
                && !algo.is_empty()
                && !matches!(algo.to_ascii_lowercase().as_str(), "lru" | "arc")
            {
                findings.push(Finding {
                    code: "config.unsupported-option".to_owned(),
                    severity: Severity::Warning,
                    path,
                    location: span_location(v).or(loc),
                    message: format!("unsupported `dns.cache-algorithm` value `{algo}`"),
                    explanation:
                        "Supported `dns.cache-algorithm` values are `lru` and `arc` (or empty for default)."
                            .to_owned(),
                    related: Vec::new(),
                });
            }
            continue;
        }
        if FALLBACK_FILTER_KEYS.contains(&key) {
            findings.push(Finding {
                code: "config.misplaced-option".to_owned(),
                severity: Severity::Warning,
                path,
                location: loc,
                message: format!("option `{key}` is misplaced under `dns`"),
                explanation: format!(
                    "`{key}` belongs under `dns.fallback-filter.{key}`, not directly under `dns`, so it is ignored here."
                ),
                related: Vec::new(),
            });
            continue;
        }
        if ROOT_KEYS.contains(&key) {
            findings.push(Finding {
                code: "config.misplaced-option".to_owned(),
                severity: Severity::Warning,
                path,
                location: loc,
                message: format!("option `{key}` is misplaced under `dns`"),
                explanation: format!(
                    "`{key}` is a top-level configuration option, not a `dns` key, so it is ignored here."
                ),
                related: Vec::new(),
            });
            continue;
        }
        emit_unknown_key(&path, "dns", key, DNS_KEYS, loc, findings);
    }
}

fn check_tun_section(value: &YamlNode, findings: &mut Vec<Finding>) {
    let Some(entries) = value.as_map() else {
        return;
    };
    for (k, v) in entries {
        let key = k.value.as_str();
        let path = format!("tun.{key}");
        let loc = span_location(k);
        if TUN_KEYS.contains(&key) {
            if key == "dns-mode"
                && let Some(mode) = v.value.as_str()
                && !matches!(mode, "" | "disabled" | "native" | "hijack")
            {
                findings.push(Finding {
                    code: "config.unsupported-option".to_owned(),
                    severity: Severity::Error,
                    path,
                    location: span_location(v).or(loc),
                    message: format!("unsupported `tun.dns-mode` value `{mode}`"),
                    explanation:
                        "Valid `tun.dns-mode` values are `disabled`, `native`, `hijack`, or empty."
                            .to_owned(),
                    related: Vec::new(),
                });
            }
            continue;
        }
        if key == "inet4-address" {
            findings.push(Finding {
                code: "config.unsupported-option".to_owned(),
                severity: Severity::Warning,
                path,
                location: loc,
                message: "`tun.inet4-address` is ignored on top-level `tun`".to_owned(),
                explanation: "Mihomo/Mahoro derives the top-level TUN IPv4 address from `dns.fake-ip-range` (`inet4-address` is only used on named `listeners` entries with `type: tun`).".to_owned(),
                related: Vec::new(),
            });
            continue;
        }
        if IPTABLES_KEYS.contains(&key) && key != "enable" {
            findings.push(Finding {
                code: "config.misplaced-option".to_owned(),
                severity: Severity::Warning,
                path,
                location: loc,
                message: format!("option `{key}` is misplaced under `tun`"),
                explanation: format!("`{key}` belongs under `iptables.{key}`, not `tun`."),
                related: Vec::new(),
            });
            continue;
        }
        emit_unknown_key(&path, "tun", key, TUN_KEYS, loc, findings);
    }
}

fn check_sniffer_section(value: &YamlNode, findings: &mut Vec<Finding>) {
    let Some(entries) = value.as_map() else {
        return;
    };
    for (k, v) in entries {
        let key = k.value.as_str();
        let path = format!("sniffer.{key}");
        let loc = span_location(k);
        if SNIFFER_KEYS.contains(&key) {
            if key == "sniff"
                && let Some(protos) = v.value.as_map()
            {
                for (pk, pv) in protos {
                    let proto = pk.value.as_str();
                    let proto_path = format!("sniffer.sniff.{proto}");
                    if !matches!(proto.to_ascii_uppercase().as_str(), "HTTP" | "TLS" | "QUIC") {
                        findings.push(Finding {
                            code: "config.unsupported-option".to_owned(),
                            severity: Severity::Warning,
                            path: proto_path.clone(),
                            location: span_location(pk),
                            message: format!("unsupported sniffer protocol `{proto}`"),
                            explanation:
                                "Supported `sniffer.sniff` protocol keys are `HTTP`, `TLS`, and `QUIC`."
                                    .to_owned(),
                            related: Vec::new(),
                        });
                    }
                    check_exact_map(&proto_path, &pv.value, SNIFF_PROTO_KEYS, |_| None, findings);
                }
            }
            continue;
        }
        if key == "ports" {
            findings.push(Finding {
                code: "config.misplaced-option".to_owned(),
                severity: Severity::Warning,
                path,
                location: loc,
                message: "option `ports` is misplaced under `sniffer`".to_owned(),
                explanation: "Use `sniffer.port-whitelist` at the sniffer level, or `sniffer.sniff.<HTTP|TLS|QUIC>.ports` per protocol.".to_owned(),
                related: Vec::new(),
            });
            continue;
        }
        emit_unknown_key(&path, "sniffer", key, SNIFFER_KEYS, loc, findings);
    }
}

fn check_experimental_section(value: &YamlNode, findings: &mut Vec<Finding>) {
    let Some(entries) = value.as_map() else {
        return;
    };
    for (k, _) in entries {
        let key = k.value.as_str();
        let path = format!("experimental.{key}");
        let loc = span_location(k);
        if EXPERIMENTAL_KEYS.contains(&key) {
            continue;
        }
        if key == "ignore-resolve-fail" {
            findings.push(Finding {
                code: "config.unsupported-option".to_owned(),
                severity: Severity::Warning,
                path,
                location: loc,
                message: "unsupported option `experimental.ignore-resolve-fail`".to_owned(),
                explanation: "`experimental.ignore-resolve-fail` is a legacy option that is ignored by Mihomo/Mahoro.".to_owned(),
                related: Vec::new(),
            });
            continue;
        }
        emit_unknown_key(&path, "experimental", key, EXPERIMENTAL_KEYS, loc, findings);
    }
}

fn check_proxy_providers(value: &YamlNode, findings: &mut Vec<Finding>) {
    let Some(providers) = value.as_map() else {
        return;
    };
    for (name_node, def_node) in providers {
        let name = name_node.value.as_str();
        let prefix = format!("proxy-providers.{name}");
        let Some(entries) = def_node.value.as_map() else {
            continue;
        };
        for (k, v) in entries {
            let key = k.value.as_str();
            let lower = key.to_ascii_lowercase();
            let path = format!("{prefix}.{key}");
            let loc = span_location(k);
            if PROXY_PROVIDER_KEYS.contains(&lower.as_str()) {
                if lower == "health-check" {
                    check_ci_map(
                        &path,
                        &v.value,
                        PROXY_PROVIDER_HEALTH_KEYS,
                        |_| None,
                        findings,
                    );
                } else if lower == "override" {
                    check_ci_map(
                        &path,
                        &v.value,
                        PROXY_PROVIDER_OVERRIDE_KEYS,
                        |_| None,
                        findings,
                    );
                }
                continue;
            }
            if matches!(lower.as_str(), "behavior" | "format") {
                findings.push(Finding {
                    code: "config.misplaced-option".to_owned(),
                    severity: Severity::Warning,
                    path,
                    location: loc,
                    message: format!("option `{key}` is misplaced under `{prefix}`"),
                    explanation: format!(
                        "`{key}` belongs on `rule-providers`, not `proxy-providers`, and is ignored here."
                    ),
                    related: Vec::new(),
                });
                continue;
            }
            if lower == "proxies" {
                findings.push(Finding {
                    code: "config.misplaced-option".to_owned(),
                    severity: Severity::Warning,
                    path,
                    location: loc,
                    message: format!("option `{key}` is misplaced under `{prefix}`"),
                    explanation: "Inline proxy providers use `payload`, while `proxies` belongs in `proxy-groups`.".to_owned(),
                    related: Vec::new(),
                });
                continue;
            }
            emit_unknown_key(&path, &prefix, key, PROXY_PROVIDER_KEYS, loc, findings);
        }
    }
}

fn check_rule_providers(value: &YamlNode, findings: &mut Vec<Finding>) {
    let Some(providers) = value.as_map() else {
        return;
    };
    for (name_node, def_node) in providers {
        let name = name_node.value.as_str();
        let prefix = format!("rule-providers.{name}");
        let Some(entries) = def_node.value.as_map() else {
            continue;
        };
        for (k, _) in entries {
            let key = k.value.as_str();
            let lower = key.to_ascii_lowercase();
            let path = format!("{prefix}.{key}");
            let loc = span_location(k);
            if RULE_PROVIDER_KEYS.contains(&lower.as_str()) {
                continue;
            }
            if matches!(
                lower.as_str(),
                "health-check"
                    | "override"
                    | "filter"
                    | "exclude-filter"
                    | "exclude-type"
                    | "dialer-proxy"
            ) {
                findings.push(Finding {
                    code: "config.misplaced-option".to_owned(),
                    severity: Severity::Warning,
                    path,
                    location: loc,
                    message: format!("option `{key}` is misplaced under `{prefix}`"),
                    explanation: format!(
                        "`{key}` belongs on `proxy-providers`, not `rule-providers`, and is ignored here."
                    ),
                    related: Vec::new(),
                });
                continue;
            }
            emit_unknown_key(&path, &prefix, key, RULE_PROVIDER_KEYS, loc, findings);
        }
    }
}

fn check_proxy_groups(value: &YamlNode, findings: &mut Vec<Finding>) {
    let Some(items) = value.as_seq() else {
        return;
    };
    for (idx, item) in items.iter().enumerate() {
        let Some(entries) = item.value.as_map() else {
            continue;
        };
        let prefix = format!("proxy-groups[{idx}]");
        let group_type = item
            .value
            .get_ci("type")
            .and_then(|(_, v)| v.value.as_str())
            .map(str::to_ascii_lowercase);

        for (k, v) in entries {
            let key = k.value.as_str();
            let lower = key.to_ascii_lowercase();
            let path = format!("{prefix}.{key}");
            let loc = span_location(k);

            if lower == "type"
                && let Some(kind) = v.value.as_str()
            {
                if kind.eq_ignore_ascii_case("relay") {
                    findings.push(Finding {
                        code: "config.unsupported-option".to_owned(),
                        severity: Severity::Error,
                        path,
                        location: span_location(v).or(loc),
                        message: "unsupported proxy-group type `relay`".to_owned(),
                        explanation: "The `relay` proxy-group type was removed in Mihomo/Mahoro; chain proxies using `dialer-proxy` instead.".to_owned(),
                        related: Vec::new(),
                    });
                    continue;
                }
                if !matches!(
                    kind.to_ascii_lowercase().as_str(),
                    "select" | "url-test" | "fallback" | "load-balance"
                ) {
                    findings.push(Finding {
                        code: "config.unsupported-option".to_owned(),
                        severity: Severity::Error,
                        path,
                        location: span_location(v).or(loc),
                        message: format!("unsupported proxy-group type `{kind}`"),
                        explanation: "Supported `proxy-groups` types are `select`, `url-test`, `fallback`, and `load-balance`.".to_owned(),
                        related: Vec::new(),
                    });
                    continue;
                }
            }

            if PROXY_GROUP_KEYS.contains(&lower.as_str()) {
                // Check variant-specific misplaced options on valid group types.
                if let Some(ref kind) = group_type {
                    if lower == "tolerance" && kind != "url-test" {
                        findings.push(Finding {
                            code: "config.misplaced-option".to_owned(),
                            severity: Severity::Warning,
                            path,
                            location: loc,
                            message: format!(
                                "option `tolerance` has no effect on `{kind}` proxy group"
                            ),
                            explanation: "`tolerance` only applies to `url-test` proxy groups."
                                .to_owned(),
                            related: Vec::new(),
                        });
                    } else if matches!(lower.as_str(), "strategy" | "hash-key")
                        && kind != "load-balance"
                    {
                        findings.push(Finding {
                            code: "config.misplaced-option".to_owned(),
                            severity: Severity::Warning,
                            path,
                            location: loc,
                            message: format!(
                                "option `{key}` has no effect on `{kind}` proxy group"
                            ),
                            explanation: format!(
                                "`{key}` only applies to `load-balance` proxy groups."
                            ),
                            related: Vec::new(),
                        });
                    } else if lower == "default-selected" && kind != "select" {
                        findings.push(Finding {
                            code: "config.misplaced-option".to_owned(),
                            severity: Severity::Warning,
                            path,
                            location: loc,
                            message: format!(
                                "option `default-selected` has no effect on `{kind}` proxy group"
                            ),
                            explanation:
                                "`default-selected` only applies to `select` proxy groups."
                                    .to_owned(),
                            related: Vec::new(),
                        });
                    }
                }
                continue;
            }

            if lower == "udp" {
                findings.push(Finding {
                    code: "config.misplaced-option".to_owned(),
                    severity: Severity::Warning,
                    path,
                    location: loc,
                    message: format!("option `{key}` is misplaced under `{prefix}`"),
                    explanation: "Proxy groups use `disable-udp: true|false` rather than `udp` (which belongs on individual `proxies` entries).".to_owned(),
                    related: Vec::new(),
                });
                continue;
            }
            if matches!(
                lower.as_str(),
                "server" | "port" | "cipher" | "password" | "uuid"
            ) {
                findings.push(Finding {
                    code: "config.misplaced-option".to_owned(),
                    severity: Severity::Warning,
                    path,
                    location: loc,
                    message: format!("option `{key}` is misplaced under `{prefix}`"),
                    explanation: format!(
                        "`{key}` belongs on an outbound entry in `proxies`, not in `proxy-groups`."
                    ),
                    related: Vec::new(),
                });
                continue;
            }
            emit_unknown_key(&path, &prefix, key, PROXY_GROUP_KEYS, loc, findings);
        }
    }
}

fn check_proxies(value: &YamlNode, findings: &mut Vec<Finding>) {
    let Some(items) = value.as_seq() else {
        return;
    };
    for (idx, item) in items.iter().enumerate() {
        let Some(entries) = item.value.as_map() else {
            continue;
        };
        let prefix = format!("proxies[{idx}]");
        for (k, _) in entries {
            let key = k.value.as_str();
            let norm = normalize_proxy_key(key);
            let path = format!("{prefix}.{key}");
            let loc = span_location(k);
            let misplaced = match norm.as_str() {
                "disable-udp" => Some(
                    "`disable-udp` belongs on `proxy-groups`; individual proxies use `udp: true|false`.",
                ),
                "proxies" | "use" | "tolerance" | "strategy" | "empty-fallback" => {
                    Some("This option belongs on `proxy-groups`, not an individual proxy entry.")
                }
                "health-check" | "exclude-filter" | "exclude-type" => Some(
                    "This option belongs on `proxy-providers` or `proxy-groups`, not an individual proxy entry.",
                ),
                "behavior" => {
                    Some("`behavior` belongs on `rule-providers`, not an individual proxy entry.")
                }
                _ => None,
            };
            if let Some(reason) = misplaced {
                findings.push(Finding {
                    code: "config.misplaced-option".to_owned(),
                    severity: Severity::Warning,
                    path,
                    location: loc,
                    message: format!("option `{key}` is misplaced under `{prefix}`"),
                    explanation: reason.to_owned(),
                    related: Vec::new(),
                });
            }
        }
    }
}

fn check_tunnels(value: &YamlNode, findings: &mut Vec<Finding>) {
    let Some(items) = value.as_seq() else {
        return;
    };
    for (idx, item) in items.iter().enumerate() {
        if item.value.as_map().is_some() {
            check_exact_map(
                &format!("tunnels[{idx}]"),
                &item.value,
                TUNNEL_MAPPING_KEYS,
                |_| None,
                findings,
            );
        }
    }
}

fn check_seq_of_maps(
    section: &str,
    value: &YamlNode,
    allowed: &[&str],
    findings: &mut Vec<Finding>,
) {
    let Some(items) = value.as_seq() else {
        return;
    };
    for (idx, item) in items.iter().enumerate() {
        check_exact_map(
            &format!("{section}[{idx}]"),
            &item.value,
            allowed,
            |_| None,
            findings,
        );
    }
}

fn check_exact_map(
    section: &str,
    value: &YamlNode,
    allowed: &[&str],
    misplaced: impl Fn(&str) -> Option<String>,
    findings: &mut Vec<Finding>,
) {
    let Some(entries) = value.as_map() else {
        return;
    };
    for (k, _) in entries {
        let key = k.value.as_str();
        if allowed.contains(&key) {
            continue;
        }
        let path = format!("{section}.{key}");
        let loc = span_location(k);
        if let Some(target) = misplaced(key) {
            findings.push(Finding {
                code: "config.misplaced-option".to_owned(),
                severity: Severity::Warning,
                path,
                location: loc,
                message: format!("option `{key}` is misplaced under `{section}`"),
                explanation: format!(
                    "`{key}` belongs at `{target}` rather than under `{section}`."
                ),
                related: Vec::new(),
            });
            continue;
        }
        emit_unknown_key(&path, section, key, allowed, loc, findings);
    }
}

fn check_ci_map(
    section: &str,
    value: &YamlNode,
    allowed: &[&str],
    misplaced: impl Fn(&str) -> Option<String>,
    findings: &mut Vec<Finding>,
) {
    let Some(entries) = value.as_map() else {
        return;
    };
    for (k, _) in entries {
        let key = k.value.as_str();
        let lower = key.to_ascii_lowercase();
        if allowed.contains(&lower.as_str()) {
            continue;
        }
        let path = format!("{section}.{key}");
        let loc = span_location(k);
        if let Some(target) = misplaced(&lower) {
            findings.push(Finding {
                code: "config.misplaced-option".to_owned(),
                severity: Severity::Warning,
                path,
                location: loc,
                message: format!("option `{key}` is misplaced under `{section}`"),
                explanation: format!(
                    "`{key}` belongs at `{target}` rather than under `{section}`."
                ),
                related: Vec::new(),
            });
            continue;
        }
        emit_unknown_key(&path, section, key, allowed, loc, findings);
    }
}

fn emit_unknown_key(
    path: &str,
    section: &str,
    key: &str,
    allowed: &[&str],
    location: Option<super::SourceLocation>,
    findings: &mut Vec<Finding>,
) {
    let explanation = match suggest_key(key, allowed) {
        Some(best) => format!(
            "Option `{key}` is not recognized under `{section}` and is ignored. Did you mean `{best}`?"
        ),
        None => format!("Option `{key}` is not recognized under `{section}` and is ignored."),
    };
    findings.push(Finding {
        code: "config.unknown-option".to_owned(),
        severity: Severity::Warning,
        path: path.to_owned(),
        location,
        message: format!("unknown option `{key}` under `{section}`"),
        explanation,
        related: Vec::new(),
    });
}

fn misplaced_root_target(key: &str) -> Option<&'static str> {
    if matches!(
        key,
        "nameserver"
            | "fallback"
            | "fallback-filter"
            | "fallback-lazy-query"
            | "enhanced-mode"
            | "fake-ip-range"
            | "fake-ip-range6"
            | "fake-ip-filter"
            | "fake-ip-filter-mode"
            | "fake-ip-disable-mapping"
            | "fake-ip-ttl"
            | "default-nameserver"
            | "nameserver-policy"
            | "proxy-server-nameserver"
            | "proxy-server-nameserver-policy"
            | "direct-nameserver"
            | "direct-nameserver-follow-policy"
            | "use-hosts"
            | "use-system-hosts"
            | "respect-rules"
            | "prefer-h3"
    ) {
        return Some("dns");
    }
    if matches!(
        key,
        "stack"
            | "dns-hijack"
            | "auto-route"
            | "auto-detect-interface"
            | "auto-redirect"
            | "strict-route"
            | "route-address"
            | "route-exclude-address"
            | "endpoint-independent-nat"
            | "mtu"
    ) {
        return Some("tun");
    }
    if matches!(key, "store-selected" | "store-fake-ip") {
        return Some("profile");
    }
    if matches!(
        key,
        "sniffing"
            | "override-destination"
            | "force-domain"
            | "skip-domain"
            | "force-dns-mapping"
            | "parse-pure-ip"
            | "sniff"
    ) {
        return Some("sniffer");
    }
    if matches!(
        key,
        "custom-certificates" | "custom-certifactes" | "certificate" | "private-key" | "ech-key"
    ) {
        return Some("tls");
    }
    if matches!(
        key,
        "max-events-per-flow"
            | "max-bytes-per-flow"
            | "max-flows"
            | "max-total-bytes"
            | "retention-ttl-ms"
            | "max-active-lifetime-ms"
    ) {
        return Some("connection-trace");
    }
    None
}

fn suggest_key<'a>(key: &str, allowed: &[&'a str]) -> Option<&'a str> {
    let lower = key.to_ascii_lowercase();
    let max_dist = (lower.len() / 3).clamp(1, 3);
    allowed
        .iter()
        .filter_map(|&cand| {
            let dist = levenshtein(&lower, cand);
            (dist <= max_dist).then_some((dist, cand))
        })
        .min_by_key(|(dist, cand)| (*dist, *cand))
        .map(|(_, cand)| cand)
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0; b.len() + 1];
    for (i, &ac) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in b.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}
