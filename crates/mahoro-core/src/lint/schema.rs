//! Schema lint pass: unknown, misplaced, and unsupported configuration options.

use std::collections::HashSet;
use std::fmt;

use mahoro_common::yaml::Spanned;
use serde::Deserializer;
use serde::de::{self, DeserializeOwned, Visitor};

use crate::config::*;

use super::yaml_ast::{YamlKey, YamlNode, normalize_proxy_key, span_location};
use super::{Finding, Severity};

/// Capture the exact YAML field names (including aliases) from Serde without
/// constructing a configuration or maintaining a parallel list of keys.
#[must_use]
pub fn fields<T: DeserializeOwned>() -> &'static [&'static str] {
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

/// Validate resource limits without creating a cache, watcher or trace collector.
pub fn invalid_limits(raw: &RawConfig) -> impl Iterator<Item = (&'static str, String)> {
    [
        (
            "connection-trace",
            raw.connection_trace.to_trace_config().map(|_| ()),
        ),
        ("logbook", raw.logbook.validate()),
        ("memory-watchdog", raw.memory_watchdog.validate()),
        ("traffic-ledger", raw.traffic_ledger.validate()),
    ]
    .into_iter()
    .filter_map(|(path, result)| result.err().map(|message| (path, message)))
}

// Providers and groups are dynamically decoded rather than Serde structs.
pub const PROXY_PROVIDER_KEYS: &[&str] = &[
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

pub const PROXY_PROVIDER_HEALTH_KEYS: &[&str] = &[
    "enable",
    "url",
    "interval",
    "timeout",
    "lazy",
    "expected-status",
];

pub const PROXY_PROVIDER_OVERRIDE_KEYS: &[&str] = &[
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

pub const RULE_PROVIDER_KEYS: &[&str] = &[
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

pub const PROXY_GROUP_KEYS: &[&str] = &[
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
    "chain-health",
    "strategy",
    "hash-key",
    "interface-name",
    "routing-mark",
];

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

        if fields::<RawConfig>().contains(&key) {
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

        let suggestion = suggest_key(key, fields::<RawConfig>());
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
        "tls" => check_exact_map(key, value, fields::<RawTls>(), findings),
        "ntp" => check_exact_map(key, value, fields::<RawNtp>(), findings),
        "iptables" => check_exact_map(key, value, fields::<RawIpTables>(), findings),
        "experimental" => check_experimental_section(value, findings),
        "profile" => check_exact_map(key, value, fields::<RawProfile>(), findings),
        "geox-url" => check_exact_map(key, value, fields::<RawGeoXUrl>(), findings),
        "tuic-server" => check_exact_map(key, value, fields::<RawTuicServer>(), findings),
        "external-controller-cors" => check_exact_map(key, value, fields::<RawCors>(), findings),
        "clash-for-android" => {
            check_exact_map(key, value, fields::<RawClashForAndroid>(), findings)
        }
        "mitm" => check_exact_map(key, value, fields::<RawMitm>(), findings),
        "http-engine" => check_exact_map(key, value, fields::<RawHttpEngine>(), findings),
        "capture" => check_exact_map(key, value, fields::<RawCapture>(), findings),
        "rewrite" => check_seq_of_maps(key, value, fields::<RawRewriteRule>(), findings),
        "map-local" => check_seq_of_maps(key, value, fields::<RawMapLocalRule>(), findings),
        "scripts" => check_seq_of_maps(key, value, fields::<RawScriptRule>(), findings),
        "modules" => check_seq_of_maps(key, value, fields::<RawModule>(), findings),
        "connection-trace" => check_exact_map(key, value, fields::<RawConnectionTrace>(), findings),
        "proxy-providers" | "rule-providers" => check_providers(key, value, findings),
        "proxy-groups" => check_proxy_groups(value, findings),
        "proxies" => check_proxies(value, findings),
        "tunnels" => check_seq_of_maps(key, value, fields::<TunnelConfig>(), findings),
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
        if fields::<RawDns>().contains(&key) {
            if key == "fallback-filter" {
                let allowed = fields::<RawFallbackFilter>();
                for (field, _) in v.value.as_map().unwrap_or_default() {
                    let name = field.value.as_str();
                    if allowed.contains(&name) {
                        continue;
                    }
                    let section = "dns.fallback-filter";
                    if fields::<RawDns>().contains(&name) {
                        findings.push(misplaced_key(
                            section,
                            field,
                            format!(
                                "`{name}` belongs at `dns.{name}` rather than under `{section}`."
                            ),
                        ));
                    } else {
                        findings.push(unknown_key(section, field, allowed));
                    }
                }
            } else if key == "cache-algorithm"
                && let Some(algo) = v.value.as_str()
                && !algo.is_empty()
                && !matches!(algo.to_ascii_lowercase().as_str(), "lru" | "arc")
            {
                findings.push(Finding {
                    code: "config.unsupported-option".to_owned(),
                    severity: Severity::Warning,
                    path: format!("dns.{key}"),
                    location: span_location(v).or_else(|| span_location(k)),
                    message: format!("unsupported `dns.cache-algorithm` value `{algo}`"),
                    explanation:
                        "Supported `dns.cache-algorithm` values are `lru` and `arc` (or empty for default)."
                            .to_owned(),
                    related: Vec::new(),
                });
            }
            continue;
        }
        if fields::<RawFallbackFilter>().contains(&key) {
            findings.push(misplaced_key("dns", k, format!(
                    "`{key}` belongs under `dns.fallback-filter.{key}`, not directly under `dns`, so it is ignored here."
                )));
            continue;
        }
        if fields::<RawConfig>().contains(&key) {
            findings.push(misplaced_key("dns", k, format!(
                    "`{key}` is a top-level configuration option, not a `dns` key, so it is ignored here."
                )));
            continue;
        }
        findings.push(unknown_key("dns", k, fields::<RawDns>()));
    }
}

fn check_tun_section(value: &YamlNode, findings: &mut Vec<Finding>) {
    let Some(entries) = value.as_map() else {
        return;
    };
    for (k, v) in entries {
        let key = k.value.as_str();
        if fields::<RawTun>().contains(&key) {
            if key == "dns-mode"
                && let Some(mode) = v.value.as_str()
                && !matches!(mode, "" | "disabled" | "native" | "hijack")
            {
                findings.push(Finding {
                    code: "config.unsupported-option".to_owned(),
                    severity: Severity::Error,
                    path: format!("tun.{key}"),
                    location: span_location(v).or_else(|| span_location(k)),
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
                path: format!("tun.{key}"),
                location: span_location(k),
                message: "`tun.inet4-address` is ignored on top-level `tun`".to_owned(),
                explanation: "Mihomo/Mahoro derives the top-level TUN IPv4 address from `dns.fake-ip-range` (`inet4-address` is only used on named `listeners` entries with `type: tun`).".to_owned(),
                related: Vec::new(),
            });
            continue;
        }
        if fields::<RawIpTables>().contains(&key) && key != "enable" {
            findings.push(misplaced_key(
                "tun",
                k,
                format!("`{key}` belongs under `iptables.{key}`, not `tun`."),
            ));
            continue;
        }
        findings.push(unknown_key("tun", k, fields::<RawTun>()));
    }
}

fn check_sniffer_section(value: &YamlNode, findings: &mut Vec<Finding>) {
    let Some(entries) = value.as_map() else {
        return;
    };
    for (k, v) in entries {
        let key = k.value.as_str();
        if fields::<RawSniffer>().contains(&key) {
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
                    check_exact_map(
                        &proto_path,
                        &pv.value,
                        fields::<RawSniffingConfig>(),
                        findings,
                    );
                }
            }
            continue;
        }
        if key == "ports" {
            findings.push(misplaced_key("sniffer", k, "Use `sniffer.port-whitelist` at the sniffer level, or `sniffer.sniff.<HTTP|TLS|QUIC>.ports` per protocol."));
            continue;
        }
        findings.push(unknown_key("sniffer", k, fields::<RawSniffer>()));
    }
}

fn check_experimental_section(value: &YamlNode, findings: &mut Vec<Finding>) {
    let Some(entries) = value.as_map() else {
        return;
    };
    for (k, _) in entries {
        let key = k.value.as_str();
        if fields::<RawExperimental>().contains(&key) {
            continue;
        }
        if key == "ignore-resolve-fail" {
            findings.push(Finding {
                code: "config.unsupported-option".to_owned(),
                severity: Severity::Warning,
                path: format!("experimental.{key}"),
                location: span_location(k),
                message: "unsupported option `experimental.ignore-resolve-fail`".to_owned(),
                explanation: "`experimental.ignore-resolve-fail` is a legacy option that is ignored by Mihomo/Mahoro.".to_owned(),
                related: Vec::new(),
            });
            continue;
        }
        findings.push(unknown_key("experimental", k, fields::<RawExperimental>()));
    }
}

fn check_providers(section: &str, value: &YamlNode, findings: &mut Vec<Finding>) {
    let allowed = if section == "proxy-providers" {
        PROXY_PROVIDER_KEYS
    } else {
        RULE_PROVIDER_KEYS
    };
    for (name, definition) in value.as_map().unwrap_or_default() {
        let prefix = format!("{section}.{}", name.value.as_str());
        for (k, v) in definition.value.as_map().unwrap_or_default() {
            let key = k.value.as_str();
            let lower = key.to_ascii_lowercase();
            if allowed.contains(&lower.as_str()) {
                let nested = match lower.as_str() {
                    "health-check" => PROXY_PROVIDER_HEALTH_KEYS,
                    "override" => PROXY_PROVIDER_OVERRIDE_KEYS,
                    _ => continue,
                };
                for (field, _) in v.value.as_map().unwrap_or_default() {
                    if !nested
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(field.value.as_str()))
                    {
                        findings.push(unknown_key(&format!("{prefix}.{key}"), field, nested));
                    }
                }
                continue;
            }
            let reason = match (section, lower.as_str()) {
                ("proxy-providers", "behavior" | "format") => format!(
                    "`{key}` belongs on `rule-providers`, not `proxy-providers`, and is ignored here."
                ),
                ("proxy-providers", "proxies") =>
                    "Inline proxy providers use `payload`, while `proxies` belongs in `proxy-groups`.".to_owned(),
                ("rule-providers", "health-check" | "override" | "filter" | "exclude-filter" | "exclude-type" | "dialer-proxy") => format!(
                    "`{key}` belongs on `proxy-providers`, not `rule-providers`, and is ignored here."
                ),
                _ => {
                    findings.push(unknown_key(&prefix, k, allowed));
                    continue;
                }
            };
            findings.push(misplaced_key(&prefix, k, reason));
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

            if lower == "type"
                && let Some(kind) = v.value.as_str()
            {
                if kind.eq_ignore_ascii_case("relay") {
                    findings.push(Finding {
                        code: "config.unsupported-option".to_owned(),
                        severity: Severity::Error,
                        path: format!("{prefix}.{key}"),
                        location: span_location(v).or_else(|| span_location(k)),
                        message: "unsupported proxy-group type `relay`".to_owned(),
                        explanation: "The `relay` proxy-group type was removed in Mihomo/Mahoro; chain proxies using `dialer-proxy` instead.".to_owned(),
                        related: Vec::new(),
                    });
                    continue;
                }
                if !matches!(
                    kind.to_ascii_lowercase().as_str(),
                    "select" | "url-test" | "fallback" | "load-balance" | "smart"
                ) {
                    findings.push(Finding {
                        code: "config.unsupported-option".to_owned(),
                        severity: Severity::Error,
                        path: format!("{prefix}.{key}"),
                        location: span_location(v).or_else(|| span_location(k)),
                        message: format!("unsupported proxy-group type `{kind}`"),
                        explanation: "Supported `proxy-groups` types are `select`, `url-test`, `fallback`, `load-balance`, and `smart`.".to_owned(),
                        related: Vec::new(),
                    });
                    continue;
                }
            }

            if PROXY_GROUP_KEYS.contains(&lower.as_str()) {
                // Check variant-specific misplaced options on valid group types.
                if let Some(kind) = &group_type {
                    let applies_to = match lower.as_str() {
                        "tolerance" if !matches!(kind.as_str(), "url-test" | "smart") => {
                            "`url-test` and `smart`"
                        }
                        "chain-health"
                            if !matches!(kind.as_str(), "url-test" | "fallback" | "smart") =>
                        {
                            "`url-test`, `fallback`, and `smart`"
                        }
                        "strategy" | "hash-key" if kind != "load-balance" => "`load-balance`",
                        "default-selected" if kind != "select" => "`select`",
                        _ => continue,
                    };
                    findings.push(Finding {
                        code: "config.misplaced-option".to_owned(),
                        severity: Severity::Warning,
                        path: format!("{prefix}.{key}"),
                        location: span_location(k),
                        message: format!("option `{key}` has no effect on `{kind}` proxy group"),
                        explanation: format!("`{key}` only applies to {applies_to} proxy groups."),
                        related: Vec::new(),
                    });
                }
                continue;
            }

            if lower == "udp" {
                findings.push(misplaced_key(&prefix, k, "Proxy groups use `disable-udp: true|false` rather than `udp` (which belongs on individual `proxies` entries)."));
                continue;
            }
            if matches!(
                lower.as_str(),
                "server" | "port" | "cipher" | "password" | "uuid"
            ) {
                findings.push(misplaced_key(
                    &prefix,
                    k,
                    format!(
                        "`{key}` belongs on an outbound entry in `proxies`, not in `proxy-groups`."
                    ),
                ));
                continue;
            }
            findings.push(unknown_key(&prefix, k, PROXY_GROUP_KEYS));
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
                findings.push(misplaced_key(&prefix, k, reason));
            }
        }
    }
}

fn check_seq_of_maps(
    section: &str,
    value: &YamlNode,
    allowed: &[&str],
    findings: &mut Vec<Finding>,
) {
    for (idx, item) in value.as_seq().unwrap_or_default().iter().enumerate() {
        check_exact_map(&format!("{section}[{idx}]"), &item.value, allowed, findings);
    }
}

fn check_exact_map(section: &str, value: &YamlNode, allowed: &[&str], findings: &mut Vec<Finding>) {
    for (k, _) in value.as_map().unwrap_or_default() {
        if !allowed.contains(&k.value.as_str()) {
            findings.push(unknown_key(section, k, allowed));
        }
    }
}

fn misplaced_key(section: &str, k: &Spanned<YamlKey>, explanation: impl Into<String>) -> Finding {
    let key = k.value.as_str();
    Finding {
        code: "config.misplaced-option".to_owned(),
        severity: Severity::Warning,
        path: format!("{section}.{key}"),
        location: span_location(k),
        message: format!("option `{key}` is misplaced under `{section}`"),
        explanation: explanation.into(),
        related: Vec::new(),
    }
}

fn unknown_key(section: &str, k: &Spanned<YamlKey>, allowed: &[&str]) -> Finding {
    let key = k.value.as_str();
    let explanation = match suggest_key(key, allowed) {
        Some(best) => format!(
            "Option `{key}` is not recognized under `{section}` and is ignored. Did you mean `{best}`?"
        ),
        None => format!("Option `{key}` is not recognized under `{section}` and is ignored."),
    };
    Finding {
        code: "config.unknown-option".to_owned(),
        severity: Severity::Warning,
        path: format!("{section}.{key}"),
        location: span_location(k),
        message: format!("unknown option `{key}` under `{section}`"),
        explanation,
        related: Vec::new(),
    }
}

fn misplaced_root_target(key: &str) -> Option<&'static str> {
    if matches!(
        key,
        "nameserver"
            | "fallback"
            | "fallback-filter"
            | "fallback-lazy-query"
            | "response-rules"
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
    if key == "request-rules" {
        return Some("http-engine");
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
