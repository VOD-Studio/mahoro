//! Read-only semantic validation bridge matching the existing config pipeline.

use std::collections::HashSet;
use std::path::Path;

use mahoro_common::constant::RuleType;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_outbound::group::GroupPlan;
use mahoro_rules::cidr::IpPrefix;
use mahoro_rules::rule::parser::RuleFields;

use crate::config::{RawConfig, StringOrVec, check_dns_mode, parse_dns_hijack};

use super::super::yaml_ast::{YamlNode, span_location};
use super::super::{BuildCapabilities, Finding, LintOptions, Severity};
use super::platform::rule_line_contains_uid;

/// Runs read-only semantic validation matching the existing config pipeline without
/// duplicating already-emitted `feature.disabled` or `platform.unsupported` errors.
pub(crate) fn check_semantic_validation(
    raw: &RawConfig,
    root_ast: Option<&YamlNode>,
    home: &Path,
    options: &LintOptions,
    findings: &mut Vec<Finding>,
) {
    for (path, message) in super::super::schema::invalid_limits(raw) {
        findings.push(Finding {
            code: "config.validation-error".to_owned(),
            severity: Severity::Error,
            path: path.to_owned(),
            location: root_ast.and_then(|n| n.key_location(path)),
            message,
            explanation: "Check the configured resource limits for this section.".to_owned(),
            related: Vec::new(),
        });
    }

    // 1. Proxy group plan validation (checks missing proxies/providers, cycles, invalid options).
    let mut adapters: HashSet<String> = [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "PASS-RULE",
        "COMPATIBLE",
        "GLOBAL",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();

    let proxies_seq = root_ast
        .and_then(|n| n.get("proxies"))
        .and_then(|(_, v)| v.value.as_seq());
    for (idx, proxy) in raw.proxies.iter().enumerate() {
        let mut copy = proxy.clone();
        if let Err(err) = crate::config::validate_proxy_entry(&mut copy) {
            findings.push(Finding {
                code: "config.validation-error".to_owned(),
                severity: Severity::Error,
                path: format!("proxies[{idx}]"),
                location: proxies_seq.and_then(|s| s.get(idx)).and_then(span_location),
                message: format!("invalid proxy entry at `proxies[{idx}]`: {err}"),
                explanation: "This proxy entry fails Mihomo/Mahoro proxy option validation."
                    .to_owned(),
                related: Vec::new(),
            });
        }
        if let Some(DynValue::String(name)) = copy.get("name")
            && !adapters.insert(name.clone())
        {
            findings.push(Finding {
                code: "config.validation-error".to_owned(),
                severity: Severity::Error,
                path: format!("proxies[{idx}].name"),
                location: proxies_seq.and_then(|s| s.get(idx)).and_then(|p| {
                    p.value
                        .value_location_proxy("name")
                        .or_else(|| span_location(p))
                }),
                message: format!("duplicate proxy name `{name}`"),
                explanation: "Every proxy and built-in adapter name must be unique.".to_owned(),
                related: Vec::new(),
            });
        }
    }

    if let Err(err) = GroupPlan::parse(
        &raw.proxy_groups,
        adapters.iter().map(String::as_str),
        raw.proxy_providers.keys().map(String::as_str),
    ) {
        // Avoid duplicating `config.unsupported-option` for `relay` / unknown group type.
        if !err.contains("unsupported type:") {
            findings.push(Finding {
                code: "config.validation-error".to_owned(),
                severity: Severity::Error,
                path: "proxy-groups".to_owned(),
                location: root_ast.and_then(|n| n.key_location("proxy-groups")),
                message: err,
                explanation: "Fix the proxy-group definition or referenced proxy/provider names."
                    .to_owned(),
                related: Vec::new(),
            });
        }
    } else {
        for group in &raw.proxy_groups {
            if let Ok(Some(name)) = StructureDecoder::new_weak(group).get_string_opt("name") {
                adapters.insert(name);
            }
        }
    }

    // 2. Proxy & rule provider schema/type validation.
    if let Err(err) = crate::config::validate_provider_options(raw) {
        findings.push(Finding {
            code: "config.validation-error".to_owned(),
            severity: Severity::Error,
            path: "proxy-providers".to_owned(),
            location: root_ast
                .and_then(|n| n.key_location("proxy-providers"))
                .or_else(|| root_ast.and_then(|n| n.key_location("rule-providers"))),
            message: err.to_string(),
            explanation: "Provider options failed validation.".to_owned(),
            related: Vec::new(),
        });
    }

    // 3. Listeners & tunnels validation.
    match raw.parse_listeners() {
        Ok(listeners) => {
            let tunnels_seq = root_ast
                .and_then(|n| n.get("tunnels"))
                .and_then(|(_, v)| v.value.as_seq());
            for (idx, tunnel) in listeners.tunnels.iter().enumerate() {
                if !tunnel.proxy.is_empty() && !adapters.contains(&tunnel.proxy) {
                    findings.push(Finding {
                        code: "config.validation-error".to_owned(),
                        severity: Severity::Error,
                        path: format!("tunnels[{idx}]"),
                        location: tunnels_seq.and_then(|s| s.get(idx)).and_then(span_location),
                        message: format!("tunnel proxy `{}` not found", tunnel.proxy),
                        explanation: "Define the referenced proxy or proxy group, or use a built-in target such as `DIRECT`.".to_owned(),
                        related: Vec::new(),
                    });
                }
            }
        }
        Err(err) => {
            findings.push(Finding {
                code: "config.validation-error".to_owned(),
                severity: Severity::Error,
                path: "listeners".to_owned(),
                location: root_ast
                    .and_then(|n| n.key_location("listeners"))
                    .or_else(|| root_ast.and_then(|n| n.key_location("tunnels"))),
                message: err.to_string(),
                explanation: "Listener or tunnel configuration failed validation.".to_owned(),
                related: Vec::new(),
            });
        }
    }

    // 4. Individual rule syntax / target / provider reference checks (skipping UID when platform mismatch was already emitted).
    validate_rule_list_semantics(
        &raw.rules,
        "rules",
        root_ast
            .and_then(|n| n.get("rules"))
            .and_then(|(_, v)| v.value.as_seq()),
        raw,
        &adapters,
        &options.build,
        findings,
    );
    let sub_rules_map = root_ast
        .and_then(|n| n.get("sub-rules"))
        .and_then(|(_, v)| v.value.as_map());
    for (name, lines) in &raw.sub_rules {
        let seq = sub_rules_map
            .and_then(|m| m.iter().find(|(k, _)| k.value.as_str() == name))
            .and_then(|(_, v)| v.value.as_seq());
        validate_rule_list_semantics(
            lines,
            &format!("sub-rules[{name}]"),
            seq,
            raw,
            &adapters,
            &options.build,
            findings,
        );
    }

    // 5. DNS nameserver, bootstrap, fake-ip prefix, policy, and fallback CIDR syntax validation.
    let dns_ast = root_ast.and_then(|n| n.get("dns")).map(|(_, v)| &v.value);
    if let Err(err) = raw.dns.validate_nameservers()
        && !(!options.build.proto_tailscale && err.contains("Tailscale nameserver is unavailable"))
    {
        findings.push(Finding {
            code: "config.validation-error".to_owned(),
            severity: Severity::Error,
            path: "dns".to_owned(),
            location: root_ast.and_then(|n| n.key_location("dns")),
            message: err,
            explanation: "DNS upstream or FakeIP prefix configuration is invalid.".to_owned(),
            related: Vec::new(),
        });
    }
    if !raw.dns.fallback.is_empty() {
        for (idx, cidr) in raw.dns.fallback_filter.ipcidr.iter().enumerate() {
            if cidr.parse::<IpPrefix>().is_err() {
                let loc = dns_ast
                    .and_then(|d| d.get("fallback-filter"))
                    .and_then(|(_, f)| f.value.get("ipcidr"))
                    .and_then(|(_, v)| v.value.seq_item_location(idx));
                findings.push(Finding {
                    code: "config.validation-error".to_owned(),
                    severity: Severity::Error,
                    path: format!("dns.fallback-filter.ipcidr[{idx}]"),
                    location: loc,
                    message: format!("invalid CIDR `{cidr}` in `dns.fallback-filter.ipcidr`"),
                    explanation: "Each entry in `dns.fallback-filter.ipcidr` must be a valid IPv4 or IPv6 CIDR prefix.".to_owned(),
                    related: Vec::new(),
                });
            }
        }
    }
    for (field, policy) in [
        ("nameserver-policy", &raw.dns.nameserver_policy),
        (
            "proxy-server-nameserver-policy",
            &raw.dns.proxy_server_nameserver_policy,
        ),
    ] {
        for (key, value) in policy {
            if matches!(value, StringOrVec::Invalid) {
                let loc = dns_ast
                    .and_then(|d| d.get(field))
                    .and_then(|(_, v)| v.value.value_location(key));
                findings.push(Finding {
                    code: "config.validation-error".to_owned(),
                    severity: Severity::Error,
                    path: format!("dns.{field}.{key}"),
                    location: loc,
                    message: format!(
                        "invalid value for `dns.{field}.{key}`: must be string or array"
                    ),
                    explanation: "DNS policy entries map a domain/geosite/rule-set selector to a nameserver string or list of strings.".to_owned(),
                    related: Vec::new(),
                });
            }
        }
    }

    // 6. TUN dns-hijack / dns-mode validation when enabled.
    if raw.tun.enable {
        if let Err(err) = check_dns_mode(&raw.tun.dns_mode) {
            // Avoid duplicating `config.unsupported-option` for `tun.dns-mode`.
            if !findings
                .iter()
                .any(|f| f.path == "tun.dns-mode" && f.code == "config.unsupported-option")
            {
                findings.push(Finding {
                    code: "config.validation-error".to_owned(),
                    severity: Severity::Error,
                    path: "tun.dns-mode".to_owned(),
                    location: root_ast
                        .and_then(|n| n.get("tun"))
                        .and_then(|(_, v)| v.value.value_location("dns-mode")),
                    message: err,
                    explanation: "Fix `tun.dns-mode` to `disabled`, `native`, or `hijack`."
                        .to_owned(),
                    related: Vec::new(),
                });
            }
        }
        if let Err(err) = parse_dns_hijack(&raw.tun.dns_hijack) {
            findings.push(Finding {
                code: "config.validation-error".to_owned(),
                severity: Severity::Error,
                path: "tun.dns-hijack".to_owned(),
                location: root_ast
                    .and_then(|n| n.get("tun"))
                    .and_then(|(_, v)| v.value.key_location("dns-hijack")),
                message: err,
                explanation:
                    "Each `tun.dns-hijack` entry must be an `ip:port` or `any:port` endpoint."
                        .to_owned(),
                related: Vec::new(),
            });
        }
    }

    // 7. Hosts validation.
    let mut host_warnings = Vec::new();
    if let Err(err) = raw.validate_hosts(|w| host_warnings.push(w)) {
        findings.push(Finding {
            code: "config.validation-error".to_owned(),
            severity: Severity::Error,
            path: "hosts".to_owned(),
            location: root_ast.and_then(|n| n.key_location("hosts")),
            message: err,
            explanation: "Fix the invalid entry in `hosts`.".to_owned(),
            related: Vec::new(),
        });
    }
    for warning in host_warnings {
        findings.push(Finding {
            code: "config.validation-warning".to_owned(),
            severity: Severity::Warning,
            path: "hosts".to_owned(),
            location: root_ast.and_then(|n| n.key_location("hosts")),
            message: warning,
            explanation: "Host entry was skipped during parsing.".to_owned(),
            related: Vec::new(),
        });
    }

    // 8. MITM & script validation when compiled in (purely read-only; never executes scripts).
    #[cfg(feature = "mitm")]
    if options.build.mitm {
        if let Err(err) = crate::config::validate_mitm(&raw.mitm, Some(home)) {
            findings.push(Finding {
                code: "config.validation-error".to_owned(),
                severity: Severity::Error,
                path: "mitm".to_owned(),
                location: root_ast.and_then(|n| n.key_location("mitm")),
                message: err.to_string(),
                explanation: "MITM configuration failed read-only validation.".to_owned(),
                related: Vec::new(),
            });
        }
        if let Err(err) = crate::config::validate_http_engine(&raw.http_engine) {
            findings.push(Finding {
                code: "config.validation-error".to_owned(),
                severity: Severity::Error,
                path: "http-engine".to_owned(),
                location: root_ast.and_then(|n| n.key_location("http-engine")),
                message: err.to_string(),
                explanation: "HTTP engine configuration failed validation.".to_owned(),
                related: Vec::new(),
            });
        }
        if let Err(err) = crate::config::compile_mitm_rules(
            &raw.rewrite,
            &raw.map_local,
            crate::config::DEFAULT_HTTP_ENGINE_MAX_BODY_SIZE,
            Some(home),
        ) {
            findings.push(Finding {
                code: "config.validation-error".to_owned(),
                severity: Severity::Error,
                path: if !raw.rewrite.is_empty() {
                    "rewrite".to_owned()
                } else {
                    "map-local".to_owned()
                },
                location: root_ast.and_then(|n| {
                    n.key_location("rewrite")
                        .or_else(|| n.key_location("map-local"))
                }),
                message: err.to_string(),
                explanation: "Rewrite or map-local rule failed validation.".to_owned(),
                related: Vec::new(),
            });
        }
        if let Err(err) = crate::config::validate_capture(&raw.capture) {
            findings.push(Finding {
                code: "config.validation-error".to_owned(),
                severity: Severity::Error,
                path: "capture".to_owned(),
                location: root_ast.and_then(|n| n.key_location("capture")),
                message: err.to_string(),
                explanation: "Capture configuration failed validation.".to_owned(),
                related: Vec::new(),
            });
        }
    }
    #[cfg(feature = "mitm-script")]
    if options.build.mitm_script {
        if let Err(err) = crate::config::validate_scripts(&raw.scripts, Some(home)) {
            findings.push(Finding {
                code: "config.validation-error".to_owned(),
                severity: Severity::Error,
                path: "scripts".to_owned(),
                location: root_ast.and_then(|n| n.key_location("scripts")),
                message: err.to_string(),
                explanation:
                    "Script rule failed read-only validation (no script code was executed)."
                        .to_owned(),
                related: Vec::new(),
            });
        }
        if let Err(err) = crate::config::validate_modules(&raw.modules, Some(home)) {
            findings.push(Finding {
                code: "config.validation-error".to_owned(),
                severity: Severity::Error,
                path: "modules".to_owned(),
                location: root_ast.and_then(|n| n.key_location("modules")),
                message: err.to_string(),
                explanation: "Module configuration failed read-only validation.".to_owned(),
                related: Vec::new(),
            });
        }
    }
    #[cfg(not(feature = "mitm"))]
    let _ = home;
}

fn validate_rule_list_semantics(
    lines: &[String],
    prefix: &str,
    seq: Option<&[mahoro_common::yaml::Spanned<YamlNode>]>,
    raw: &RawConfig,
    adapters: &HashSet<String>,
    build: &BuildCapabilities,
    findings: &mut Vec<Finding>,
) {
    for (idx, line) in lines.iter().enumerate() {
        let loc = seq.and_then(|s| s.get(idx)).and_then(span_location);
        let path = format!("{prefix}[{idx}]");
        let fields = RuleFields::parse(line, true);
        let target = fields.target();
        if target.is_empty() {
            findings.push(Finding {
                code: "config.validation-error".to_owned(),
                severity: Severity::Error,
                path,
                location: loc,
                message: format!("rule #{} has invalid format (missing target)", idx + 1),
                explanation: "Each rule must specify a target adapter or sub-rule name.".to_owned(),
                related: Vec::new(),
            });
            continue;
        }
        if fields.kind() == "SUB-RULE" {
            if !raw.sub_rules.contains_key(target) {
                findings.push(Finding {
                    code: "config.validation-error".to_owned(),
                    severity: Severity::Error,
                    path,
                    location: loc,
                    message: format!("rule #{} references unknown sub-rule `{target}`", idx + 1),
                    explanation: "Define the target chain under `sub-rules`.".to_owned(),
                    related: Vec::new(),
                });
                continue;
            }
        } else if !adapters.contains(target) {
            findings.push(Finding {
                code: "config.validation-error".to_owned(),
                severity: Severity::Error,
                path,
                location: loc,
                message: format!("rule #{} references unknown proxy `{target}`", idx + 1),
                explanation: "Define the referenced proxy or proxy group, or use a built-in target such as `DIRECT` or `REJECT`.".to_owned(),
                related: Vec::new(),
            });
            continue;
        }

        // Skip compile error if UID platform mismatch was already reported.
        if !build.is_linux_or_android() && rule_line_contains_uid(line) {
            continue;
        }

        match fields.compile(None) {
            Ok(rule) => {
                if let Some(missing) = find_missing_rule_provider(&rule, raw) {
                    findings.push(Finding {
                        code: "config.validation-error".to_owned(),
                        severity: Severity::Error,
                        path,
                        location: loc,
                        message: format!(
                            "rule #{} references undefined rule-set `{missing}`",
                            idx + 1
                        ),
                        explanation: "Declare the rule provider under `rule-providers`.".to_owned(),
                        related: Vec::new(),
                    });
                }
            }
            Err(err) => {
                findings.push(Finding {
                    code: "config.validation-error".to_owned(),
                    severity: Severity::Error,
                    path,
                    location: loc,
                    message: format!("rule #{} is invalid: {err}", idx + 1),
                    explanation: "Fix the rule type or payload syntax.".to_owned(),
                    related: Vec::new(),
                });
            }
        }
    }
}

fn find_missing_rule_provider<'a>(
    rule: &'a mahoro_rules::rule::RuleRef,
    raw: &RawConfig,
) -> Option<&'a str> {
    match rule.rule_type() {
        RuleType::RuleSet => {
            let name = rule.payload();
            (!raw.rule_providers.contains_key(name)).then_some(name)
        }
        RuleType::And | RuleType::Or | RuleType::Not | RuleType::SubRules => rule
            .children()
            .iter()
            .find_map(|child| find_missing_rule_provider(child, raw)),
        _ => None,
    }
}
