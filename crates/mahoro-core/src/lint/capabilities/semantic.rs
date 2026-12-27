//! Read-only semantic validation bridge matching the existing config pipeline.

use std::collections::HashSet;

use mahoro_common::constant::RuleType;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_outbound::group::GroupPlan;
use mahoro_rules::cidr::IpPrefix;
use mahoro_rules::rule::parser::{RuleFields, parse_rule_payload};

use crate::config::{
    ConfigError, ListenerConfig, RawConfig, StringOrVec, check_dns_mode, parse_dns_hijack,
};

use super::super::yaml_ast::{YamlNode, span_location};
use super::super::{BuildCapabilities, Finding, LintOptions, Severity, SourceLocation};
use super::platform::unsupported_platform;

fn validation_error(
    path: impl Into<String>,
    location: Option<SourceLocation>,
    message: String,
    explanation: &str,
) -> Finding {
    Finding {
        code: "config.validation-error".to_owned(),
        severity: Severity::Error,
        path: path.into(),
        location,
        message,
        explanation: explanation.to_owned(),
        related: Vec::new(),
    }
}

/// Runs read-only semantic validation matching the existing config pipeline without
/// duplicating already-emitted `feature.disabled` or `platform.unsupported` errors.
pub(crate) fn check_semantic_validation(
    raw: &RawConfig,
    root_ast: Option<&YamlNode>,
    listeners: Result<ListenerConfig, ConfigError>,
    options: &LintOptions,
    findings: &mut Vec<Finding>,
) {
    for (path, message) in super::super::schema::invalid_limits(raw) {
        findings.push(validation_error(
            path,
            root_ast.and_then(|n| n.key_location(path)),
            message,
            "Check the configured resource limits for this section.",
        ));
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
            findings.push(validation_error(
                format!("proxies[{idx}]"),
                proxies_seq.and_then(|s| s.get(idx)).and_then(span_location),
                format!("invalid proxy entry at `proxies[{idx}]`: {err}"),
                "This proxy entry fails Mihomo/Mahoro proxy option validation.",
            ));
        }
        if let Some(DynValue::String(name)) = copy.get("name")
            && !adapters.insert(name.clone())
        {
            findings.push(validation_error(
                format!("proxies[{idx}].name"),
                proxies_seq.and_then(|s| s.get(idx)).and_then(|p| {
                    p.value
                        .value_location_proxy("name")
                        .or_else(|| span_location(p))
                }),
                format!("duplicate proxy name `{name}`"),
                "Every proxy and built-in adapter name must be unique.",
            ));
        }
    }

    if let Err(err) = GroupPlan::parse(
        &raw.proxy_groups,
        adapters.iter().map(String::as_str),
        raw.proxy_providers.keys().map(String::as_str),
    ) {
        // Avoid duplicating `config.unsupported-option` for `relay` / unknown group type.
        if !err.contains("unsupported type:") {
            findings.push(validation_error(
                "proxy-groups",
                root_ast.and_then(|n| n.key_location("proxy-groups")),
                err,
                "Fix the proxy-group definition or referenced proxy/provider names.",
            ));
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
        findings.push(validation_error(
            "proxy-providers",
            root_ast
                .and_then(|n| n.key_location("proxy-providers"))
                .or_else(|| root_ast.and_then(|n| n.key_location("rule-providers"))),
            err.to_string(),
            "Provider options failed validation.",
        ));
    }

    // 3. Listeners & tunnels validation.
    match listeners {
        Ok(listeners) => {
            let tunnels_seq = root_ast
                .and_then(|n| n.get("tunnels"))
                .and_then(|(_, v)| v.value.as_seq());
            for (idx, tunnel) in listeners.tunnels.iter().enumerate() {
                if !tunnel.proxy.is_empty() && !adapters.contains(&tunnel.proxy) {
                    findings.push(validation_error(
                        format!("tunnels[{idx}]"),
                        tunnels_seq.and_then(|s| s.get(idx)).and_then(span_location),
                        format!("tunnel proxy `{}` not found", tunnel.proxy),
                        "Define the referenced proxy or proxy group, or use a built-in target such as `DIRECT`.",
                    ));
                }
            }
        }
        Err(err) => {
            findings.push(validation_error(
                "listeners",
                root_ast
                    .and_then(|n| n.key_location("listeners"))
                    .or_else(|| root_ast.and_then(|n| n.key_location("tunnels"))),
                err.to_string(),
                "Listener or tunnel configuration failed validation.",
            ));
        }
    }

    // 4. Individual rule syntax / target / provider reference checks (skipping UID when platform mismatch was already emitted).
    validate_rule_list_semantics(
        &raw.rules,
        None,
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
            Some(name),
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
        findings.push(validation_error(
            "dns",
            root_ast.and_then(|n| n.key_location("dns")),
            err,
            "DNS upstream or FakeIP prefix configuration is invalid.",
        ));
    }
    if !raw.dns.fallback.is_empty() {
        for (idx, cidr) in raw.dns.fallback_filter.ipcidr.iter().enumerate() {
            if cidr.parse::<IpPrefix>().is_err() {
                let loc = dns_ast
                    .and_then(|d| d.get("fallback-filter"))
                    .and_then(|(_, f)| f.value.get("ipcidr"))
                    .and_then(|(_, v)| v.value.seq_item_location(idx));
                findings.push(validation_error(
                    format!("dns.fallback-filter.ipcidr[{idx}]"),
                    loc,
                    format!("invalid CIDR `{cidr}` in `dns.fallback-filter.ipcidr`"),
                    "Each entry in `dns.fallback-filter.ipcidr` must be a valid IPv4 or IPv6 CIDR prefix.",
                ));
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
                findings.push(validation_error(
                    format!("dns.{field}.{key}"),
                    loc,
                    format!(
                        "invalid value for `dns.{field}.{key}`: must be string or array"
                    ),
                    "DNS policy entries map a domain/geosite/rule-set selector to a nameserver string or list of strings.",
                ));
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
                findings.push(validation_error(
                    "tun.dns-mode",
                    root_ast
                        .and_then(|n| n.get("tun"))
                        .and_then(|(_, v)| v.value.value_location("dns-mode")),
                    err,
                    "Fix `tun.dns-mode` to `disabled`, `native`, or `hijack`.",
                ));
            }
        }
        if let Err(err) = parse_dns_hijack(&raw.tun.dns_hijack) {
            findings.push(validation_error(
                "tun.dns-hijack",
                root_ast
                    .and_then(|n| n.get("tun"))
                    .and_then(|(_, v)| v.value.key_location("dns-hijack")),
                err,
                "Each `tun.dns-hijack` entry must be an `ip:port` or `any:port` endpoint.",
            ));
        }
    }

    // 7. Hosts validation.
    let mut host_warnings = Vec::new();
    if let Err(err) = raw.validate_hosts(|w| host_warnings.push(w)) {
        findings.push(validation_error(
            "hosts",
            root_ast.and_then(|n| n.key_location("hosts")),
            err,
            "Fix the invalid entry in `hosts`.",
        ));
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
    let home = &options.home;
    #[cfg(feature = "mitm")]
    if options.build.mitm {
        if let Err(err) = crate::config::validate_mitm(&raw.mitm, Some(home)) {
            findings.push(validation_error(
                "mitm",
                root_ast.and_then(|n| n.key_location("mitm")),
                err.to_string(),
                "MITM configuration failed read-only validation.",
            ));
        }
        if let Err(err) = crate::config::validate_http_engine(&raw.http_engine) {
            findings.push(validation_error(
                "http-engine",
                root_ast.and_then(|n| n.key_location("http-engine")),
                err.to_string(),
                "HTTP engine configuration failed validation.",
            ));
        }
        if let Err(err) = crate::config::compile_mitm_rules(
            &raw.rewrite,
            &raw.map_local,
            crate::config::DEFAULT_HTTP_ENGINE_MAX_BODY_SIZE,
            Some(home),
        ) {
            findings.push(validation_error(
                if !raw.rewrite.is_empty() {
                    "rewrite".to_owned()
                } else {
                    "map-local".to_owned()
                },
                root_ast.and_then(|n| {
                    n.key_location("rewrite")
                        .or_else(|| n.key_location("map-local"))
                }),
                err.to_string(),
                "Rewrite or map-local rule failed validation.",
            ));
        }
        if let Err(err) = crate::config::validate_capture(&raw.capture) {
            findings.push(validation_error(
                "capture",
                root_ast.and_then(|n| n.key_location("capture")),
                err.to_string(),
                "Capture configuration failed validation.",
            ));
        }
    }
    #[cfg(feature = "mitm-script")]
    if options.build.mitm_script {
        if let Err(err) = crate::config::validate_scripts(&raw.scripts, Some(home)) {
            findings.push(validation_error(
                "scripts",
                root_ast.and_then(|n| n.key_location("scripts")),
                err.to_string(),
                "Script rule failed read-only validation (no script code was executed).",
            ));
        }
        if let Err(err) = crate::config::validate_modules(&raw.modules, Some(home)) {
            findings.push(validation_error(
                "modules",
                root_ast.and_then(|n| n.key_location("modules")),
                err.to_string(),
                "Module configuration failed read-only validation.",
            ));
        }
    }
}

fn validate_rule_list_semantics(
    lines: &[String],
    sub_rule: Option<&str>,
    seq: Option<&[mahoro_common::yaml::Spanned<YamlNode>]>,
    raw: &RawConfig,
    adapters: &HashSet<String>,
    build: &BuildCapabilities,
    findings: &mut Vec<Finding>,
) {
    for (idx, line) in lines.iter().enumerate() {
        let location = || seq.and_then(|s| s.get(idx)).and_then(span_location);
        let path = || match sub_rule {
            Some(name) => format!("sub-rules[{name}][{idx}]"),
            None => format!("rules[{idx}]"),
        };
        let fields = RuleFields::parse(line, true);
        // Report the platform mismatch even when the target is also invalid.
        let unsupported_uid = !build.is_linux_or_android()
            && match fields.kind() {
                "UID" => true,
                "AND" | "OR" | "NOT" | "SUB-RULE" => {
                    let (_, payload, _, _) = parse_rule_payload(line, true);
                    payload.to_ascii_uppercase().contains("(UID,")
                }
                _ => false,
            };
        if unsupported_uid {
            let label = match sub_rule {
                Some(name) => format!("sub-rule `{name}`"),
                None => "rule".to_owned(),
            };
            findings.push(unsupported_platform(
                Severity::Error,
                path(),
                location(),
                format!("{label} #{} uses `UID`, which is not supported on `{}`", idx + 1, build.target_os),
                "`UID` routing rules are only supported on Linux and Android and fail validation on other platforms.",
            ));
        }
        let target = fields.target();
        if target.is_empty() {
            findings.push(validation_error(
                path(),
                location(),
                format!("rule #{} has invalid format (missing target)", idx + 1),
                "Each rule must specify a target adapter or sub-rule name.",
            ));
            continue;
        }
        if fields.kind() == "SUB-RULE" {
            if !raw.sub_rules.contains_key(target) {
                findings.push(validation_error(
                    path(),
                    location(),
                    format!("rule #{} references unknown sub-rule `{target}`", idx + 1),
                    "Define the target chain under `sub-rules`.",
                ));
                continue;
            }
        } else if !adapters.contains(target) {
            findings.push(validation_error(
                path(),
                location(),
                format!("rule #{} references unknown proxy `{target}`", idx + 1),
                "Define the referenced proxy or proxy group, or use a built-in target such as `DIRECT` or `REJECT`.",
            ));
            continue;
        }

        // Skip compile error if UID platform mismatch was already reported.
        if unsupported_uid {
            continue;
        }

        match fields.compile(None) {
            Ok(rule) => {
                if let Some(missing) = find_missing_rule_provider(&rule, raw) {
                    findings.push(validation_error(
                        path(),
                        location(),
                        format!(
                            "rule #{} references undefined rule-set `{missing}`",
                            idx + 1
                        ),
                        "Declare the rule provider under `rule-providers`.",
                    ));
                }
            }
            Err(err) => {
                findings.push(validation_error(
                    path(),
                    location(),
                    format!("rule #{} is invalid: {err}", idx + 1),
                    "Fix the rule type or payload syntax.",
                ));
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
