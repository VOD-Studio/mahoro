//! DNS fallback effectiveness lint checks.

use std::collections::BTreeSet;

use crate::config::RawConfig;

use super::super::yaml_ast::YamlNode;
use super::super::{Finding, RelatedLocation, Severity};

/// Checks for ineffective DNS fallback configurations.
pub(crate) fn check_dns_fallback(
    raw: &RawConfig,
    root_ast: Option<&YamlNode>,
    findings: &mut Vec<Finding>,
) {
    let dns_ast = root_ast.and_then(|n| n.get("dns")).map(|(_, v)| &v.value);
    let has_fallback_yaml = dns_ast.and_then(|d| d.get("fallback")).is_some();
    let has_filter_yaml = dns_ast.and_then(|d| d.get("fallback-filter")).is_some();
    let has_lazy_yaml = dns_ast.and_then(|d| d.get("fallback-lazy-query")).is_some();

    if !raw.dns.enable {
        if !raw.dns.fallback.is_empty() || has_filter_yaml || raw.dns.fallback_lazy_query {
            let loc = dns_ast
                .and_then(|d| {
                    d.key_location("fallback")
                        .or_else(|| d.key_location("fallback-filter"))
                        .or_else(|| d.key_location("fallback-lazy-query"))
                })
                .or_else(|| root_ast.and_then(|n| n.key_location("dns")));
            findings.push(Finding {
                code: "dns.fallback-ineffective".to_owned(),
                severity: Severity::Warning,
                path: if !raw.dns.fallback.is_empty() {
                    "dns.fallback".to_owned()
                } else if has_filter_yaml {
                    "dns.fallback-filter".to_owned()
                } else {
                    "dns.fallback-lazy-query".to_owned()
                },
                location: loc,
                message: "DNS fallback options have no effect while `dns.enable` is `false`"
                    .to_owned(),
                explanation: "When `dns.enable` is `false`, Mahoro uses the system resolver and ignores `dns.fallback`, `dns.fallback-filter`, and `dns.fallback-lazy-query`.".to_owned(),
                related: Vec::new(),
            });
        }
        return;
    }

    if raw.dns.fallback.is_empty() {
        if has_filter_yaml {
            findings.push(Finding {
                code: "dns.fallback-ineffective".to_owned(),
                severity: Severity::Warning,
                path: "dns.fallback-filter".to_owned(),
                location: dns_ast.and_then(|d| d.key_location("fallback-filter")),
                message: "`dns.fallback-filter` has no effect because `dns.fallback` is empty"
                    .to_owned(),
                explanation: "Mahoro skips `dns.fallback-filter` completely unless at least one upstream server is configured in `dns.fallback`.".to_owned(),
                related: Vec::new(),
            });
        }
        if raw.dns.fallback_lazy_query && has_lazy_yaml {
            findings.push(Finding {
                code: "dns.fallback-ineffective".to_owned(),
                severity: Severity::Warning,
                path: "dns.fallback-lazy-query".to_owned(),
                location: dns_ast.and_then(|d| d.key_location("fallback-lazy-query")),
                message: "`dns.fallback-lazy-query` has no effect because `dns.fallback` is empty"
                    .to_owned(),
                explanation: "Configure at least one server in `dns.fallback` or remove `dns.fallback-lazy-query`.".to_owned(),
                related: Vec::new(),
            });
        }
        return;
    }

    // `dns.enable == true` and `dns.fallback` is non-empty.
    let filter = &raw.dns.fallback_filter;
    let filter_ast = dns_ast
        .and_then(|d| d.get("fallback-filter"))
        .map(|(_, v)| &v.value);

    if !filter.geoip && filter_ast.and_then(|f| f.get("geoip-code")).is_some() {
        findings.push(Finding {
            code: "dns.fallback-ineffective".to_owned(),
            severity: Severity::Warning,
            path: "dns.fallback-filter.geoip-code".to_owned(),
            location: filter_ast.and_then(|f| f.key_location("geoip-code")),
            message: "`dns.fallback-filter.geoip-code` is ignored while `geoip` is `false`"
                .to_owned(),
            explanation: "Set `dns.fallback-filter.geoip: true` to enable GeoIP fallback classification, or remove `geoip-code`.".to_owned(),
            related: Vec::new(),
        });
    }

    if filter.geoip && filter.geoip_code.trim().is_empty() {
        findings.push(Finding {
            code: "dns.fallback-ineffective".to_owned(),
            severity: Severity::Warning,
            path: "dns.fallback-filter.geoip-code".to_owned(),
            location: filter_ast
                .and_then(|f| f.value_location("geoip-code"))
                .or_else(|| dns_ast.and_then(|d| d.key_location("fallback-filter"))),
            message: "`dns.fallback-filter.geoip-code` is empty while `geoip` is `true`"
                .to_owned(),
            explanation: "Specify a country code (such as `CN`) or `LAN`, or disable `dns.fallback-filter.geoip`.".to_owned(),
            related: Vec::new(),
        });
    }

    if !filter.geoip
        && filter.ipcidr.is_empty()
        && filter.domain.is_empty()
        && filter.geosite.is_empty()
    {
        findings.push(Finding {
            code: "dns.fallback-ineffective".to_owned(),
            severity: Severity::Warning,
            path: "dns.fallback-filter".to_owned(),
            location: dns_ast
                .and_then(|d| d.key_location("fallback-filter"))
                .or_else(|| dns_ast.and_then(|d| d.key_location("fallback"))),
            message: "`dns.fallback` has no active fallback filter rules".to_owned(),
            explanation: "With `geoip: false` and empty `ipcidr`, `domain`, and `geosite` lists, primary responses containing any IP address are always accepted and fallback is never triggered by filter criteria.".to_owned(),
            related: Vec::new(),
        });
    }

    // Check if an unconditional catch-all `nameserver-policy` bypasses `dns.fallback` for all domains.
    if let Some((key, _)) = raw.dns.nameserver_policy.iter().find(|(k, _)| {
        let trimmed = k.trim();
        matches!(trimmed, "*" | "+" | "+." | "+.*" | "*.*")
    }) {
        let policy_loc = dns_ast
            .and_then(|d| d.get("nameserver-policy"))
            .and_then(|(_, v)| v.value.key_location(key))
            .or_else(|| dns_ast.and_then(|d| d.key_location("nameserver-policy")));
        findings.push(Finding {
            code: "dns.fallback-ineffective".to_owned(),
            severity: Severity::Warning,
            path: format!("dns.nameserver-policy.{key}"),
            location: policy_loc,
            message: format!(
                "catch-all `dns.nameserver-policy` entry `{key}` bypasses `dns.fallback`"
            ),
            explanation: "Domains matched by `dns.nameserver-policy` skip `dns.fallback` comparison; an unconditional catch-all policy entry prevents `dns.fallback` from taking effect.".to_owned(),
            related: vec![RelatedLocation {
                path: "dns.fallback".to_owned(),
                location: dns_ast.and_then(|d| d.key_location("fallback")),
                message: "configured fallback servers".to_owned(),
            }],
        });
    }

    // Check if `dns.fallback` duplicates `dns.nameserver` identically.
    if has_fallback_yaml && !raw.dns.nameserver.is_empty() {
        let primary_set: BTreeSet<&str> = raw.dns.nameserver.iter().map(|s| s.trim()).collect();
        let fallback_set: BTreeSet<&str> = raw.dns.fallback.iter().map(|s| s.trim()).collect();
        if primary_set == fallback_set {
            findings.push(Finding {
                code: "dns.fallback-ineffective".to_owned(),
                severity: Severity::Warning,
                path: "dns.fallback".to_owned(),
                location: dns_ast.and_then(|d| d.key_location("fallback")),
                message: "`dns.fallback` lists the exact same upstream servers as `dns.nameserver`"
                    .to_owned(),
                explanation: "Falling back to identical nameservers does not provide an alternative resolution path.".to_owned(),
                related: vec![RelatedLocation {
                    path: "dns.nameserver".to_owned(),
                    location: dns_ast.and_then(|d| d.key_location("nameserver")),
                    message: "primary nameserver list".to_owned(),
                }],
            });
        }
    }
}
