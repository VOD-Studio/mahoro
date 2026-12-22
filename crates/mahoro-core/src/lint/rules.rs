//! Standalone static routing-rule analyzer.
//!
//! Operates strictly over parsed YAML rule lines and static adapter capability metadata,
//! completely separate from the runtime `CompiledRuleTable` and `RuleWrapper`.
//!
//! Detects:
//! - Duplicate rules (`rule.duplicate`)
//! - Domain shadowing (`rule.shadowed-domain`)
//! - CIDR shadowing (`rule.shadowed-cidr`)
//! - Rules after an unconditional terminal match (`rule.unreachable-after-match`)
//!
//! False-positive controls:
//! - Conditional rules (`AND`, `OR`, `NOT`, `SUB-RULE`, port/process/network/geo rules)
//!   are never treated as unconditional blockers.
//! - Disabled rules (from `LintOptions::disabled_rules` / `disabled_sub_rules`) are skipped
//!   as blockers.
//! - `PASS` and `PASS-RULE` (and any proxy group that can resolve to them) are never
//!   treated as blockers.
//! - Unresolved `RULE-SET` provider rules are never treated as unconditional blockers.
//! - A rule whose target is statically proven not to support UDP can be skipped at runtime
//!   for UDP packets (`tunnel.rs`), so it is not treated as an unconditional blocker for
//!   later rules that may still match UDP traffic.

use std::collections::{HashMap, HashSet};

use mahoro_common::structure::StructureDecoder;
use mahoro_rules::cidr::{IpPrefix, IpRange};
use mahoro_rules::mrs::RuleBehavior;
use mahoro_rules::rule::common::parse_params;
use mahoro_rules::rule::parser::parse_rule_payload;
use mahoro_rules::wildcard;

use crate::config::RawConfig;

use super::capabilities::{AdapterCapabilities, UdpSupport};
use super::yaml_ast::{YamlNode, span_location};
use super::{Finding, LintOptions, RelatedLocation, Severity, SourceLocation};

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedMatcher {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainWildcard(String),
    IpCidr {
        canonical: String,
        range: IpRange,
        is_src: bool,
        no_resolve: bool,
    },
    Match,
    /// Conditional or opaque rule (e.g., `AND`, `OR`, `NOT`, `SUB-RULE`, `RULE-SET`, `GEOIP`, `DST-PORT`).
    Conditional {
        kind: String,
        payload: String,
        params: Vec<String>,
        tcp_only: bool,
    },
}

#[derive(Debug, Clone)]
struct AnalyzedRule {
    /// 1-based rule number in the originating rule list.
    number: usize,
    /// Config path, e.g. `rules[2]` or `sub-rules[corp][1]`.
    path: String,
    location: Option<SourceLocation>,
    display: String,
    matcher: ParsedMatcher,
    target: String,
    /// Whether this rule is statically disabled.
    disabled: bool,
    /// Whether this rule can act as an unconditional blocker for later rules.
    is_pass_through: bool,
    /// Static UDP support of the rule's target adapter.
    target_udp: UdpSupport,
}

impl AnalyzedRule {
    /// Returns true if `self` (an earlier rule) can unconditionally block `later`
    /// with respect to disabled state, PASS/PASS-RULE, and UDP skip semantics.
    fn can_block(&self, later: &AnalyzedRule) -> bool {
        if self.disabled || self.is_pass_through {
            return false;
        }
        // At runtime, Mahoro skips a matched rule when metadata is UDP and `!adapter.support_udp()`.
        // Therefore an earlier rule whose target lacks UDP does NOT block a later rule unless:
        // - the later rule is TCP-only, OR
        // - the later rule targets the exact same adapter or also lacks UDP.
        if self.target_udp == UdpSupport::Unsupported
            && !later.is_tcp_only()
            && later.target_udp != UdpSupport::Unsupported
            && later.target != self.target
        {
            return false;
        }
        true
    }

    fn is_tcp_only(&self) -> bool {
        matches!(
            &self.matcher,
            ParsedMatcher::Conditional { tcp_only: true, .. }
        )
    }

    /// Exact duplicate key (normalized kind + payload + relevant flags).
    fn duplicate_key(&self) -> Option<String> {
        match &self.matcher {
            ParsedMatcher::Domain(d) => Some(format!("DOMAIN:{d}")),
            ParsedMatcher::DomainSuffix(s) => Some(format!("DOMAIN-SUFFIX:{s}")),
            ParsedMatcher::DomainKeyword(k) => Some(format!("DOMAIN-KEYWORD:{k}")),
            ParsedMatcher::DomainWildcard(w) => Some(format!("DOMAIN-WILDCARD:{w}")),
            ParsedMatcher::IpCidr {
                canonical,
                is_src,
                no_resolve,
                ..
            } => Some(format!("IP-CIDR:{canonical}:src={is_src}:nr={no_resolve}")),
            ParsedMatcher::Match => Some("MATCH".to_owned()),
            ParsedMatcher::Conditional {
                kind,
                payload,
                params,
                ..
            } => {
                // Unresolved RULE-SET / conditional duplicates with identical spelling are still duplicates
                // when the earlier rule is active & non-PASS.
                Some(format!("{kind}:{payload}:{}", params.join(",")))
            }
        }
    }
}

/// Analyzes top-level `rules`, nested `sub-rules`, `dns.fake-ip-filter` (when `rule` mode),
/// and inline `rule-providers.*.payload` lists.
pub(crate) fn analyze_all_rules(
    raw: &RawConfig,
    root_ast: Option<&YamlNode>,
    caps: &AdapterCapabilities,
    options: &LintOptions,
    findings: &mut Vec<Finding>,
) {
    // 1. Top-level `rules:`
    let rules_seq = root_ast
        .and_then(|n| n.get("rules"))
        .and_then(|(_, v)| v.value.as_seq());
    analyze_rule_list(
        &raw.rules,
        "rules",
        rules_seq,
        caps,
        &options.disabled_rules,
        true,
        findings,
    );

    // 2. Nested `sub-rules.<name>:`
    let sub_rules_map = root_ast
        .and_then(|n| n.get("sub-rules"))
        .and_then(|(_, v)| v.value.as_map());
    for (name, lines) in &raw.sub_rules {
        let seq = sub_rules_map
            .and_then(|m| m.iter().find(|(k, _)| k.value.as_str() == name))
            .and_then(|(_, v)| v.value.as_seq());
        let disabled = options
            .disabled_sub_rules
            .get(name)
            .cloned()
            .unwrap_or_default();
        analyze_rule_list(
            lines,
            &format!("sub-rules[{name}]"),
            seq,
            caps,
            &disabled,
            true,
            findings,
        );
    }

    // 3. `dns.fake-ip-filter` when `enhanced-mode: fake-ip` and `fake-ip-filter-mode: rule`
    if raw.dns.enable && raw.dns.fake_ip_uses_rules() && !raw.dns.fake_ip_filter.is_empty() {
        let seq = root_ast
            .and_then(|n| n.get("dns"))
            .and_then(|(_, v)| v.value.get("fake-ip-filter"))
            .and_then(|(_, v)| v.value.as_seq());
        let empty = HashSet::new();
        analyze_rule_list(
            &raw.dns.fake_ip_filter,
            "dns.fake-ip-filter",
            seq,
            caps,
            &empty,
            false,
            findings,
        );
    }

    // 4. Inline `rule-providers.<name>.payload`
    let rp_map = root_ast
        .and_then(|n| n.get("rule-providers"))
        .and_then(|(_, v)| v.value.as_map());
    for (name, def) in &raw.rule_providers {
        let decoder = StructureDecoder::new_weak(def);
        let Ok(Some(vehicle)) = decoder.get_string_opt("type") else {
            continue;
        };
        if !vehicle.eq_ignore_ascii_case("inline") {
            continue;
        }
        let Ok(Some(behavior_str)) = decoder.get_string_opt("behavior") else {
            continue;
        };
        let Ok(behavior) = RuleBehavior::parse(&behavior_str) else {
            continue;
        };
        let Ok(Some(payload)) = decoder.get_string_slice_opt("payload") else {
            continue;
        };
        let seq = rp_map
            .and_then(|m| m.iter().find(|(k, _)| k.value.as_str() == name))
            .and_then(|(_, v)| v.value.get_ci("payload"))
            .and_then(|(_, v)| v.value.as_seq());
        analyze_inline_provider_payload(name, behavior, &payload, seq, findings);
    }
}

fn analyze_rule_list(
    lines: &[String],
    prefix: &str,
    seq: Option<&[mahoro_common::yaml::Spanned<YamlNode>]>,
    caps: &AdapterCapabilities,
    disabled: &HashSet<usize>,
    routing_targets: bool,
    findings: &mut Vec<Finding>,
) {
    let parsed: Vec<AnalyzedRule> = lines
        .iter()
        .enumerate()
        .map(|(idx, line)| {
            let loc = seq.and_then(|items| items.get(idx)).and_then(span_location);
            parse_analyzed_rule(
                idx,
                prefix,
                line,
                loc,
                caps,
                disabled.contains(&idx),
                routing_targets,
            )
        })
        .collect();

    run_list_checks(&parsed, findings);
}

fn parse_analyzed_rule(
    idx: usize,
    prefix: &str,
    line: &str,
    location: Option<SourceLocation>,
    caps: &AdapterCapabilities,
    disabled: bool,
    routing_targets: bool,
) -> AnalyzedRule {
    let (kind, payload, target, params) = parse_rule_payload(line, true);
    let display = if kind == "MATCH" {
        format!("MATCH,{target}")
    } else if params.is_empty() {
        format!("{kind},{payload}")
    } else {
        format!("{kind},{payload},{}", params.join(","))
    };
    let matcher = classify_matcher(&kind, &payload, &params);
    let is_pass_through = if routing_targets {
        caps.can_pass_through(&target) || kind == "SUB-RULE"
    } else {
        false
    };
    let target_udp = if routing_targets {
        caps.udp_support(&target)
    } else {
        UdpSupport::Supported
    };

    AnalyzedRule {
        number: idx + 1,
        path: format!("{prefix}[{idx}]"),
        location,
        display,
        matcher,
        target,
        disabled,
        is_pass_through,
        target_udp,
    }
}

fn classify_matcher(kind: &str, payload: &str, params: &[String]) -> ParsedMatcher {
    match kind {
        "DOMAIN" => ParsedMatcher::Domain(payload.to_ascii_lowercase()),
        "DOMAIN-SUFFIX" => ParsedMatcher::DomainSuffix(payload.to_ascii_lowercase()),
        "DOMAIN-KEYWORD" => ParsedMatcher::DomainKeyword(payload.to_ascii_lowercase()),
        "DOMAIN-WILDCARD" => ParsedMatcher::DomainWildcard(payload.to_ascii_lowercase()),
        "IP-CIDR" | "IP-CIDR6" => {
            let (is_src, no_resolve) = parse_params(params);
            if let Ok(prefix) = payload.parse::<IpPrefix>() {
                let range = prefix.to_range();
                let canonical = format!("{}/{}", range.from_addr(), prefix.bits());
                ParsedMatcher::IpCidr {
                    canonical,
                    range,
                    is_src,
                    no_resolve,
                }
            } else {
                ParsedMatcher::Conditional {
                    kind: kind.to_owned(),
                    payload: payload.to_owned(),
                    params: params.to_vec(),
                    tcp_only: false,
                }
            }
        }
        "SRC-IP-CIDR" => {
            if let Ok(prefix) = payload.parse::<IpPrefix>() {
                let range = prefix.to_range();
                let canonical = format!("{}/{}", range.from_addr(), prefix.bits());
                ParsedMatcher::IpCidr {
                    canonical,
                    range,
                    is_src: true,
                    no_resolve: true,
                }
            } else {
                ParsedMatcher::Conditional {
                    kind: kind.to_owned(),
                    payload: payload.to_owned(),
                    params: params.to_vec(),
                    tcp_only: false,
                }
            }
        }
        "MATCH" => ParsedMatcher::Match,
        "NETWORK" => ParsedMatcher::Conditional {
            kind: kind.to_owned(),
            payload: payload.to_ascii_lowercase(),
            params: params.to_vec(),
            tcp_only: payload.eq_ignore_ascii_case("tcp"),
        },
        _ => ParsedMatcher::Conditional {
            kind: kind.to_owned(),
            payload: payload.to_owned(),
            params: params.to_vec(),
            tcp_only: false,
        },
    }
}

fn run_list_checks(rules: &[AnalyzedRule], findings: &mut Vec<Finding>) {
    let mut first_terminal_match: Option<&AnalyzedRule> = None;
    let mut seen_exact: HashMap<String, Vec<&AnalyzedRule>> = HashMap::new();
    let mut active_domains: Vec<&AnalyzedRule> = Vec::new();
    let mut active_cidrs: Vec<&AnalyzedRule> = Vec::new();

    for rule in rules {
        // 1. Unreachable after an unconditional terminal match.
        if let Some(blocker) = first_terminal_match
            && blocker.can_block(rule)
        {
            findings.push(Finding {
                code: "rule.unreachable-after-match".to_owned(),
                severity: Severity::Warning,
                path: rule.path.clone(),
                location: rule.location.clone(),
                message: format!(
                    "rule #{} (`{}`) is unreachable after unconditional terminal match at rule #{} (`{}`)",
                    rule.number, rule.display, blocker.number, blocker.display
                ),
                explanation: format!(
                    "Rule #{} matches all traffic unconditionally before rule #{} is reached, so rule #{} can never match.",
                    blocker.number, rule.number, rule.number
                ),
                related: vec![RelatedLocation {
                    path: blocker.path.clone(),
                    location: blocker.location.clone(),
                    message: format!("unconditional terminal match at rule #{}", blocker.number),
                }],
            });
            continue;
        }

        // 2. Exact duplicate rule check.
        let mut reported_duplicate = false;
        if let Some(key) = rule.duplicate_key()
            && let Some(prev_list) = seen_exact.get(&key)
            && let Some(prev) = prev_list.iter().copied().find(|prev| prev.can_block(rule))
        {
            let target_note = if prev.target == rule.target {
                format!(
                    "Rule #{} has the same matcher and target (`{}`) as rule #{} and is redundant.",
                    rule.number, rule.target, prev.number
                )
            } else {
                format!(
                    "Rule #{} has the same matcher as rule #{} (which routes to `{}`), so rule #{} (routing to `{}`) can never match.",
                    rule.number, prev.number, prev.target, rule.number, rule.target
                )
            };
            findings.push(Finding {
                code: "rule.duplicate".to_owned(),
                severity: Severity::Warning,
                path: rule.path.clone(),
                location: rule.location.clone(),
                message: format!(
                    "rule #{} (`{}`) duplicates earlier rule #{} (`{}`)",
                    rule.number, rule.display, prev.number, prev.display
                ),
                explanation: target_note,
                related: vec![RelatedLocation {
                    path: prev.path.clone(),
                    location: prev.location.clone(),
                    message: format!("earlier duplicate rule #{}", prev.number),
                }],
            });
            reported_duplicate = true;
        }

        // 3. Domain shadowing (if not already reported as an exact duplicate).
        if !reported_duplicate
            && matches!(
                rule.matcher,
                ParsedMatcher::Domain(_)
                    | ParsedMatcher::DomainSuffix(_)
                    | ParsedMatcher::DomainKeyword(_)
                    | ParsedMatcher::DomainWildcard(_)
            )
            && let Some(shadower) = active_domains
                .iter()
                .copied()
                .find(|prev| prev.can_block(rule) && domain_shadows(&prev.matcher, &rule.matcher))
        {
            findings.push(Finding {
                code: "rule.shadowed-domain".to_owned(),
                severity: Severity::Warning,
                path: rule.path.clone(),
                location: rule.location.clone(),
                message: format!(
                    "rule #{} (`{}`) is shadowed by rule #{} (`{}`)",
                    rule.number, rule.display, shadower.number, shadower.display
                ),
                explanation: format!(
                    "Rule #{} unconditionally matches every domain matched by rule #{} before rule #{} is evaluated.",
                    shadower.number, rule.number, rule.number
                ),
                related: vec![RelatedLocation {
                    path: shadower.path.clone(),
                    location: shadower.location.clone(),
                    message: format!("earlier shadowing rule #{}", shadower.number),
                }],
            });
        }

        // 4. CIDR shadowing (if not already reported as an exact duplicate).
        if !reported_duplicate
            && matches!(rule.matcher, ParsedMatcher::IpCidr { .. })
            && let Some(shadower) = active_cidrs
                .iter()
                .copied()
                .find(|prev| prev.can_block(rule) && cidr_shadows(&prev.matcher, &rule.matcher))
        {
            findings.push(Finding {
                code: "rule.shadowed-cidr".to_owned(),
                severity: Severity::Warning,
                path: rule.path.clone(),
                location: rule.location.clone(),
                message: format!(
                    "rule #{} (`{}`) is shadowed by rule #{} (`{}`)",
                    rule.number, rule.display, shadower.number, shadower.display
                ),
                explanation: format!(
                    "Rule #{} covers the entire IP prefix matched by rule #{} before rule #{} is evaluated.",
                    shadower.number, rule.number, rule.number
                ),
                related: vec![RelatedLocation {
                    path: shadower.path.clone(),
                    location: shadower.location.clone(),
                    message: format!("earlier shadowing rule #{}", shadower.number),
                }],
            });
        }

        // Record this rule as a potential earlier blocker ONLY if active and non-PASS.
        if !rule.disabled && !rule.is_pass_through {
            if let Some(key) = rule.duplicate_key() {
                seen_exact.entry(key).or_default().push(rule);
            }
            match &rule.matcher {
                ParsedMatcher::Match => {
                    if first_terminal_match.is_none() {
                        first_terminal_match = Some(rule);
                    }
                }
                ParsedMatcher::Domain(_)
                | ParsedMatcher::DomainSuffix(_)
                | ParsedMatcher::DomainKeyword(_)
                | ParsedMatcher::DomainWildcard(_) => {
                    active_domains.push(rule);
                }
                ParsedMatcher::IpCidr { .. } => {
                    active_cidrs.push(rule);
                }
                ParsedMatcher::Conditional { .. } => {}
            }
        }
    }
}

fn analyze_inline_provider_payload(
    name: &str,
    behavior: RuleBehavior,
    payload: &[String],
    seq: Option<&[mahoro_common::yaml::Spanned<YamlNode>]>,
    findings: &mut Vec<Finding>,
) {
    let prefix = format!("rule-providers.{name}.payload");
    let rules: Vec<AnalyzedRule> = payload
        .iter()
        .enumerate()
        .filter_map(|(idx, line)| {
            let loc = seq.and_then(|items| items.get(idx)).and_then(span_location);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let (matcher, display) = match behavior {
                RuleBehavior::Classical => {
                    let (kind, p, _, params) = parse_rule_payload(trimmed, false);
                    let display = if params.is_empty() {
                        format!("{kind},{p}")
                    } else {
                        format!("{kind},{p},{}", params.join(","))
                    };
                    (classify_matcher(&kind, &p, &params), display)
                }
                RuleBehavior::Domain => {
                    let lower = trimmed.to_ascii_lowercase();
                    if let Some(suffix) = lower.strip_prefix("+.") {
                        (
                            ParsedMatcher::DomainSuffix(suffix.to_owned()),
                            trimmed.to_owned(),
                        )
                    } else if lower.contains('*') || lower.contains('+') {
                        (ParsedMatcher::DomainWildcard(lower), trimmed.to_owned())
                    } else {
                        (ParsedMatcher::Domain(lower), trimmed.to_owned())
                    }
                }
                RuleBehavior::IpCidr => {
                    if let Ok(pfx) = trimmed.parse::<IpPrefix>() {
                        let range = pfx.to_range();
                        let canonical = format!("{}/{}", range.from_addr(), pfx.bits());
                        (
                            ParsedMatcher::IpCidr {
                                canonical,
                                range,
                                is_src: false,
                                no_resolve: false,
                            },
                            trimmed.to_owned(),
                        )
                    } else {
                        return None;
                    }
                }
            };
            Some(AnalyzedRule {
                number: idx + 1,
                path: format!("{prefix}[{idx}]"),
                location: loc,
                display,
                matcher,
                target: name.to_owned(),
                disabled: false,
                is_pass_through: false,
                target_udp: UdpSupport::Supported,
            })
        })
        .collect();

    run_list_checks(&rules, findings);
}

/// Returns `true` when `earlier` statically matches a strict superset (or equal set of a different kind)
/// of every domain matched by `later`.
fn domain_shadows(earlier: &ParsedMatcher, later: &ParsedMatcher) -> bool {
    match (earlier, later) {
        (ParsedMatcher::DomainSuffix(s1), ParsedMatcher::Domain(d2)) => {
            valid_suffix(s1) && suffix_covers_domain(s1, d2)
        }
        (ParsedMatcher::DomainSuffix(s1), ParsedMatcher::DomainSuffix(s2)) => {
            valid_suffix(s1) && valid_suffix(s2) && s1 != s2 && suffix_covers_domain(s1, s2)
        }
        (ParsedMatcher::DomainSuffix(s1), ParsedMatcher::DomainWildcard(w2)) => {
            valid_suffix(s1) && !w2.is_empty() && suffix_covers_wildcard(s1, w2)
        }
        (ParsedMatcher::DomainKeyword(k1), ParsedMatcher::Domain(d2)) => {
            !k1.is_empty() && d2.contains(k1.as_str())
        }
        (ParsedMatcher::DomainKeyword(k1), ParsedMatcher::DomainSuffix(s2)) => {
            !k1.is_empty() && s2.contains(k1.as_str())
        }
        (ParsedMatcher::DomainKeyword(k1), ParsedMatcher::DomainKeyword(k2)) => {
            !k1.is_empty() && k1 != k2 && k2.contains(k1.as_str())
        }
        (ParsedMatcher::DomainWildcard(w1), ParsedMatcher::Domain(d2)) => {
            !w1.is_empty() && wildcard::r#match(w1, d2)
        }
        _ => false,
    }
}

fn valid_suffix(suffix: &str) -> bool {
    !suffix.is_empty() && !suffix.starts_with('.')
}

fn suffix_covers_domain(suffix: &str, domain: &str) -> bool {
    domain == suffix
        || domain
            .strip_suffix(suffix)
            .is_some_and(|head| head.ends_with('.'))
}

fn suffix_covers_wildcard(suffix: &str, pattern: &str) -> bool {
    if pattern == suffix {
        return true;
    }
    pattern
        .strip_suffix(suffix)
        .is_some_and(|head| head.ends_with('.'))
}

/// Returns `true` when `earlier` statically covers the entire IP range of `later`
/// with compatible source/destination and `no-resolve` semantics.
fn cidr_shadows(earlier: &ParsedMatcher, later: &ParsedMatcher) -> bool {
    let (
        ParsedMatcher::IpCidr {
            range: r1,
            is_src: src1,
            no_resolve: nr1,
            ..
        },
        ParsedMatcher::IpCidr {
            range: r2,
            is_src: src2,
            no_resolve: nr2,
            ..
        },
    ) = (earlier, later)
    else {
        return false;
    };

    if src1 != src2 {
        return false;
    }
    // A `no-resolve` destination CIDR does NOT shadow a resolving destination CIDR because
    // domain-based requests without a pre-resolved IP skip `no-resolve` and still reach `later`.
    if !src1 && *nr1 && !*nr2 {
        return false;
    }
    range_contains(*r1, *r2)
}

fn range_contains(outer: IpRange, inner: IpRange) -> bool {
    match (outer, inner) {
        (IpRange::V4(a_from, a_to), IpRange::V4(b_from, b_to)) => a_from <= b_from && a_to >= b_to,
        (IpRange::V6(a_from, a_to), IpRange::V6(b_from, b_to)) => a_from <= b_from && a_to >= b_to,
        _ => false,
    }
}
