//! Analyze each source chain independently. The maps below contain original
//! one-based ordinals, never indices from the runtime's optimized rule table.

use std::collections::{HashMap, VecDeque};

use mahoro_common::constant::RuleType;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_core::config::RawConfig;
use mahoro_outbound::group::GroupPlan;
use mahoro_rules::cidr::IpPrefix;
use mahoro_rules::rule::parser::RuleFields;
use mahoro_rules::rule::{Rule, RuleError, RuleIndexKind};

use super::{Error, Node, Report, Warning};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Capability {
    Terminal,
    TcpOnly,
    Unknown,
}
use Capability::*;

type Targets<'a> = HashMap<&'a str, Capability>;

fn proxy(fields: StructureDecoder<'_>, udp: Option<&DynValue>) -> Capability {
    let Some(DynValue::String(kind)) = fields.get("type") else {
        return Unknown;
    };
    if matches!(kind.as_str(), "rematch" | "dns") {
        return Unknown;
    }
    if let Some(DynValue::Map(map)) = fields.get("smux") {
        let opts = StructureDecoder::new_proxy_or_inbound(map);
        if opts.get_bool_opt("enabled") == Ok(Some(true))
            && matches!(opts.get_bool_opt("only-tcp"), Ok(None | Some(false)))
        {
            return Terminal;
        }
    }
    match kind.as_str() {
        "http" | "ssh" => TcpOnly,
        "direct" | "reject" | "hysteria2" => Terminal,
        "wireguard" | "anytls" => match fields.get_bool_opt("udp") {
            Ok(Some(true)) => Terminal,
            Ok(_) => TcpOnly,
            Err(_) => Unknown,
        },
        "ss" | "socks5" | "vmess" | "vless" | "trojan" => match udp {
            Some(DynValue::Bool(true)) => Terminal,
            Some(DynValue::String(s))
                if s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes") || s == "1" =>
            {
                Terminal
            }
            None | Some(DynValue::Bool(false) | DynValue::Null) => TcpOnly,
            _ => Unknown,
        },
        _ => Unknown,
    }
}

fn targets<'a>(report: &mut Report, root: &Node, raw: &'a RawConfig) -> Targets<'a> {
    let mut targets = HashMap::from([
        ("DIRECT", Terminal),
        ("REJECT", Terminal),
        ("REJECT-DROP", Terminal),
        ("COMPATIBLE", Terminal),
        ("PASS", Unknown),
        ("PASS-RULE", Unknown),
    ]);
    for (i, fields) in raw.proxies.iter().enumerate() {
        if let Some(DynValue::String(name)) = fields.get("name")
            && targets
                .insert(
                    name,
                    proxy(
                        StructureDecoder::new_proxy_or_inbound(fields),
                        fields.get("udp"),
                    ),
                )
                .is_some()
        {
            report.add(
                Error,
                "duplicate-proxy",
                format!("proxies[{i}].name"),
                root.field("proxies").item(i).field("name").at,
                "This proxy name is already in use, possibly by a built-in adapter.",
            );
        }
    }
    let valid = GroupPlan::parse(
        &raw.proxy_groups,
        targets.keys().copied(),
        raw.proxy_providers.keys().map(String::as_str),
    );
    if let Err(error) = valid {
        let (path, node) = if error.contains("provider called `default`") {
            ("proxy-providers", root.field("proxy-providers"))
        } else {
            ("proxy-groups", root.field("proxy-groups"))
        };
        let (code, message) = if error.contains("relay type was removed") {
            (
                "unsupported-option",
                "Relay groups were removed. Use dialer-proxy to chain adapters.",
            )
        } else if error.contains("unsupported type") {
            (
                "unsupported-option",
                "Unknown proxy group type. Use select, url-test, fallback, load-balance or smart.",
            )
        } else {
            (
                "invalid-group",
                "Check for missing members or providers, duplicate or reserved names, cycles and malformed group options.",
            )
        };
        if let Some(index) = raw.proxy_groups.iter().position(|map| {
            matches!(StructureDecoder::new_weak(map).get("type"), Some(DynValue::String(kind)) if kind == "relay")
        }) && error.contains("relay type was removed") {
            report.add(Error, code, format!("proxy-groups[{index}].type"), node.item(index).field("type").at, message);
        } else {
            report.add(Error, code, path, node.at, message);
        }
        for group in &raw.proxy_groups {
            if let Some(DynValue::String(name)) = group.get("name") {
                targets.insert(name, Unknown);
            }
        }
        targets.entry("GLOBAL").or_insert(Unknown);
        return targets;
    }
    targets.entry("GLOBAL").or_insert(Unknown);
    // Resolve fixed groups in dependency order. No assumption about selected
    // members, provider contents, filters, or the first probe result is sound.
    let mut waiting: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut pending = Vec::new();
    let mut ready = VecDeque::new();
    for map in &raw.proxy_groups {
        let Some(DynValue::String(name)) = map.get("name") else {
            continue;
        };
        targets.insert(name.as_str(), Unknown);
        let group = StructureDecoder::new_weak(map);
        if group.get_bool_opt("disable-udp") == Ok(Some(true)) {
            ready.push_back((name.as_str(), TcpOnly));
            continue;
        }
        if [
            "include-all",
            "include-all-proxies",
            "include-all-providers",
        ]
        .iter()
        .any(|key| group.get_bool_opt(key) == Ok(Some(true)))
            || [
                "filter",
                "exclude-filter",
                "exclude-type",
                "empty-fallback",
                "use",
            ]
            .iter()
            .any(|key| group.get(key).is_some())
        {
            continue;
        }
        let Some(DynValue::Seq(members)) = group.get("proxies") else {
            continue;
        };
        if members.is_empty() {
            continue;
        }
        for member in members {
            if let DynValue::String(member) = member {
                waiting.entry(member).or_default().push(pending.len());
            }
        }
        pending.push((name.as_str(), members.len(), None));
    }
    for &name in waiting.keys() {
        if let Some(&capability) = targets.get(name)
            && capability != Unknown
        {
            ready.push_back((name, capability));
        }
    }
    while let Some((name, cap)) = ready.pop_front() {
        targets.insert(name, cap);
        for &index in waiting.get(name).into_iter().flatten() {
            let (name, count, combined) = &mut pending[index];
            *combined = Some(if combined.is_some_and(|c| c != cap) {
                Unknown
            } else {
                cap
            });
            *count -= 1;
            if *count == 0 {
                ready.push_back((*name, combined.unwrap()));
            }
        }
    }
    targets
}

fn udp_only(rule: &dyn Rule) -> bool {
    match rule.rule_type() {
        RuleType::Network => rule.payload().eq_ignore_ascii_case("udp"),
        RuleType::And => rule.children().iter().any(|child| udp_only(child.as_ref())),
        RuleType::Or => {
            !rule.children().is_empty()
                && rule.children().iter().all(|child| udp_only(child.as_ref()))
        }
        _ => false,
    }
}

fn missing_provider(rule: &dyn Rule, raw: &RawConfig) -> bool {
    (rule.rule_type() == RuleType::RuleSet && !raw.rule_providers.contains_key(rule.payload()))
        || rule
            .children()
            .iter()
            .any(|child| missing_provider(child.as_ref(), raw))
}

#[derive(Default)]
struct Coverage<'a> {
    duplicates: HashMap<&'a str, usize>,
    terminal: Option<usize>,
    domains: HashMap<String, usize>,
    suffixes: HashMap<String, usize>,
    cidrs: HashMap<(bool, bool, IpPrefix), usize>,
}

impl<'a> Coverage<'a> {
    fn observe(
        &mut self,
        rule: &dyn Rule,
        line: &'a str,
        number: usize,
        cap: Capability,
    ) -> Option<(&'static str, usize)> {
        if let Some(&original) = self.duplicates.get(line) {
            return Some(("duplicate-rule", original));
        }
        if let Some(first) = self.terminal {
            return Some(("after-match", first));
        }
        // PASS, disabled runtime targets, unresolved providers, non-UDP proxies
        // and conditional sub-chain returns cannot prove unconditional coverage.
        let blocker = cap == Terminal;
        if blocker && !matches!(rule.rule_type(), RuleType::RuleSet | RuleType::SubRules) {
            self.duplicates.insert(line, number);
        }
        match rule.rule_type() {
            RuleType::Match if blocker && line.matches(',').count() == 1 => {
                self.terminal = Some(number)
            }
            RuleType::Domain | RuleType::DomainSuffix => {
                let suffix = rule.rule_type() == RuleType::DomainSuffix;
                let name = rule.payload();
                let mut first = if suffix {
                    None
                } else {
                    self.domains.get(name).copied()
                };
                let mut parent = name;
                if !self.suffixes.is_empty() {
                    loop {
                        if let Some(&i) = self.suffixes.get(parent) {
                            first = Some(first.map_or(i, |old| old.min(i)));
                        }
                        let Some((_, rest)) = parent.split_once('.') else {
                            break;
                        };
                        parent = rest;
                    }
                }
                if let Some(i) = first {
                    return Some(("domain-shadow", i));
                }
                if blocker && line.matches(',').count() == 2 {
                    let index = if suffix {
                        &mut self.suffixes
                    } else {
                        &mut self.domains
                    };
                    index.insert(name.to_owned(), number);
                }
            }
            RuleType::IpCidr | RuleType::SrcIpCidr => {
                let (prefix, src, no_resolve) = match rule.index_kind() {
                    Some(RuleIndexKind::IpCidrNoResolve {
                        prefix,
                        is_source_ip,
                    }) => (prefix, is_source_ip, true),
                    _ => (
                        rule.payload().parse().ok()?,
                        rule.rule_type() == RuleType::SrcIpCidr,
                        false,
                    ),
                };
                // A no-resolve rule can miss the same IP a later resolving rule
                // sees. Keep the two evaluation modes, families and directions separate.
                let mut first = None;
                for bits in 0..=prefix.bits() {
                    let network = IpPrefix::new(prefix.addr(), bits)?.to_range().from_addr();
                    let key = (src, no_resolve, IpPrefix::new(network, bits)?);
                    if let Some(&i) = self.cidrs.get(&key) {
                        first = Some(first.map_or(i, |old: usize| old.min(i)));
                    }
                    if bits == prefix.bits()
                        && blocker
                        && first.is_none()
                        && line
                            .split(',')
                            .skip(3)
                            .all(|s| matches!(s.trim(), "src" | "no-resolve"))
                    {
                        self.cidrs.insert(key, number);
                    }
                }
                if let Some(i) = first {
                    return Some(("cidr-shadow", i));
                }
            }
            _ => {}
        }
        None
    }
}

fn chain(
    report: &mut Report,
    node: &Node,
    path: &str,
    lines: &[String],
    raw: &RawConfig,
    targets: &Targets<'_>,
) -> Vec<(usize, usize)> {
    let mut coverage = Coverage::default();
    let mut edges = Vec::new();
    let fake_ip = path == "dns.fake-ip-filter";
    for (i, line) in lines.iter().enumerate() {
        let number = i + 1;
        let mut finding = |severity, code, message: String, previous| {
            if let Some(d) = report.add(
                severity,
                code,
                format!("{path}[{i}]"),
                node.item(i).at,
                message,
            ) {
                d.rule = Some(number);
                d.previous_rule = previous;
            }
        };
        let fields = RuleFields::parse(line, true);
        let target = fields.target();
        let cap = if fake_ip {
            matches!(target.to_ascii_lowercase().as_str(), "fake-ip" | "real-ip")
                .then_some(Terminal)
        } else if fields.kind() == "SUB-RULE" {
            raw.sub_rules.contains_key(target).then_some(Unknown)
        } else {
            targets.get(target).copied()
        };
        let Some(cap) = cap else {
            let message = if fake_ip {
                "expected fake-ip or real-ip"
            } else if fields.kind() == "SUB-RULE" {
                "missing sub-rule chain"
            } else {
                "missing proxy or group target"
            };
            finding(
                Error,
                "unknown-target",
                format!("Rule {number}: {message}."),
                None,
            );
            continue;
        };
        let rule = match fields.compile(None) {
            Ok(rule) => rule,
            Err(err) => {
                let (code, reason) = match err {
                    RuleError::UidUnsupported => (
                        "platform-unsupported",
                        "UID rules are unavailable on this platform",
                    ),
                    RuleError::UnsupportedType(_) => ("unsupported-rule", "unsupported rule type"),
                    _ => (
                        "invalid-rule",
                        "check the payload, parameters and nested conditions",
                    ),
                };
                finding(Error, code, format!("Rule {number}: {reason}."), None);
                continue;
            }
        };
        if missing_provider(rule.as_ref(), raw) {
            finding(
                Error,
                "unknown-provider",
                format!("Rule {number} references an undeclared rule provider."),
                None,
            );
            continue;
        }
        if fake_ip
            && !matches!(
                rule.rule_type(),
                RuleType::Domain
                    | RuleType::DomainSuffix
                    | RuleType::DomainKeyword
                    | RuleType::DomainWildcard
                    | RuleType::DomainRegex
                    | RuleType::RuleSet
                    | RuleType::GeoSite
                    | RuleType::Match
            )
        {
            finding(
                Error,
                "unsupported-rule",
                format!("Rule {number}: FakeIP filtering requires a domain rule."),
                None,
            );
            continue;
        }
        if rule.rule_type() == RuleType::SubRules
            && path != "rules"
            && let Some(to) = raw.sub_rules.get_index_of(target)
        {
            edges.push((i, to));
        }
        if cap == TcpOnly && udp_only(rule.as_ref()) {
            finding(
                Warning,
                "udp-unavailable",
                format!(
                    "Rule {number} requires UDP but its target cannot carry it. Choose a UDP-capable target."
                ),
                None,
            );
        }
        if let Some((code, first)) = coverage.observe(rule.as_ref(), line, number, cap) {
            let reason = match code {
                "duplicate-rule" => "duplicates",
                "after-match" => "follows unconditional MATCH rule",
                _ => "is covered by earlier rule",
            };
            finding(
                Warning,
                code,
                format!("Rule {number} {reason} {first}; remove it or change the order."),
                Some(first),
            );
        }
    }
    edges
}

// Iterative DFS keeps long chains from overflowing the thread stack. Each
// back-edge is diagnosed at the actual SUB-RULE, not at a parent invocation.
fn cycles(report: &mut Report, root: &Node, edges: &[Vec<(usize, usize)>]) {
    let mut state = vec![0; edges.len()];
    let mut stack = Vec::new();
    for start in 0..edges.len() {
        if state[start] != 0 {
            continue;
        }
        state[start] = 1;
        stack.push((start, edges[start].iter()));
        while let Some((from, next)) = stack.last_mut() {
            let Some(&(index, to)) = next.next() else {
                state[*from] = 2;
                stack.pop();
                continue;
            };
            if state[to] == 0 {
                state[to] = 1;
                stack.push((to, edges[to].iter()));
            } else if state[to] == 1 {
                let path = format!("sub-rules[{from}][{index}]");
                let at = root.item(*from).item(index).at;
                if let Some(d) = report.add(
                    Error,
                    "invalid-chain",
                    path,
                    at,
                    "Circular sub-rule reference. Remove this edge or choose a different chain.",
                ) {
                    d.rule = Some(index + 1);
                }
            }
        }
    }
}

pub(super) fn check(report: &mut Report, root: &Node, raw: &RawConfig) {
    let targets = targets(report, root, raw);
    chain(
        report,
        root.field("rules"),
        "rules",
        &raw.rules,
        raw,
        &targets,
    );
    let mut edges = Vec::with_capacity(raw.sub_rules.len());
    for (i, (name, lines)) in raw.sub_rules.iter().enumerate() {
        let node = root.field("sub-rules").item(i);
        let path = format!("sub-rules[{i}]");
        if name.is_empty() {
            report.add(
                Error,
                "invalid-chain",
                &path,
                node.at,
                "A sub-rule chain must have a nonempty name.",
            );
        }
        edges.push(chain(report, node, &path, lines, raw, &targets));
    }
    cycles(report, root.field("sub-rules"), &edges);
    if raw.dns.fake_ip_uses_rules() {
        chain(
            report,
            root.field("dns").field("fake-ip-filter"),
            "dns.fake-ip-filter",
            &raw.dns.fake_ip_filter,
            raw,
            &targets,
        );
    }
}
