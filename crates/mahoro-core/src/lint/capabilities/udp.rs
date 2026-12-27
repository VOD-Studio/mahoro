//! Static adapter UDP/pass-through capabilities and provable UDP capability gap checks.

use std::collections::{HashMap, HashSet};

use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::{NameServer, NameServerProtocol};
use mahoro_rules::rule::parser::parse_rule_payload;

use crate::config::RawConfig;

use super::super::yaml_ast::{YamlNode, span_location};
use super::super::{Finding, RelatedLocation, Severity, SourceLocation};

/// Tri-state static UDP capability for a proxy or proxy group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpSupport {
    /// Statically known to support UDP relay.
    Supported,
    /// Statically proven NOT to support UDP relay.
    Unsupported,
    /// Cannot be proven statically (e.g. depends on an unresolved remote/file proxy provider).
    Unknown,
}

/// Static capability table derived from `proxies`, `proxy-providers`, and `proxy-groups`.
#[derive(Debug, Default)]
pub(crate) struct AdapterCapabilities {
    udp: HashMap<String, UdpSupport>,
    pass_through: HashSet<String>,
    locations: HashMap<String, (String, Option<SourceLocation>)>,
    reasons: HashMap<String, String>,
}

impl AdapterCapabilities {
    pub(crate) fn analyze(raw: &RawConfig, root_ast: Option<&YamlNode>) -> Self {
        let mut caps = Self::default();
        for builtin in ["DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE"] {
            caps.udp.insert(builtin.to_owned(), UdpSupport::Supported);
        }
        for pass in ["PASS", "PASS-RULE"] {
            caps.udp.insert(pass.to_owned(), UdpSupport::Supported);
            caps.pass_through.insert(pass.to_owned());
        }
        // GLOBAL always contains DIRECT/REJECT in Mihomo/Mahoro.
        caps.udp.insert("GLOBAL".to_owned(), UdpSupport::Supported);

        let proxies_seq = root_ast
            .and_then(|n| n.get("proxies"))
            .and_then(|(_, v)| v.value.as_seq());
        for (idx, proxy) in raw.proxies.iter().enumerate() {
            let decoder = StructureDecoder::new_proxy_or_inbound(proxy);
            let Ok(Some(name)) = decoder.get_string_opt("name") else {
                continue;
            };
            let loc = proxies_seq.and_then(|s| s.get(idx)).and_then(span_location);
            caps.locations
                .insert(name.clone(), (format!("proxies[{idx}]"), loc));
            let (support, reason) = static_proxy_udp(&decoder);
            caps.udp.insert(name.clone(), support);
            if let Some(reason) = reason {
                caps.reasons.insert(name, reason);
            }
        }

        // Static UDP capability of proxy-providers.
        let mut provider_udp: HashMap<String, UdpSupport> = HashMap::new();
        for (name, def) in &raw.proxy_providers {
            let decoder = StructureDecoder::new_weak(def);
            let override_udp = match decoder.get("override") {
                Some(DynValue::Map(m)) => StructureDecoder::new_weak(m)
                    .get_bool_opt("udp")
                    .ok()
                    .flatten(),
                _ => None,
            };
            let vehicle = decoder
                .get_string_opt("type")
                .ok()
                .flatten()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let support = if override_udp == Some(false) {
                UdpSupport::Unsupported
            } else if vehicle == "inline" {
                match decoder.get("payload") {
                    Some(DynValue::Seq(items)) if !items.is_empty() => {
                        let mut any_supported = false;
                        let mut any_unknown = false;
                        for item in items {
                            if let DynValue::Map(map) = item {
                                let d = StructureDecoder::new_proxy_or_inbound(map);
                                match static_proxy_udp(&d).0 {
                                    UdpSupport::Supported => any_supported = true,
                                    UdpSupport::Unknown => any_unknown = true,
                                    UdpSupport::Unsupported => {}
                                }
                            } else {
                                any_unknown = true;
                            }
                        }
                        if any_supported {
                            UdpSupport::Supported
                        } else if any_unknown {
                            UdpSupport::Unknown
                        } else {
                            UdpSupport::Unsupported
                        }
                    }
                    _ => UdpSupport::Unknown,
                }
            } else {
                // Remote `http` or external `file` providers are unresolved statically.
                UdpSupport::Unknown
            };
            provider_udp.insert(name.clone(), support);
        }

        // Collect group definitions for recursive evaluation.
        let groups_seq = root_ast
            .and_then(|n| n.get("proxy-groups"))
            .and_then(|(_, v)| v.value.as_seq());
        let mut group_defs: HashMap<String, (&indexmap::IndexMap<String, DynValue>, usize)> =
            HashMap::new();
        for (idx, group) in raw.proxy_groups.iter().enumerate() {
            let decoder = StructureDecoder::new_weak(group);
            if let Ok(Some(name)) = decoder.get_string_opt("name") {
                let loc = groups_seq.and_then(|s| s.get(idx)).and_then(span_location);
                caps.locations
                    .insert(name.clone(), (format!("proxy-groups[{idx}]"), loc));
                group_defs.insert(name, (group, idx));
            }
        }

        let all_proxy_names: Vec<String> = raw
            .proxies
            .iter()
            .filter_map(|p| {
                StructureDecoder::new_proxy_or_inbound(p)
                    .get_string_opt("name")
                    .ok()
                    .flatten()
            })
            .collect();
        let all_provider_names: Vec<String> = raw.proxy_providers.keys().cloned().collect();

        let group_names: Vec<String> = group_defs.keys().cloned().collect();
        for name in &group_names {
            let mut visiting = HashSet::new();
            let (udp, reason) = resolve_group_udp(
                name,
                &group_defs,
                &caps.udp,
                &provider_udp,
                &all_proxy_names,
                &all_provider_names,
                &mut visiting,
            );
            caps.udp.insert(name.clone(), udp);
            if let Some(reason) = reason {
                caps.reasons.insert(name.clone(), reason);
            }

            let mut pass_visiting = HashSet::new();
            if resolve_group_pass_through(name, &group_defs, &caps.pass_through, &mut pass_visiting)
            {
                caps.pass_through.insert(name.clone());
            }
        }

        caps
    }

    pub(crate) fn udp_support(&self, name: &str) -> UdpSupport {
        self.udp.get(name).copied().unwrap_or(UdpSupport::Unknown)
    }

    pub(crate) fn can_pass_through(&self, name: &str) -> bool {
        self.pass_through.contains(name)
    }

    pub(crate) fn location_of(&self, name: &str) -> Option<&(String, Option<SourceLocation>)> {
        self.locations.get(name)
    }

    pub(crate) fn udp_reason(&self, name: &str) -> Option<&str> {
        self.reasons.get(name).map(String::as_str)
    }
}

fn static_proxy_udp(decoder: &StructureDecoder<'_>) -> (UdpSupport, Option<String>) {
    let kind = decoder
        .get_string_opt("type")
        .ok()
        .flatten()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let smux_enables_udp = match decoder.get("smux") {
        Some(DynValue::Map(m)) => {
            let smux = StructureDecoder::new_proxy_or_inbound(m);
            let enabled = smux.get_bool_opt("enabled").ok().flatten().unwrap_or(false);
            let only_tcp = smux
                .get_bool_opt("only-tcp")
                .ok()
                .flatten()
                .unwrap_or(false);
            enabled
                && !only_tcp
                && matches!(
                    kind.as_str(),
                    "ss" | "vmess"
                        | "vless"
                        | "trojan"
                        | "snell"
                        | "anytls"
                        | "gost-relay"
                        | "trusttunnel"
                        | "mieru"
                )
        }
        _ => false,
    };

    match kind.as_str() {
        "http" => (
            UdpSupport::Unsupported,
            Some("HTTP outbound proxies do not support UDP relay".to_owned()),
        ),
        "ssh" => (
            UdpSupport::Unsupported,
            Some("SSH outbound proxies do not support UDP relay".to_owned()),
        ),
        "direct" | "reject" | "rematch" | "dns" | "hysteria" | "hysteria2" | "tuic"
        | "shadowquic" | "sudoku" | "openvpn" => (UdpSupport::Supported, None),
        "naive" => {
            let udp = decoder.get_bool_opt("udp").ok().flatten().unwrap_or(false);
            let uot = decoder
                .get_bool_opt("udp-over-tcp")
                .ok()
                .flatten()
                .unwrap_or(false);
            if udp && uot {
                (UdpSupport::Supported, None)
            } else if udp {
                (
                    UdpSupport::Unsupported,
                    Some(
                        "`naive` proxy requires both `udp: true` and `udp-over-tcp: true` for UDP relay"
                            .to_owned(),
                    ),
                )
            } else {
                (
                    UdpSupport::Unsupported,
                    Some("`naive` proxy has `udp` disabled (default is `false`)".to_owned()),
                )
            }
        }
        "socks5" | "ss" | "ssr" | "vmess" | "vless" | "trojan" | "snell" | "anytls" | "mieru"
        | "gost-relay" | "trusttunnel" | "wireguard" | "easytier" | "masque" | "tailscale"
        | "zerotier" => {
            if smux_enables_udp {
                return (UdpSupport::Supported, None);
            }
            let udp = decoder.get_bool_opt("udp").ok().flatten().unwrap_or(false);
            if udp {
                (UdpSupport::Supported, None)
            } else {
                (
                    UdpSupport::Unsupported,
                    Some(format!(
                        "`{kind}` proxy has `udp` disabled (default is `false`)"
                    )),
                )
            }
        }
        _ => (UdpSupport::Unknown, None),
    }
}

fn resolve_group_udp(
    name: &str,
    groups: &HashMap<String, (&indexmap::IndexMap<String, DynValue>, usize)>,
    base_udp: &HashMap<String, UdpSupport>,
    provider_udp: &HashMap<String, UdpSupport>,
    all_proxies: &[String],
    all_providers: &[String],
    visiting: &mut HashSet<String>,
) -> (UdpSupport, Option<String>) {
    if let Some(&support) = base_udp.get(name) {
        return (support, None);
    }
    let Some(&(def, _)) = groups.get(name) else {
        return (UdpSupport::Unknown, None);
    };
    if !visiting.insert(name.to_owned()) {
        return (UdpSupport::Unknown, None);
    }
    let decoder = StructureDecoder::new_weak(def);
    if decoder
        .get_bool_opt("disable-udp")
        .ok()
        .flatten()
        .unwrap_or(false)
    {
        visiting.remove(name);
        return (
            UdpSupport::Unsupported,
            Some(format!("proxy group `{name}` sets `disable-udp: true`")),
        );
    }

    let include_all = decoder
        .get_bool_opt("include-all")
        .ok()
        .flatten()
        .unwrap_or(false);
    let include_proxies = include_all
        || decoder
            .get_bool_opt("include-all-proxies")
            .ok()
            .flatten()
            .unwrap_or(false);
    let include_providers = include_all
        || decoder
            .get_bool_opt("include-all-providers")
            .ok()
            .flatten()
            .unwrap_or(false);

    let mut members = decoder
        .get_string_slice_opt("proxies")
        .ok()
        .flatten()
        .unwrap_or_default();
    if include_proxies {
        members.extend(all_proxies.iter().cloned());
    }
    let mut providers = decoder
        .get_string_slice_opt("use")
        .ok()
        .flatten()
        .unwrap_or_default();
    if include_providers {
        providers.extend(all_providers.iter().cloned());
    }

    if members.is_empty() && providers.is_empty() {
        visiting.remove(name);
        return (UdpSupport::Unknown, None);
    }

    let mut any_supported = false;
    let mut any_unknown = false;
    for provider in &providers {
        match provider_udp
            .get(provider)
            .copied()
            .unwrap_or(UdpSupport::Unknown)
        {
            UdpSupport::Supported => any_supported = true,
            UdpSupport::Unknown => any_unknown = true,
            UdpSupport::Unsupported => {}
        }
    }
    for member in &members {
        let support = resolve_group_udp(
            member,
            groups,
            base_udp,
            provider_udp,
            all_proxies,
            all_providers,
            visiting,
        )
        .0;
        match support {
            UdpSupport::Supported => any_supported = true,
            UdpSupport::Unknown => any_unknown = true,
            UdpSupport::Unsupported => {}
        }
    }
    visiting.remove(name);

    if any_supported {
        (UdpSupport::Supported, None)
    } else if any_unknown {
        (UdpSupport::Unknown, None)
    } else {
        (
            UdpSupport::Unsupported,
            Some(format!(
                "all members of proxy group `{name}` lack UDP support"
            )),
        )
    }
}

fn resolve_group_pass_through(
    name: &str,
    groups: &HashMap<String, (&indexmap::IndexMap<String, DynValue>, usize)>,
    base_pass: &HashSet<String>,
    visiting: &mut HashSet<String>,
) -> bool {
    if base_pass.contains(name) {
        return true;
    }
    let Some(&(def, _)) = groups.get(name) else {
        return false;
    };
    if !visiting.insert(name.to_owned()) {
        return false;
    }
    let decoder = StructureDecoder::new_weak(def);
    let members = decoder
        .get_string_slice_opt("proxies")
        .ok()
        .flatten()
        .unwrap_or_default();
    let result = members
        .iter()
        .any(|m| resolve_group_pass_through(m, groups, base_pass, visiting));
    visiting.remove(name);
    result
}

/// Checks for statically provable UDP capability gaps.
pub(crate) fn check_udp_gaps(
    raw: &RawConfig,
    root_ast: Option<&YamlNode>,
    caps: &AdapterCapabilities,
    findings: &mut Vec<Finding>,
) {
    // 1. Rules explicitly demanding UDP (`NETWORK,udp,<target>` or `AND` with `NETWORK,udp`)
    //    targeting a statically non-UDP adapter.
    let rules_seq = root_ast
        .and_then(|n| n.get("rules"))
        .and_then(|(_, v)| v.value.as_seq());
    check_udp_in_rule_list(
        &raw.rules,
        "rules",
        rules_seq,
        caps,
        raw.tun.enable,
        findings,
    );

    let sub_rules_map = root_ast
        .and_then(|n| n.get("sub-rules"))
        .and_then(|(_, v)| v.value.as_map());
    for (name, lines) in &raw.sub_rules {
        let seq = sub_rules_map
            .and_then(|m| m.iter().find(|(k, _)| k.value.as_str() == name))
            .and_then(|(_, v)| v.value.as_seq());
        check_udp_in_rule_list(
            lines,
            &format!("sub-rules[{name}]"),
            seq,
            caps,
            false,
            findings,
        );
    }

    // 2. Fixed `tunnels` and named `tunnel` listeners specifying UDP with a non-UDP proxy.
    let tunnels_seq = root_ast
        .and_then(|n| n.get("tunnels"))
        .and_then(|(_, v)| v.value.as_seq());
    if let Ok(listeners) = raw.parse_listeners() {
        for (idx, tunnel) in listeners.tunnels.iter().enumerate() {
            if tunnel.network.iter().any(|n| n.eq_ignore_ascii_case("udp"))
                && !tunnel.proxy.is_empty()
                && caps.udp_support(&tunnel.proxy) == UdpSupport::Unsupported
            {
                let loc = tunnels_seq.and_then(|s| s.get(idx)).and_then(span_location);
                findings.push(udp_gap_finding(
                    format!("tunnels[{idx}]"),
                    loc,
                    format!(
                        "UDP tunnel `tunnels[{idx}]` routes through `{}`, which does not support UDP",
                        tunnel.proxy
                    ),
                    &tunnel.proxy,
                    caps,
                ));
            }
        }
        let listeners_seq = root_ast
            .and_then(|n| n.get("listeners"))
            .and_then(|(_, v)| v.value.as_seq());
        for named in &listeners.named_tunnels {
            if named.network.iter().any(|n| n.eq_ignore_ascii_case("udp"))
                && !named.proxy.is_empty()
                && caps.udp_support(&named.proxy) == UdpSupport::Unsupported
            {
                let (path, loc) =
                    find_listener_location(&raw.listeners, listeners_seq, &named.name);
                findings.push(udp_gap_finding(
                    path,
                    loc,
                    format!(
                        "UDP tunnel listener `{}` routes through `{}`, which does not support UDP",
                        named.name, named.proxy
                    ),
                    &named.proxy,
                    caps,
                ));
            }
        }
    }

    // 3. UDP-carrier outbounds (`hysteria`, `hysteria2`, `tuic`, `shadowquic`, `wireguard`, `masque`)
    //    chaining via `dialer-proxy` through a statically non-UDP adapter.
    let proxies_seq = root_ast
        .and_then(|n| n.get("proxies"))
        .and_then(|(_, v)| v.value.as_seq());
    for (idx, proxy) in raw.proxies.iter().enumerate() {
        let decoder = StructureDecoder::new_proxy_or_inbound(proxy);
        let Ok(Some(kind)) = decoder.get_string_opt("type") else {
            continue;
        };
        let lower = kind.to_ascii_lowercase();
        let needs_udp_carrier = matches!(
            lower.as_str(),
            "hysteria" | "hysteria2" | "tuic" | "shadowquic" | "wireguard" | "masque"
        );
        if !needs_udp_carrier {
            continue;
        }
        let Ok(Some(dialer)) = decoder.get_string_opt("dialer-proxy") else {
            continue;
        };
        if dialer.is_empty() || caps.udp_support(&dialer) != UdpSupport::Unsupported {
            continue;
        }
        let name = decoder
            .get_string_opt("name")
            .ok()
            .flatten()
            .unwrap_or_else(|| format!("proxies[{idx}]"));
        let loc = proxies_seq.and_then(|s| s.get(idx)).and_then(|p| {
            p.value
                .value_location_proxy("dialer-proxy")
                .or_else(|| span_location(p))
        });
        findings.push(udp_gap_finding(
            format!("proxies[{idx}].dialer-proxy"),
            loc,
            format!(
                "UDP-based `{lower}` proxy `{name}` uses `dialer-proxy: {dialer}`, which does not support UDP"
            ),
            &dialer,
            caps,
        ));
    }

    // 4. DNS upstreams using UDP/QUIC (`udp://`, plain IP, `quic://`, `h3://`) routed through
    //    a `#<proxy>` fragment that does not support UDP.
    if raw.dns.enable {
        let dns_ast = root_ast.and_then(|n| n.get("dns")).map(|(_, v)| &v.value);
        for (field, list) in [
            ("nameserver", &raw.dns.nameserver),
            ("fallback", &raw.dns.fallback),
            ("proxy-server-nameserver", &raw.dns.proxy_server_nameserver),
            ("direct-nameserver", &raw.dns.direct_nameserver),
        ] {
            for (idx, entry) in list.iter().enumerate() {
                if let Ok(parsed) = NameServer::parse_list([entry.as_str()], raw.dns.respect_rules)
                    && let Some(ns) = parsed.first()
                    && matches!(
                        ns.protocol,
                        NameServerProtocol::Udp
                            | NameServerProtocol::Quic
                            | NameServerProtocol::Http3
                    )
                    && let Some(proxy) = ns.tag.as_deref()
                    && caps.udp_support(proxy) == UdpSupport::Unsupported
                {
                    let loc = dns_ast
                        .and_then(|d| d.get(field))
                        .and_then(|(_, v)| v.value.seq_item_location(idx));
                    findings.push(udp_gap_finding(
                        format!("dns.{field}[{idx}]"),
                        loc,
                        format!(
                            "UDP/QUIC DNS upstream in `dns.{field}[{idx}]` routes via `{proxy}`, which does not support UDP"
                        ),
                        proxy,
                        caps,
                    ));
                }
            }
        }
    }
}

fn check_udp_in_rule_list(
    lines: &[String],
    prefix: &str,
    seq: Option<&[mahoro_common::yaml::Spanned<YamlNode>]>,
    caps: &AdapterCapabilities,
    check_tun_match: bool,
    findings: &mut Vec<Finding>,
) {
    let mut saw_earlier_udp_rule = false;
    for (idx, line) in lines.iter().enumerate() {
        let (kind, payload, target, _) = parse_rule_payload(line, true);
        let loc = seq.and_then(|s| s.get(idx)).and_then(span_location);
        if is_explicit_udp_rule(&kind, &payload) {
            saw_earlier_udp_rule = true;
            if !target.is_empty() && caps.udp_support(&target) == UdpSupport::Unsupported {
                findings.push(udp_gap_finding(
                    format!("{prefix}[{idx}]"),
                    loc,
                    format!(
                        "rule #{} matches UDP traffic but routes to `{target}`, which does not support UDP",
                        idx + 1
                    ),
                    &target,
                    caps,
                ));
            }
        } else if check_tun_match
            && kind == "MATCH"
            && !saw_earlier_udp_rule
            && !target.is_empty()
            && !caps.can_pass_through(&target)
            && caps.udp_support(&target) == UdpSupport::Unsupported
        {
            findings.push(udp_gap_finding(
                format!("{prefix}[{idx}]"),
                loc,
                format!(
                    "TUN is enabled and fallback rule #{} (`MATCH,{target}`) targets `{target}`, which does not support UDP",
                    idx + 1
                ),
                &target,
                caps,
            ));
        }
    }
}

fn is_explicit_udp_rule(kind: &str, payload: &str) -> bool {
    if kind == "NETWORK" && payload.eq_ignore_ascii_case("udp") {
        return true;
    }
    if kind == "AND" {
        let upper = payload.to_ascii_uppercase();
        if upper.contains("(NETWORK,UDP)") {
            return true;
        }
    }
    false
}

fn udp_gap_finding(
    path: String,
    location: Option<SourceLocation>,
    message: String,
    target: &str,
    caps: &AdapterCapabilities,
) -> Finding {
    let detail = caps
        .udp_reason(target)
        .unwrap_or("the target adapter does not support UDP relay");
    let related = caps
        .location_of(target)
        .map(|(p, l)| {
            vec![RelatedLocation {
                path: p.clone(),
                location: l.clone(),
                message: format!("target `{target}` defined here"),
            }]
        })
        .unwrap_or_default();
    Finding {
        code: "udp.capability-gap".to_owned(),
        severity: Severity::Warning,
        path,
        location,
        message,
        explanation: format!(
            "Statically provable UDP gap: {detail}. Enable `udp: true` on a UDP-capable outbound (or remove `disable-udp: true` on the group), or route UDP traffic to a UDP-capable adapter."
        ),
        related,
    }
}

fn find_listener_location(
    listeners: &[indexmap::IndexMap<String, DynValue>],
    seq: Option<&[mahoro_common::yaml::Spanned<YamlNode>]>,
    name: &str,
) -> (String, Option<SourceLocation>) {
    for (idx, map) in listeners.iter().enumerate() {
        if StructureDecoder::new_proxy_or_inbound(map)
            .get_string_opt("name")
            .ok()
            .flatten()
            .as_deref()
            == Some(name)
        {
            return (
                format!("listeners[{idx}]"),
                seq.and_then(|s| s.get(idx)).and_then(span_location),
            );
        }
    }
    ("listeners".to_owned(), None)
}
