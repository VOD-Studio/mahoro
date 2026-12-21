//! Feature/platform compatibility, DNS fallback effectiveness, UDP capability gaps,
//! missing/remote data classification, and read-only semantic validation bridge.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use mahoro_common::constant::RuleType;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::{NameServer, NameServerProtocol};
use mahoro_outbound::group::GroupPlan;
use mahoro_rules::cidr::IpPrefix;
use mahoro_rules::rule::parser::{RuleFields, parse_rule_payload};

use crate::config::{RawConfig, RawTun, StringOrVec, check_dns_mode, parse_dns_hijack};
use crate::dns_config::{self, Geodata};
use crate::geo_rules::GeoRuleLists;
use crate::resource::ResourceFile;

use super::redact::Redactor;
use super::yaml_ast::{YamlNode, span_location};
use super::{BuildCapabilities, Finding, LintOptions, RelatedLocation, Severity, SourceLocation};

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

/// Checks compile-time feature and target-OS mismatches.
pub(crate) fn check_features_and_platform(
    raw: &RawConfig,
    root_ast: Option<&YamlNode>,
    build: &BuildCapabilities,
    findings: &mut Vec<Finding>,
) {
    // 1. MITM & HTTP Engine Cargo feature checks.
    if !build.mitm {
        if raw.mitm.enable {
            findings.push(feature_disabled(
                "mitm.enable",
                root_ast
                    .and_then(|n| n.get("mitm"))
                    .and_then(|(_, v)| v.value.value_location("enable").or_else(|| span_location(v))),
                "mitm",
                "`mitm.enable: true` requires the `mitm` Cargo feature, which is disabled in this build",
            ));
        }
        if raw.http_engine.enable {
            findings.push(feature_disabled(
                "http-engine.enable",
                root_ast
                    .and_then(|n| n.get("http-engine"))
                    .and_then(|(_, v)| v.value.value_location("enable").or_else(|| span_location(v))),
                "mitm",
                "`http-engine.enable: true` requires the `mitm` Cargo feature, which is disabled in this build",
            ));
        }
        if !raw.rewrite.is_empty() {
            findings.push(feature_disabled(
                "rewrite",
                root_ast.and_then(|n| n.key_location("rewrite")),
                "mitm",
                "`rewrite` rules require the `mitm` Cargo feature, which is disabled in this build",
            ));
        }
        if !raw.map_local.is_empty() {
            findings.push(feature_disabled(
                "map-local",
                root_ast.and_then(|n| n.key_location("map-local")),
                "mitm",
                "`map-local` rules require the `mitm` Cargo feature, which is disabled in this build",
            ));
        }
        if raw.capture.enable {
            findings.push(feature_disabled(
                "capture.enable",
                root_ast
                    .and_then(|n| n.get("capture"))
                    .and_then(|(_, v)| v.value.value_location("enable").or_else(|| span_location(v))),
                "mitm",
                "`capture.enable: true` requires the `mitm` Cargo feature, which is disabled in this build",
            ));
        }
    }

    if !build.mitm_script {
        if !raw.scripts.is_empty() {
            findings.push(feature_disabled(
                "scripts",
                root_ast.and_then(|n| n.key_location("scripts")),
                "mitm-script",
                "`scripts` require the `mitm-script` Cargo feature, which is disabled in this build",
            ));
        }
        if !raw.modules.is_empty() {
            findings.push(feature_disabled(
                "modules",
                root_ast.and_then(|n| n.key_location("modules")),
                "mitm-script",
                "`modules` require the `mitm-script` Cargo feature, which is disabled in this build",
            ));
        }
    }

    // 2. Outbound protocol Cargo feature checks.
    let proxies_seq = root_ast
        .and_then(|n| n.get("proxies"))
        .and_then(|(_, v)| v.value.as_seq());
    for (idx, proxy) in raw.proxies.iter().enumerate() {
        let decoder = StructureDecoder::new_proxy_or_inbound(proxy);
        let Ok(Some(kind)) = decoder.get_string_opt("type") else {
            continue;
        };
        let proxy_ast = proxies_seq.and_then(|s| s.get(idx));
        let type_loc = proxy_ast
            .and_then(|p| p.value.value_location_proxy("type"))
            .or_else(|| proxy_ast.and_then(span_location));
        let missing = match kind.to_ascii_lowercase().as_str() {
            "wireguard" if !build.proto_wireguard => Some("proto-wireguard"),
            "easytier" if !build.proto_easytier => Some("proto-easytier"),
            "masque" if !build.proto_masque => Some("proto-masque"),
            "openvpn" if !build.proto_openvpn => Some("proto-openvpn"),
            "tailscale" if !build.proto_tailscale => Some("proto-tailscale"),
            "zerotier" if !build.proto_zerotier => Some("proto-zerotier"),
            "ssh" if !build.proto_ssh => Some("proto-ssh"),
            _ => None,
        };
        if let Some(feature) = missing {
            findings.push(feature_disabled(
                &format!("proxies[{idx}].type"),
                type_loc.clone(),
                feature,
                &format!(
                    "proxy type `{kind}` requires the `{feature}` Cargo feature, which is disabled in this build"
                ),
            ));
        }
        if kind.eq_ignore_ascii_case("hysteria")
            && !build.proto_faketcp
            && decoder
                .get_string_opt("protocol")
                .ok()
                .flatten()
                .is_some_and(|p| p.eq_ignore_ascii_case("faketcp"))
        {
            let proto_loc = proxy_ast
                .and_then(|p| p.value.value_location_proxy("protocol"))
                .or(type_loc);
            findings.push(feature_disabled(
                &format!("proxies[{idx}].protocol"),
                proto_loc,
                "proto-faketcp",
                "Hysteria `protocol: faketcp` requires the `proto-faketcp` Cargo feature, which is disabled in this build",
            ));
        }
    }

    // 3. Tailscale DNS nameserver feature check.
    if !build.proto_tailscale {
        let dns_ast = root_ast.and_then(|n| n.get("dns")).map(|(_, v)| &v.value);
        for (field, list) in [
            ("nameserver", &raw.dns.nameserver),
            ("fallback", &raw.dns.fallback),
            ("default-nameserver", &raw.dns.default_nameserver),
            ("proxy-server-nameserver", &raw.dns.proxy_server_nameserver),
            ("direct-nameserver", &raw.dns.direct_nameserver),
        ] {
            for (idx, server) in list.iter().enumerate() {
                if server.to_ascii_lowercase().starts_with("tailscale://") {
                    let loc = dns_ast
                        .and_then(|d| d.get(field))
                        .and_then(|(_, v)| v.value.seq_item_location(idx));
                    findings.push(feature_disabled(
                        &format!("dns.{field}[{idx}]"),
                        loc,
                        "proto-tailscale",
                        "`tailscale://` nameservers require the `proto-tailscale` Cargo feature, which is disabled in this build",
                    ));
                }
            }
        }
    }

    // 4. Controller ECH feature check.
    if !build.controller_ech
        && !raw.external_controller_tls.is_empty()
        && !raw.tls.ech_key.is_empty()
    {
        findings.push(Finding {
            code: "feature.disabled".to_owned(),
            severity: Severity::Warning,
            path: "tls.ech-key".to_owned(),
            location: root_ast
                .and_then(|n| n.get("tls"))
                .and_then(|(_, v)| v.value.key_location("ech-key")),
            message: "controller ECH (`tls.ech-key`) requires the `controller-ech` Cargo feature"
                .to_owned(),
            explanation: "This build was compiled without `controller-ech` (`openssl-ech`), so ECH will not be enabled on `external-controller-tls`.".to_owned(),
            related: Vec::new(),
        });
    }

    // 5. TUN feature & platform checks.
    check_tun_capabilities(
        &raw.tun,
        "tun",
        root_ast.and_then(|n| n.get("tun")).map(|(_, v)| &v.value),
        build,
        findings,
    );
    let listeners_seq = root_ast
        .and_then(|n| n.get("listeners"))
        .and_then(|(_, v)| v.value.as_seq());
    for (idx, listener) in raw.listeners.iter().enumerate() {
        let decoder = StructureDecoder::new_proxy_or_inbound(listener);
        let kind = decoder
            .get_string_opt("type")
            .ok()
            .flatten()
            .unwrap_or_default();
        let listener_ast = listeners_seq.and_then(|s| s.get(idx)).map(|s| &s.value);
        let loc = listeners_seq
            .and_then(|s| s.get(idx))
            .and_then(span_location);
        if kind == "tproxy" && matches!(build.target_os.as_str(), "windows" | "macos") {
            findings.push(Finding {
                code: "platform.unsupported".to_owned(),
                severity: Severity::Warning,
                path: format!("listeners[{idx}].type"),
                location: listener_ast
                    .and_then(|a| a.value_location_proxy("type"))
                    .or(loc),
                message: format!(
                    "`tproxy` listener is not supported on `{}`",
                    build.target_os
                ),
                explanation: "Transparent TPROXY listeners require Linux/BSD kernel support."
                    .to_owned(),
                related: Vec::new(),
            });
        } else if kind == "redir" && build.target_os == "windows" {
            findings.push(Finding {
                code: "platform.unsupported".to_owned(),
                severity: Severity::Warning,
                path: format!("listeners[{idx}].type"),
                location: listener_ast
                    .and_then(|a| a.value_location_proxy("type"))
                    .or(loc),
                message: "`redir` listener is not supported on `windows`".to_owned(),
                explanation: "Transparent REDIR listeners are unavailable on Windows.".to_owned(),
                related: Vec::new(),
            });
        } else if kind == "tun"
            && let Ok(parsed) = raw.parse_listeners()
            && let Some(named_tun) = parsed.named_tun.iter().find(|t| {
                decoder.get_string_opt("name").ok().flatten().as_deref()
                    == Some(t.listener.name.as_str())
            })
        {
            check_tun_capabilities(
                &named_tun.tun,
                &format!("listeners[{idx}]"),
                listener_ast,
                build,
                findings,
            );
        }
    }

    // 6. Platform-specific top-level & controller checks.
    if build.target_os == "windows" && !raw.external_controller_unix.is_empty() {
        findings.push(Finding {
            code: "platform.unsupported".to_owned(),
            severity: Severity::Error,
            path: "external-controller-unix".to_owned(),
            location: root_ast.and_then(|n| n.value_location("external-controller-unix")),
            message: "`external-controller-unix` is unavailable on `windows`".to_owned(),
            explanation: "Unix domain socket controllers are only supported on Unix platforms."
                .to_owned(),
            related: Vec::new(),
        });
    }
    if build.target_os != "windows" && !raw.external_controller_pipe.is_empty() {
        findings.push(Finding {
            code: "platform.unsupported".to_owned(),
            severity: Severity::Warning,
            path: "external-controller-pipe".to_owned(),
            location: root_ast.and_then(|n| n.value_location("external-controller-pipe")),
            message: format!(
                "`external-controller-pipe` is Windows-only and ignored on `{}`",
                build.target_os
            ),
            explanation: "Named pipe controllers are only available on Windows; use `external-controller-unix` on Unix systems.".to_owned(),
            related: Vec::new(),
        });
    }
    if raw.iptables.enable && build.target_os != "linux" {
        findings.push(Finding {
            code: "platform.unsupported".to_owned(),
            severity: Severity::Warning,
            path: "iptables.enable".to_owned(),
            location: root_ast.and_then(|n| n.get("iptables")).and_then(|(_, v)| {
                v.value
                    .value_location("enable")
                    .or_else(|| span_location(v))
            }),
            message: format!(
                "`iptables.enable: true` is Linux-only and inactive on `{}`",
                build.target_os
            ),
            explanation: "Automatic iptables rules are only configured on Linux hosts.".to_owned(),
            related: Vec::new(),
        });
    }
    if raw.tproxy_port != 0 && matches!(build.target_os.as_str(), "windows" | "macos") {
        findings.push(Finding {
            code: "platform.unsupported".to_owned(),
            severity: Severity::Warning,
            path: "tproxy-port".to_owned(),
            location: root_ast.and_then(|n| n.value_location("tproxy-port")),
            message: format!("`tproxy-port` is not supported on `{}`", build.target_os),
            explanation: "Transparent TPROXY sockets require Linux/BSD kernel support.".to_owned(),
            related: Vec::new(),
        });
    }
    if raw.redir_port != 0 && build.target_os == "windows" {
        findings.push(Finding {
            code: "platform.unsupported".to_owned(),
            severity: Severity::Warning,
            path: "redir-port".to_owned(),
            location: root_ast.and_then(|n| n.value_location("redir-port")),
            message: "`redir-port` is not supported on `windows`".to_owned(),
            explanation: "Transparent REDIR sockets are not available on Windows.".to_owned(),
            related: Vec::new(),
        });
    }
    if !build.is_linux_or_android() {
        if raw.routing_mark != 0 {
            findings.push(Finding {
                code: "platform.unsupported".to_owned(),
                severity: Severity::Warning,
                path: "routing-mark".to_owned(),
                location: root_ast.and_then(|n| n.value_location("routing-mark")),
                message: format!(
                    "`routing-mark` (`SO_MARK`) is Linux/Android-only and ignored on `{}`",
                    build.target_os
                ),
                explanation:
                    "Socket firewall marks (`SO_MARK`) are only supported on Linux and Android."
                        .to_owned(),
                related: Vec::new(),
            });
        }
        if raw.external_controller_routing_mark != 0 {
            findings.push(Finding {
                code: "platform.unsupported".to_owned(),
                severity: Severity::Warning,
                path: "external-controller-routing-mark".to_owned(),
                location: root_ast
                    .and_then(|n| n.value_location("external-controller-routing-mark")),
                message: format!(
                    "`external-controller-routing-mark` is Linux/Android-only and ignored on `{}`",
                    build.target_os
                ),
                explanation:
                    "Socket firewall marks (`SO_MARK`) are only supported on Linux and Android."
                        .to_owned(),
                related: Vec::new(),
            });
        }
        if raw.dns.listen_routing_mark != 0 {
            findings.push(Finding {
                code: "platform.unsupported".to_owned(),
                severity: Severity::Warning,
                path: "dns.listen-routing-mark".to_owned(),
                location: root_ast
                    .and_then(|n| n.get("dns"))
                    .and_then(|(_, v)| v.value.value_location("listen-routing-mark")),
                message: format!(
                    "`dns.listen-routing-mark` is Linux/Android-only and ignored on `{}`",
                    build.target_os
                ),
                explanation:
                    "Socket firewall marks (`SO_MARK`) are only supported on Linux and Android."
                        .to_owned(),
                related: Vec::new(),
            });
        }
    }
    if raw.clash_for_android.append_system_dns && build.target_os != "android" {
        findings.push(Finding {
            code: "platform.unsupported".to_owned(),
            severity: Severity::Warning,
            path: "clash-for-android.append-system-dns".to_owned(),
            location: root_ast
                .and_then(|n| n.get("clash-for-android"))
                .and_then(|(_, v)| v.value.value_location("append-system-dns")),
            message: format!(
                "`clash-for-android.append-system-dns` only applies on Android, not `{}`",
                build.target_os
            ),
            explanation: "This setting is specific to Clash for Android / Android CMFA builds."
                .to_owned(),
            related: Vec::new(),
        });
    }

    // 7. UID rules on non-Linux/non-Android platforms (including nested sub-rules and logic rules).
    if !build.is_linux_or_android() {
        let rules_seq = root_ast
            .and_then(|n| n.get("rules"))
            .and_then(|(_, v)| v.value.as_seq());
        for (idx, line) in raw.rules.iter().enumerate() {
            if rule_line_contains_uid(line) {
                findings.push(Finding {
                    code: "platform.unsupported".to_owned(),
                    severity: Severity::Error,
                    path: format!("rules[{idx}]"),
                    location: rules_seq.and_then(|s| s.get(idx)).and_then(span_location),
                    message: format!(
                        "rule #{} uses `UID`, which is not supported on `{}`",
                        idx + 1,
                        build.target_os
                    ),
                    explanation: "`UID` routing rules are only supported on Linux and Android and fail validation on other platforms.".to_owned(),
                    related: Vec::new(),
                });
            }
        }
        let sub_rules_map = root_ast
            .and_then(|n| n.get("sub-rules"))
            .and_then(|(_, v)| v.value.as_map());
        for (name, lines) in &raw.sub_rules {
            let seq = sub_rules_map
                .and_then(|m| m.iter().find(|(k, _)| k.value.as_str() == name))
                .and_then(|(_, v)| v.value.as_seq());
            for (idx, line) in lines.iter().enumerate() {
                if rule_line_contains_uid(line) {
                    findings.push(Finding {
                        code: "platform.unsupported".to_owned(),
                        severity: Severity::Error,
                        path: format!("sub-rules[{name}][{idx}]"),
                        location: seq.and_then(|s| s.get(idx)).and_then(span_location),
                        message: format!(
                            "sub-rule `{name}` #{} uses `UID`, which is not supported on `{}`",
                            idx + 1,
                            build.target_os
                        ),
                        explanation: "`UID` routing rules are only supported on Linux and Android and fail validation on other platforms.".to_owned(),
                        related: Vec::new(),
                    });
                }
            }
        }
    }
}

fn check_tun_capabilities(
    tun: &RawTun,
    prefix: &str,
    tun_ast: Option<&YamlNode>,
    build: &BuildCapabilities,
    findings: &mut Vec<Finding>,
) {
    if !tun.enable {
        return;
    }
    if !matches!(
        build.target_os.as_str(),
        "linux" | "android" | "macos" | "ios" | "windows"
    ) {
        findings.push(Finding {
            code: "platform.unsupported".to_owned(),
            severity: Severity::Error,
            path: format!("{prefix}.enable"),
            location: tun_ast.and_then(|a| a.value_location("enable")),
            message: format!("TUN is unavailable on platform `{}`", build.target_os),
            explanation:
                "TUN interfaces are only supported on Linux, Android, macOS, iOS, and Windows."
                    .to_owned(),
            related: Vec::new(),
        });
        return;
    }
    if !build.tun_userspace && matches!(tun.stack.to_ascii_lowercase().as_str(), "gvisor" | "mixed")
    {
        findings.push(Finding {
            code: "feature.disabled".to_owned(),
            severity: Severity::Warning,
            path: format!("{prefix}.stack"),
            location: tun_ast
                .and_then(|a| a.value_location("stack"))
                .or_else(|| tun_ast.and_then(|a| a.key_location("enable"))),
            message: format!(
                "`{prefix}.stack: {}` requested without the `tun-userspace` (`with_gvisor`) feature",
                tun.stack
            ),
            explanation: "This reduced-feature build omits the `tun-userspace` (`with_gvisor`) tag; use `stack: system` or rebuild with `tun-userspace` enabled.".to_owned(),
            related: Vec::new(),
        });
    }
    if tun.auto_redirect && !build.is_linux_or_android() {
        findings.push(Finding {
            code: "platform.unsupported".to_owned(),
            severity: Severity::Warning,
            path: format!("{prefix}.auto-redirect"),
            location: tun_ast.and_then(|a| a.value_location("auto-redirect")),
            message: format!(
                "`{prefix}.auto-redirect` is Linux/Android-only and inactive on `{}`",
                build.target_os
            ),
            explanation: "TUN `auto-redirect` uses Linux/Android firewall redirection and has no effect on other operating systems.".to_owned(),
            related: Vec::new(),
        });
    }
    if !build.is_linux_or_android() {
        let linux_only = [
            ("include-uid", !tun.include_uid.is_empty()),
            ("exclude-uid", !tun.exclude_uid.is_empty()),
            ("include-uid-range", !tun.include_uid_range.is_empty()),
            ("exclude-uid-range", !tun.exclude_uid_range.is_empty()),
            ("iproute2-table-index", tun.iproute2_table_index != 0),
            ("iproute2-rule-index", tun.iproute2_rule_index != 0),
        ];
        for (field, active) in linux_only {
            if active {
                findings.push(Finding {
                    code: "platform.unsupported".to_owned(),
                    severity: Severity::Warning,
                    path: format!("{prefix}.{field}"),
                    location: tun_ast.and_then(|a| a.key_location(field)),
                    message: format!(
                        "`{prefix}.{field}` is Linux/Android-only and ignored on `{}`",
                        build.target_os
                    ),
                    explanation: "Policy-routing table indices and UID filters are only applied on Linux and Android.".to_owned(),
                    related: Vec::new(),
                });
            }
        }
    }
    if build.target_os != "android" {
        for (field, active) in [
            ("include-android-user", !tun.include_android_user.is_empty()),
            ("include-package", !tun.include_package.is_empty()),
            ("exclude-package", !tun.exclude_package.is_empty()),
        ] {
            if active {
                findings.push(Finding {
                    code: "platform.unsupported".to_owned(),
                    severity: Severity::Warning,
                    path: format!("{prefix}.{field}"),
                    location: tun_ast.and_then(|a| a.key_location(field)),
                    message: format!(
                        "`{prefix}.{field}` is Android-only and ignored on `{}`",
                        build.target_os
                    ),
                    explanation: "Android package/user TUN exclusions only take effect on Android."
                        .to_owned(),
                    related: Vec::new(),
                });
            }
        }
    }
}

fn feature_disabled(
    path: &str,
    location: Option<SourceLocation>,
    feature: &str,
    message: &str,
) -> Finding {
    Finding {
        code: "feature.disabled".to_owned(),
        severity: Severity::Error,
        path: path.to_owned(),
        location,
        message: message.to_owned(),
        explanation: format!(
            "Rebuild Mahoro with `--features {feature}` enabled, or remove/disable this configuration option for this build profile."
        ),
        related: Vec::new(),
    }
}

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

/// Reports unavailable remote/local data as `info` findings (distinct from config defects).
pub(crate) fn check_missing_data(
    raw: &RawConfig,
    root_ast: Option<&YamlNode>,
    home: &Path,
    findings: &mut Vec<Finding>,
) {
    // 1. Proxy providers (`http` remote or missing local `file`).
    let pp_ast = root_ast
        .and_then(|n| n.get("proxy-providers"))
        .and_then(|(_, v)| v.value.as_map());
    for (name, def) in &raw.proxy_providers {
        let decoder = StructureDecoder::new_weak(def);
        let vehicle = decoder
            .get_string_opt("type")
            .ok()
            .flatten()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let entry_ast = pp_ast
            .and_then(|m| m.iter().find(|(k, _)| k.value.as_str() == name))
            .map(|(k, v)| (span_location(k), &v.value));
        if vehicle == "http" {
            let safe_host = decoder
                .get_string_opt("url")
                .ok()
                .flatten()
                .map(|u| Redactor::sanitize_url(&u));
            let host_note = safe_host
                .as_deref()
                .map(|s| format!(" (remote source `{s}`)"))
                .unwrap_or_default();
            findings.push(Finding {
                code: "data.remote-provider-unverified".to_owned(),
                severity: Severity::Info,
                path: format!("proxy-providers.{name}"),
                location: entry_ast.and_then(|(k, _)| k),
                message: format!(
                    "remote proxy-provider `{name}` is not fetched during offline lint"
                ),
                explanation: format!(
                    "Linting never performs network requests{host_note}; proxies supplied by `{name}` are treated as unresolved rather than defective."
                ),
                related: Vec::new(),
            });
        } else if vehicle == "file"
            && let Ok(Some(path_str)) = decoder.get_string_opt("path")
            && !path_str.is_empty()
            && let Ok(rf) = ResourceFile::new(home, Path::new(&path_str))
            && !rf.path().exists()
        {
            findings.push(Finding {
                code: "data.local-file-missing".to_owned(),
                severity: Severity::Info,
                path: format!("proxy-providers.{name}.path"),
                location: entry_ast
                    .and_then(|(k, v)| v.value_location_ci("path").or(k)),
                message: format!(
                    "local proxy-provider file for `{name}` was not found in the lint directory"
                ),
                explanation: "The file may be generated or mounted at deployment time; proxies from this provider are treated as unresolved rather than defective.".to_owned(),
                related: Vec::new(),
            });
        }
    }

    // 2. Rule providers (`http` remote or missing local `file`).
    let rp_ast = root_ast
        .and_then(|n| n.get("rule-providers"))
        .and_then(|(_, v)| v.value.as_map());
    for (name, def) in &raw.rule_providers {
        let decoder = StructureDecoder::new_weak(def);
        let vehicle = decoder
            .get_string_opt("type")
            .ok()
            .flatten()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let entry_ast = rp_ast
            .and_then(|m| m.iter().find(|(k, _)| k.value.as_str() == name))
            .map(|(k, v)| (span_location(k), &v.value));
        if vehicle == "http" {
            let safe_host = decoder
                .get_string_opt("url")
                .ok()
                .flatten()
                .map(|u| Redactor::sanitize_url(&u));
            let host_note = safe_host
                .as_deref()
                .map(|s| format!(" (remote source `{s}`)"))
                .unwrap_or_default();
            findings.push(Finding {
                code: "data.remote-provider-unverified".to_owned(),
                severity: Severity::Info,
                path: format!("rule-providers.{name}"),
                location: entry_ast.and_then(|(k, _)| k),
                message: format!(
                    "remote rule-provider `{name}` is not fetched during offline lint"
                ),
                explanation: format!(
                    "Linting never performs network requests{host_note}; `RULE-SET,{name}` rules are treated as unresolved and will not be flagged as unconditional blockers."
                ),
                related: Vec::new(),
            });
        } else if vehicle == "file"
            && let Ok(Some(path_str)) = decoder.get_string_opt("path")
            && !path_str.is_empty()
            && let Ok(rf) = ResourceFile::new(home, Path::new(&path_str))
            && !rf.path().exists()
        {
            findings.push(Finding {
                code: "data.local-file-missing".to_owned(),
                severity: Severity::Info,
                path: format!("rule-providers.{name}.path"),
                location: entry_ast
                    .and_then(|(k, v)| v.value_location_ci("path").or(k)),
                message: format!(
                    "local rule-provider file for `{name}` was not found in the lint directory"
                ),
                explanation: "`RULE-SET` references to this provider are treated as unresolved rather than defective during offline lint.".to_owned(),
                related: Vec::new(),
            });
        }
    }

    // 3. Remote modules (`modules[i].url`).
    let modules_seq = root_ast
        .and_then(|n| n.get("modules"))
        .and_then(|(_, v)| v.value.as_seq());
    for (idx, module) in raw.modules.iter().enumerate() {
        if let Some(url) = module.url.as_deref().filter(|s| !s.trim().is_empty()) {
            let safe_host = Redactor::sanitize_url(url);
            findings.push(Finding {
                code: "data.remote-module-unverified".to_owned(),
                severity: Severity::Info,
                path: format!("modules[{idx}].url"),
                location: modules_seq
                    .and_then(|s| s.get(idx))
                    .and_then(|m| m.value.value_location("url").or_else(|| span_location(m))),
                message: format!(
                    "remote module `{}` is not fetched during offline lint",
                    module.name
                ),
                explanation: format!(
                    "Linting never downloads remote modules (source `{safe_host}`); generated rewrites, map-locals, and scripts are not statically analyzed."
                ),
                related: Vec::new(),
            });
        }
    }

    // 4. Geodata files (GeoIP / GeoSite / MMDB / ASN) absent in `home`.
    let routing_geo = collect_routing_geodata(raw);
    for kind in dns_config::required_geodata(raw, &routing_geo) {
        let path = kind.path(home);
        if !path.exists() {
            let label = match kind {
                Geodata::GeoIp => "GeoIP.dat",
                Geodata::GeoSite => "GeoSite.dat",
                Geodata::Mmdb => "geoip.metadb / Country.mmdb",
                Geodata::Asn => "ASN.mmdb",
            };
            findings.push(Finding {
                code: "data.geodata-missing".to_owned(),
                severity: Severity::Info,
                path: "geox-url".to_owned(),
                location: root_ast.and_then(|n| n.key_location("geox-url")),
                message: format!(
                    "geodata database ({label}) was not found locally in the lint directory"
                ),
                explanation: "Offline linting does not download geodata databases; country/site/ASN codes are not checked against database contents.".to_owned(),
                related: Vec::new(),
            });
        }
    }
}

fn collect_routing_geodata(raw: &RawConfig) -> GeoRuleLists<'static> {
    let mut has_geoip = false;
    let mut has_geosite = false;
    let mut has_asn = false;

    for line in raw.rules.iter().chain(raw.sub_rules.values().flatten()) {
        let upper = line.to_ascii_uppercase();
        if upper.contains("GEOIP,") && !upper.contains("GEOIP,LAN") {
            has_geoip = true;
        }
        if upper.contains("GEOSITE,") {
            has_geosite = true;
        }
        if upper.contains("IP-ASN,") || upper.contains("SRC-IP-ASN,") {
            has_asn = true;
        }
    }

    GeoRuleLists {
        countries: if has_geoip {
            BTreeSet::from(["__lint__"])
        } else {
            BTreeSet::new()
        },
        sites: if has_geosite {
            BTreeSet::from(["__lint__"])
        } else {
            BTreeSet::new()
        },
        asn: has_asn,
    }
}

/// Runs read-only semantic validation matching the existing config pipeline without
/// duplicating already-emitted `feature.disabled` or `platform.unsupported` errors.
pub(crate) fn check_semantic_validation(
    raw: &RawConfig,
    root_ast: Option<&YamlNode>,
    home: &Path,
    options: &LintOptions,
    findings: &mut Vec<Finding>,
) {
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

fn rule_line_contains_uid(line: &str) -> bool {
    let (kind, payload, _, _) = parse_rule_payload(line, true);
    if kind == "UID" {
        return true;
    }
    if matches!(kind.as_str(), "AND" | "OR" | "NOT" | "SUB-RULE") {
        let upper = payload.to_ascii_uppercase();
        return upper.contains("(UID,");
    }
    false
}
