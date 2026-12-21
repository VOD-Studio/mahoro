//! Compile-time Cargo feature and target-OS compatibility lint checks.

use mahoro_common::structure::StructureDecoder;
use mahoro_rules::rule::parser::parse_rule_payload;

use crate::config::{RawConfig, RawTun};

use super::super::yaml_ast::{YamlNode, span_location};
use super::super::{BuildCapabilities, Finding, Severity, SourceLocation};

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

pub(super) fn rule_line_contains_uid(line: &str) -> bool {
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
