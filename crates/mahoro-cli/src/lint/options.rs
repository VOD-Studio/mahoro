use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_core::config::*;
use mahoro_core::lint::BuildCapabilities;
use mahoro_core::lint::schema::{self, fields};
use mahoro_dns::resolver::{NameServer, NameServerProtocol};

use super::source::{Node, field_path};
use super::{Error, Info, Report, Warning};

// Only closed mappings have schemas. Host tables, policy keys, HTTP headers,
// credentials, module arguments and named chains are application data.
fn sections() -> [(&'static str, &'static [&'static str]); 26] {
    [
        ("", fields::<RawConfig>()),
        ("dns", fields::<RawDns>()),
        ("dns.fallback-filter", fields::<RawFallbackFilter>()),
        ("tun", fields::<RawTun>()),
        ("ntp", fields::<RawNtp>()),
        ("tls", fields::<RawTls>()),
        ("external-controller-cors", fields::<RawCors>()),
        ("tuic-server", fields::<RawTuicServer>()),
        ("iptables", fields::<RawIpTables>()),
        ("experimental", fields::<RawExperimental>()),
        ("profile", fields::<RawProfile>()),
        ("geox-url", fields::<RawGeoXUrl>()),
        ("sniffer", fields::<RawSniffer>()),
        ("clash-for-android", fields::<RawClashForAndroid>()),
        ("mitm", fields::<RawMitm>()),
        ("http-engine", fields::<RawHttpEngine>()),
        ("capture", fields::<RawCapture>()),
        ("connection-trace", fields::<RawConnectionTrace>()),
        ("logbook", fields::<mahoro_core::cache::logbook::Settings>()),
        (
            "memory-watchdog",
            fields::<mahoro_core::pressure::Settings>(),
        ),
        (
            "traffic-ledger",
            fields::<mahoro_core::cache::ledger::Settings>(),
        ),
        ("tunnels[]", fields::<TunnelConfig>()),
        ("rewrite[]", fields::<RawRewriteRule>()),
        ("map-local[]", fields::<RawMapLocalRule>()),
        ("scripts[]", fields::<RawScriptRule>()),
        ("modules[]", fields::<RawModule>()),
    ]
}

fn section<'a>(root: &'a Node, path: &str) -> &'a Node {
    path.split_terminator('.').fold(root, Node::field)
}

fn unknown(report: &mut Report, path: &str, key: &str, node: &Node) {
    let here = field_path(path, key);
    let mut candidates = sections()
        .into_iter()
        .filter(|(_, keys)| keys.contains(&key));
    if let Some((parent, _)) = candidates.next()
        && candidates.next().is_none()
    {
        let suggested = field_path(parent, key);
        report.add(
            Warning,
            "misplaced-option",
            here,
            node.at,
            format!("Ignored here; use {suggested} instead."),
        );
    } else if matches!(
        key,
        "script"
            | "proxy"
            | "proxy-group"
            | "rule"
            | "redir-host"
            | "hosts-file"
            | "interface-name-regex"
    ) {
        report.add(
            Warning,
            "unsupported-option",
            here,
            node.at,
            "This option is not supported here and will be ignored.",
        );
    } else {
        report.add(
            Warning,
            "unknown-option",
            here,
            node.at,
            "Unknown option; check spelling and indentation. It will be ignored.",
        );
    }
}

// Dynamic group and provider options accept case variants. Proxy/inbound options
// additionally accept underscore spellings. Do not apply these aliases to RawConfig.
fn matches_option(key: &str, name: &str, aliases: bool) -> bool {
    key.len() == name.len()
        && key
            .bytes()
            .zip(name.bytes())
            .all(|(a, b)| a.eq_ignore_ascii_case(&b) || (aliases && a == b'_' && b == b'-'))
}

fn dynamic<'a>(
    report: &mut Report,
    node: &Node,
    path: &str,
    names: impl Iterator<Item = &'a str> + Clone,
    aliases: bool,
) {
    for (key, child) in &node.children {
        if !names.clone().any(|name| matches_option(key, name, aliases)) {
            unknown(report, path, key, child);
        }
    }
}

pub(super) fn schema(report: &mut Report, root: &Node, bytes: &[u8]) {
    for (path, names) in sections() {
        let mut inspect = |path: &str, node: &Node| {
            for (key, child) in &node.children {
                if !names.contains(&key.as_str()) && !child.anchor(bytes) {
                    unknown(report, path, key, child);
                }
            }
        };
        if let Some(parent) = path.strip_suffix("[]") {
            for (i, (_, child)) in root.field(parent).children.iter().enumerate() {
                inspect(&format!("{parent}[{i}]"), child);
            }
        } else {
            inspect(path, section(root, path));
        }
    }
    for (i, (_, node)) in section(root, "sniffer.sniff").children.iter().enumerate() {
        for (key, child) in &node.children {
            if !fields::<RawSniffingConfig>().contains(&key.as_str()) {
                unknown(report, &format!("sniffer.sniff[{i}]"), key, child);
            }
        }
    }
    for (name, keys) in [
        ("proxy-groups", schema::PROXY_GROUP_KEYS),
        ("proxy-providers", schema::PROXY_PROVIDER_KEYS),
        ("rule-providers", schema::RULE_PROVIDER_KEYS),
    ] {
        for (i, (_, node)) in root.field(name).children.iter().enumerate() {
            let path = format!("{name}[{i}]");
            dynamic(report, node, &path, keys.iter().copied(), false);
            if name == "proxy-providers" {
                for (key, child) in &node.children {
                    let keys = if key.eq_ignore_ascii_case("health-check") {
                        schema::PROXY_PROVIDER_HEALTH_KEYS
                    } else if key.eq_ignore_ascii_case("override") {
                        schema::PROXY_PROVIDER_OVERRIDE_KEYS
                    } else {
                        continue;
                    };
                    dynamic(
                        report,
                        child,
                        &field_path(&path, key),
                        keys.iter().copied(),
                        false,
                    );
                }
            }
        }
    }
}

fn feature(report: &mut Report, at: &Node, path: &str, name: &str) {
    report.add(
        Error,
        "feature-disabled",
        path,
        at.at,
        format!("This build lacks the {name} feature; enable it or remove this setting."),
    );
}

fn protocol(
    report: &mut Report,
    build: &BuildCapabilities,
    node: &Node,
    path: &str,
    fields: StructureDecoder<'_>,
) {
    let Some(DynValue::String(kind)) = fields.get("type") else {
        return;
    };
    if kind == "tailscale"
        && !cfg!(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            windows
        ))
    {
        report.add(
            Error,
            "platform-unsupported",
            format!("{path}.type"),
            node.field("type").at,
            "Tailscale requires Linux, Android, macOS or Windows.",
        );
    } else if let Some(name) = build.missing_proxy_feature(kind) {
        feature(report, node.field("type"), &format!("{path}.type"), name);
    }
    if kind == "hysteria" {
        let key = if matches!(fields.get("obfs-protocol"), Some(DynValue::String(s)) if !s.is_empty())
        {
            "obfs-protocol"
        } else {
            "protocol"
        };
        if matches!(fields.get(key), Some(DynValue::String(s)) if s == "faketcp") {
            if !cfg!(any(target_os = "linux", target_os = "android")) {
                report.add(
                    Error,
                    "platform-unsupported",
                    field_path(path, key),
                    node.field(key).at,
                    "FakeTCP requires Linux or Android.",
                );
            } else if !build.proto_faketcp {
                feature(
                    report,
                    node.field(key),
                    &field_path(path, key),
                    "proto-faketcp",
                );
            }
        }
    }
    for (key, options) in [
        (
            "smux",
            "enabled only-tcp statistic padding protocol max-connections min-streams max-streams brutal-opts",
        ),
        (
            "grpc-opts",
            "grpc-service-name grpc-user-agent ping-interval max-connections min-streams max-streams",
        ),
        (
            "ws-opts",
            "headers path max-early-data early-data-header-name v2ray-http-upgrade v2ray-http-upgrade-fast-open",
        ),
        ("http-opts", "method path headers"),
        ("h2-opts", "host path"),
    ] {
        let opts = node.field(key);
        if opts.declared() {
            dynamic(
                report,
                opts,
                &field_path(path, key),
                options.split_ascii_whitespace(),
                true,
            );
        }
    }
    // Polymorphic adapters without a closed option set are deliberately not
    // checked against another protocol's keys.
    let options = match kind.as_str() {
        "http" | "socks5" => {
            "username password headers udp tls sni servername skip-cert-verify name-cert-verify fingerprint alpn client-fingerprint certificate private-key"
        }
        "ss" => {
            "password cipher udp plugin plugin-opts udp-over-tcp udp-over-tcp-version client-fingerprint"
        }
        "vmess" | "vless" => {
            "uuid alterId cipher flow encryption udp tls alpn servername sni skip-cert-verify name-cert-verify fingerprint client-fingerprint certificate private-key ech-opts shadow-tls-opts restls-opts jls-opts reality-opts tlsmirror-opts network mekya-opts mkcp-opts http-opts h2-opts grpc-opts ws-opts xhttp-opts ws-headers ws-path packet-addr xudp packet-encoding global-padding authenticated-length"
        }
        "trojan" => {
            "password alpn sni servername skip-cert-verify name-cert-verify fingerprint certificate private-key udp network ech-opts shadow-tls-opts restls-opts jls-opts reality-opts grpc-opts ws-opts ss-opts client-fingerprint"
        }
        "wireguard" => {
            "ip ipv6 private-key workers mtu udp persistent-keepalive ip-stack amnezia-wg-option peers remote-dns-resolve dns refresh-server-ip-interval public-key pre-shared-key reserved allowed-ips"
        }
        _ => return,
    };
    let base =
        "name type server port smux dialer-proxy routing-mark interface-name ip-version tfo mptcp";
    dynamic(
        report,
        node,
        path,
        base.split_ascii_whitespace()
            .chain(options.split_ascii_whitespace()),
        true,
    );
    if kind == "http" && matches!(fields.get("udp"), Some(DynValue::Bool(true))) {
        report.add(
            Warning,
            "unsupported-option",
            format!("{path}.udp"),
            node.field("udp").at,
            "HTTP CONNECT does not enable UDP via the udp option.",
        );
    }
}

fn dns(report: &mut Report, root: &Node, dns: &RawDns) {
    if dns.validate_nameservers().is_err() {
        let (key, message) = if dns.enable && dns.nameserver.is_empty() {
            (
                "nameserver",
                "Enabled DNS requires a nonempty nameserver list.",
            )
        } else if dns.respect_rules && dns.proxy_server_nameserver.is_empty() {
            (
                "respect-rules",
                "respect-rules requires proxy-server-nameserver to bootstrap proxy hostnames.",
            )
        } else {
            (
                "",
                "Invalid upstream, bootstrap IP address, or FakeIP range.",
            )
        };
        let path = if key.is_empty() {
            "dns".to_owned()
        } else {
            field_path("dns", key)
        };
        report.add(
            Error,
            "invalid-dns",
            &path,
            section(root, &path).at,
            message,
        );
    }
    for (key, servers) in [
        ("fallback", &dns.fallback),
        ("proxy-server-nameserver", &dns.proxy_server_nameserver),
        ("direct-nameserver", &dns.direct_nameserver),
    ] {
        for (index, server) in servers.iter().enumerate() {
            let at = root.field("dns").field(key).item(index);
            match NameServer::parse(server) {
                Err(_) => {
                    report.add(
                        Error,
                        "invalid-dns",
                        format!("dns.{key}[{index}]"),
                        at.at,
                        "Invalid DNS server address or transport.",
                    );
                }
                Ok(ns)
                    if ns.protocol == NameServerProtocol::Tailscale
                        && !mahoro_outbound::TAILSCALE_ENABLED =>
                {
                    feature(
                        report,
                        at,
                        &format!("dns.{key}[{index}]"),
                        "proto-tailscale",
                    );
                }
                _ => {}
            }
        }
    }
    if dns.fallback.is_empty() {
        for path in ["dns.fallback-filter", "dns.fallback-lazy-query"] {
            let node = section(root, path);
            if node.declared() && (path == "dns.fallback-filter" || dns.fallback_lazy_query) {
                report.add(
                    Warning,
                    "ineffective-dns-fallback",
                    path,
                    node.at,
                    "No fallback resolvers configured; add dns.fallback or remove this option.",
                );
            }
        }
    } else {
        let code = section(root, "dns.fallback-filter.geoip-code");
        if code.declared() && !dns.fallback_filter.geoip {
            report.add(
                Warning,
                "ineffective-dns-fallback",
                "dns.fallback-filter.geoip-code",
                code.at,
                "geoip-code is ignored when fallback-filter.geoip is false.",
            );
        }
        for (index, prefix) in dns.fallback_filter.ipcidr.iter().enumerate() {
            if prefix.parse::<mahoro_rules::cidr::IpPrefix>().is_err() {
                report.add(
                    Error,
                    "invalid-dns",
                    format!("dns.fallback-filter.ipcidr[{index}]"),
                    section(root, "dns.fallback-filter.ipcidr").item(index).at,
                    "Expected an IPv4 or IPv6 CIDR.",
                );
            }
        }
    }
}

pub(super) fn check(report: &mut Report, root: &Node, raw: &RawConfig) {
    dns(report, root, &raw.dns);
    for (path, _) in schema::invalid_limits(raw) {
        report.add(
            Error,
            "invalid-option",
            path,
            root.field(path).at,
            "Invalid resource limits; check the bounds for this section.",
        );
    }
    // Do not call validate_hosts: the special `lan` value queries interfaces.
    if let Err(error) = raw.parse_listeners() {
        let cause = error.to_string();
        let index = cause
            .strip_prefix("listener ")
            .and_then(|s| s.split_once(':'))
            .and_then(|(s, _)| s.parse::<usize>().ok());
        let (path, at) = if let Some(index) = index {
            (
                format!("listeners[{index}]"),
                root.field("listeners").item(index).at,
            )
        } else if cause.starts_with("listener ") {
            ("listeners".into(), root.field("listeners").at)
        } else {
            ("tunnels".into(), root.field("tunnels").at)
        };
        report.add(
            Error,
            "invalid-listener",
            path,
            at,
            "Check the listener type, unique name, addresses, ports and required protocol options.",
        );
    }
    for (index, listener) in raw.listeners.iter().enumerate() {
        let Some(DynValue::String(kind)) = listener.get("type") else {
            continue;
        };
        let node = root.field("listeners").item(index);
        let path = format!("listeners[{index}]");
        match kind.as_str() {
            "http" | "socks" | "mixed" => dynamic(
                report,
                node,
                &path,
                "name type listen port proxy rule routing-mark udp users certificate private-key client-auth-type client-auth-cert ech-key reality-config".split_ascii_whitespace(),
                true,
            ),
            "redir" | "tproxy" | "tunnel" => dynamic(
                report,
                node,
                &path,
                "name type listen port proxy rule routing-mark udp network target".split_ascii_whitespace(),
                true,
            ),
            _ => {}
        }
        if kind == "tproxy" && !cfg!(any(target_os = "linux", target_os = "android")) {
            report.add(
                Warning,
                "platform-unsupported",
                format!("{path}.type"),
                node.field("type").at,
                "TPROXY requires Linux or Android.",
            );
        }
    }
    #[cfg(feature = "mitm")]
    {
        if validate_http_engine(&raw.http_engine).is_err() {
            report.add(
                Error,
                "invalid-option",
                "http-engine",
                root.field("http-engine").at,
                "Invalid HTTP Engine host pattern, port list or body limit.",
            );
        }
        if !raw.http_engine.request_rules.is_empty() && !raw.http_engine.enable && !raw.mitm.enable
        {
            report.add(
                Error,
                "invalid-option",
                "http-engine.request-rules",
                section(root, "http-engine.request-rules").at,
                "Request rules require http-engine.enable or mitm.enable.",
            );
        }
        if validate_capture(&raw.capture).is_err() {
            report.add(
                Error,
                "invalid-option",
                "capture",
                root.field("capture").at,
                "Check capture limits, hostname patterns and redacted header names.",
            );
        }
    }
    if !MITM_ENABLED {
        for (path, used, message) in [
            ("mitm.enable", raw.mitm.enable, MITM_DISABLED_ERROR),
            (
                "http-engine.enable",
                raw.http_engine.enable,
                HTTP_ENGINE_DISABLED_ERROR,
            ),
            (
                "http-engine.request-rules",
                !raw.http_engine.request_rules.is_empty(),
                HTTP_ENGINE_DISABLED_ERROR,
            ),
            ("rewrite", !raw.rewrite.is_empty(), REWRITE_DISABLED_ERROR),
            (
                "map-local",
                !raw.map_local.is_empty(),
                MAP_LOCAL_DISABLED_ERROR,
            ),
            ("capture.enable", raw.capture.enable, CAPTURE_DISABLED_ERROR),
        ] {
            if used {
                report.add(
                    Error,
                    "feature-disabled",
                    path,
                    section(root, path).at,
                    message,
                );
            }
        }
    }
    if !cfg!(feature = "mitm-script") {
        for (path, used, reason) in [
            ("scripts", !raw.scripts.is_empty(), SCRIPTS_DISABLED_ERROR),
            ("modules", !raw.modules.is_empty(), MODULES_DISABLED_ERROR),
        ] {
            if used {
                report.add(Error, "feature-disabled", path, root.field(path).at, reason);
            }
        }
    }
    for (used, path, message) in [
        (
            !cfg!(windows) && !raw.external_controller_pipe.is_empty(),
            "external-controller-pipe",
            "Controller named pipes are supported only on Windows.",
        ),
        (
            !cfg!(unix) && !raw.external_controller_unix.is_empty(),
            "external-controller-unix",
            "Unix controller sockets require a Unix platform.",
        ),
        (
            !cfg!(target_os = "linux") && raw.iptables.enable,
            "iptables.enable",
            "Automatic iptables setup is available only on Linux.",
        ),
        (
            !cfg!(any(target_os = "linux", target_os = "android")) && raw.tproxy_port != 0,
            "tproxy-port",
            "TPROXY requires Linux or Android.",
        ),
        (
            !cfg!(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                windows
            )) && raw.tun.enable,
            "tun.enable",
            "No TUN device backend is available for this platform.",
        ),
        (
            !cfg!(any(target_os = "linux", target_os = "android"))
                && raw.tun.enable
                && raw.tun.auto_redirect,
            "tun.auto-redirect",
            "Automatic redirect requires Linux or Android.",
        ),
        (
            !cfg!(target_os = "android")
                && raw.tun.enable
                && !raw.tun.include_android_user.is_empty(),
            "tun.include-android-user",
            "Android user filters are not applied on this platform.",
        ),
        (
            !cfg!(target_os = "android") && raw.tun.enable && !raw.tun.include_package.is_empty(),
            "tun.include-package",
            "Android package filters are not applied on this platform.",
        ),
        (
            !cfg!(target_os = "android") && raw.tun.enable && !raw.tun.exclude_package.is_empty(),
            "tun.exclude-package",
            "Android package filters are not applied on this platform.",
        ),
    ] {
        if used {
            report.add(
                Warning,
                "platform-unsupported",
                path,
                section(root, path).at,
                message,
            );
        }
    }
    if raw.tun.enable && raw.tun.auto_redirect && !raw.tun.auto_route {
        report.add(
            Error,
            "invalid-option",
            "tun.auto-redirect",
            section(root, "tun.auto-redirect").at,
            "auto-redirect requires auto-route.",
        );
    }
    let build = BuildCapabilities::current();
    for (i, proxy) in raw.proxies.iter().enumerate() {
        protocol(
            report,
            &build,
            root.field("proxies").item(i),
            &format!("proxies[{i}]"),
            StructureDecoder::new_proxy_or_inbound(proxy),
        );
    }
    for (kind, declarations) in [
        ("proxy-providers", &raw.proxy_providers),
        ("rule-providers", &raw.rule_providers),
    ] {
        for (i, options) in declarations.values().enumerate() {
            let fields = StructureDecoder::new_weak(options);
            let node = root.field(kind).item(i);
            let path = format!("{kind}[{i}]");
            match fields.get("type") {
                Some(DynValue::String(s)) if matches!(s.as_str(), "http" | "file") => {
                    report.add(Info, "provider-unavailable", path, node.at, "External provider not loaded offline; its contents and capabilities are unknown.");
                }
                Some(DynValue::String(s)) if s == "inline" && kind == "proxy-providers" => {
                    if let Some(DynValue::Seq(entries)) = fields.get("payload") {
                        for (j, item) in entries.iter().enumerate() {
                            if let DynValue::Map(proxy) = item {
                                protocol(
                                    report,
                                    &build,
                                    node.field("payload").item(j),
                                    &format!("{path}.payload[{j}]"),
                                    StructureDecoder::new_proxy_or_inbound(proxy),
                                );
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    for (i, module) in raw.modules.iter().enumerate() {
        if module.enabled && module.url.is_some() {
            report.add(
                Info,
                "module-unavailable",
                format!("modules[{i}].url"),
                root.field("modules").item(i).field("url").at,
                "Remote module not loaded during offline analysis.",
            );
        }
    }
}
