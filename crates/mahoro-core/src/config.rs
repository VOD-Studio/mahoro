//! Complete mihomo YAML configuration schema (all 65 top-level keys), `age` pre-decryption,
//! `DefaultRawConfig` defaults, and `-t` configuration validation.
//!
//! Ported from `reference/mihomo/config/config.go` following `rust/research/yaml-and-structure.md`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::sync::Arc;

use indexmap::IndexMap;
use mahoro_common::constant::{DnsMode, FindProcessMode, LogLevel, TunnelMode};
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_common::yaml;
use mahoro_crypto::age;
use mahoro_net::listener::TcpListenOptions;
use mahoro_outbound::adapter::RematchTarget;
use mahoro_rules::cidr::IpPrefix;
use mahoro_rules::rule::parser::parse_rule_line;
use mahoro_rules::rule::{RuleError, RuleRef};
use serde::Deserialize;

/// Built-in proxy adapter names always available in mihomo configs.
const BUILTIN_ADAPTERS: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "PASS-RULE",
    "COMPATIBLE",
];

/// Errors returned during config decryption, YAML unmarshaling, or semantic validation.
#[derive(Debug)]
pub enum ConfigError {
    /// Age decryption failed.
    Decrypt(String),
    /// YAML syntax or schema error.
    Yaml(yaml::ReadError),
    /// Semantic rule/adapter/CIDR validation error.
    Validation(String),
    /// Validation error that can be returned directly by the compatibility CLI.
    ReferenceDiagnostic(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decrypt(e) => write!(f, "decrypt config error: {e}"),
            Self::Yaml(e) => e.fmt(f),
            Self::Validation(e) | Self::ReferenceDiagnostic(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for ConfigError {}

impl ConfigError {
    /// Returns a diagnostic ready for a reference-compatible entry point.
    pub fn compatibility_diagnostic(&self) -> Option<&str> {
        match self {
            Self::Yaml(yaml::ReadError::Syntax(message)) | Self::ReferenceDiagnostic(message) => {
                Some(message)
            }
            _ => None,
        }
    }
}

/// Polymorphic string or list-of-strings YAML field (`hosts`, `nameserver-policy`).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum StringOrVec {
    /// Single string scalar.
    Single(String),
    /// Sequence of dynamic scalars stringified like Go's `utils.ToStringSlice`.
    List(Vec<DynValue>),
}

/// Complete 65-key mihomo `RawConfig` (`config/config.go:404-472`).
///
/// Unknown fields are intentionally accepted so YAML anchor holders (`p: &p`) work.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawConfig {
    pub port: u16,
    pub socks_port: u16,
    pub redir_port: u16,
    pub tproxy_port: u16,
    pub mixed_port: u16,
    pub ss_config: String,
    pub vmess_config: String,
    pub inbound_tfo: bool,
    pub inbound_mptcp: bool,
    pub authentication: Vec<String>,
    pub skip_auth_prefixes: Vec<String>,
    pub lan_allowed_ips: Vec<String>,
    pub lan_disallowed_ips: Vec<String>,
    pub allow_lan: bool,
    pub bind_address: String,
    pub mode: TunnelMode,
    pub unified_delay: bool,
    pub log_level: LogLevel,
    pub ipv6: bool,
    pub external_controller: String,
    pub external_controller_routing_mark: i32,
    pub external_controller_pipe: String,
    pub external_controller_unix: String,
    pub external_controller_tls: String,
    pub external_controller_cors: RawCors,
    pub external_ui: String,
    pub external_ui_url: String,
    pub external_ui_name: String,
    pub external_doh_server: String,
    pub secret: String,
    pub interface_name: String,
    pub routing_mark: i32,
    pub tunnels: Vec<RawTunnel>,
    pub geo_auto_update: bool,
    pub geo_update_interval: i32,
    pub geodata_mode: bool,
    pub geodata_loader: String,
    pub geosite_matcher: String,
    pub tcp_concurrent: bool,
    pub find_process_mode: FindProcessMode,
    pub global_client_fingerprint: String,
    pub global_ua: String,
    pub etag_support: bool,
    pub keep_alive_idle: i32,
    pub keep_alive_interval: i32,
    pub disable_keep_alive: bool,
    pub proxy_providers: IndexMap<String, IndexMap<String, DynValue>>,
    pub rule_providers: IndexMap<String, IndexMap<String, DynValue>>,
    pub proxies: Vec<IndexMap<String, DynValue>>,
    pub proxy_groups: Vec<IndexMap<String, DynValue>>,
    pub rules: Vec<String>,
    pub sub_rules: IndexMap<String, Vec<String>>,
    pub listeners: Vec<IndexMap<String, DynValue>>,
    pub hosts: IndexMap<String, StringOrVec>,
    pub dns: RawDns,
    pub ntp: RawNtp,
    pub tun: RawTun,
    pub tuic_server: RawTuicServer,
    pub iptables: RawIpTables,
    pub experimental: RawExperimental,
    pub profile: RawProfile,
    pub geox_url: RawGeoXUrl,
    pub sniffer: RawSniffer,
    pub tls: RawTls,
    pub clash_for_android: RawClashForAndroid,
}

impl Default for RawConfig {
    fn default() -> Self {
        Self {
            port: 0,
            socks_port: 0,
            redir_port: 0,
            tproxy_port: 0,
            mixed_port: 0,
            ss_config: String::new(),
            vmess_config: String::new(),
            inbound_tfo: false,
            inbound_mptcp: false,
            authentication: Vec::new(),
            skip_auth_prefixes: Vec::new(),
            lan_allowed_ips: vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()],
            lan_disallowed_ips: Vec::new(),
            allow_lan: false,
            bind_address: "*".to_owned(),
            mode: TunnelMode::Rule,
            unified_delay: false,
            log_level: LogLevel::Info,
            ipv6: true,
            external_controller: String::new(),
            external_controller_routing_mark: 0,
            external_controller_pipe: String::new(),
            external_controller_unix: String::new(),
            external_controller_tls: String::new(),
            external_controller_cors: RawCors::default(),
            external_ui: String::new(),
            external_ui_url:
                "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip".to_owned(),
            external_ui_name: String::new(),
            external_doh_server: String::new(),
            secret: String::new(),
            interface_name: String::new(),
            routing_mark: 0,
            tunnels: Vec::new(),
            geo_auto_update: false,
            geo_update_interval: 24,
            geodata_mode: false,
            geodata_loader: "memconservative".to_owned(),
            geosite_matcher: "succinct".to_owned(),
            tcp_concurrent: false,
            find_process_mode: FindProcessMode::Strict,
            global_client_fingerprint: String::new(),
            global_ua: format!("clash.meta/{}", env!("CARGO_PKG_VERSION")),
            etag_support: true,
            keep_alive_idle: 0,
            keep_alive_interval: 0,
            disable_keep_alive: false,
            proxy_providers: IndexMap::new(),
            rule_providers: IndexMap::new(),
            proxies: Vec::new(),
            proxy_groups: Vec::new(),
            rules: Vec::new(),
            sub_rules: IndexMap::new(),
            listeners: Vec::new(),
            hosts: IndexMap::new(),
            dns: RawDns::default(),
            ntp: RawNtp::default(),
            tun: RawTun::default(),
            tuic_server: RawTuicServer::default(),
            iptables: RawIpTables::default(),
            experimental: RawExperimental::default(),
            profile: RawProfile::default(),
            geox_url: RawGeoXUrl::default(),
            sniffer: RawSniffer::default(),
            tls: RawTls::default(),
            clash_for_android: RawClashForAndroid::default(),
        }
    }
}

impl RawConfig {
    pub fn tcp_listen_options(&self) -> TcpListenOptions {
        TcpListenOptions {
            fast_open: self.inbound_tfo,
            multipath: self.inbound_mptcp,
        }
    }
}

/// Fixed-target port forwarding supports both YAML mappings and comma-separated entries.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum RawTunnel {
    Shorthand(String),
    Mapping(TunnelConfig),
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TunnelConfig {
    pub network: Vec<String>,
    pub address: String,
    pub target: String,
    pub proxy: String,
}

/// A fixed-target listener declared under `listeners:`.
#[derive(Debug)]
pub struct NamedTunnelConfig {
    pub name: String,
    pub listen: String,
    pub ports: Vec<RangeInclusive<u16>>,
    pub network: Vec<String>,
    pub target: String,
    pub proxy: String,
    pub rule: String,
    pub routing_mark: i32,
}

impl NamedTunnelConfig {
    fn parse(index: usize, mapping: &IndexMap<String, DynValue>) -> Result<Self, ConfigError> {
        let fields = StructureDecoder::new_proxy_or_inbound(mapping);
        let invalid =
            |error| ConfigError::ReferenceDiagnostic(format!("listener {index}: {error}"));
        let structure_error = |error: mahoro_common::structure::StructureError| {
            ConfigError::Validation(format!("listener {index}: {error}"))
        };
        let unset: Vec<_> = ["name", "network", "target"]
            .into_iter()
            .filter(|key| fields.get(key).is_none())
            .collect();
        if !unset.is_empty() {
            return Err(invalid(format!(
                "'' has unset fields: {}",
                unset.join(", ")
            )));
        }
        if !matches!(
            fields.get("network"),
            Some(DynValue::Seq(_) | DynValue::Null)
        ) {
            return Err(invalid("'network' is not a slice".to_owned()));
        }
        let string = |key| {
            fields
                .get_string_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(structure_error)
        };
        let mut listen = string("listen")?;
        if listen.is_empty() {
            listen = "0.0.0.0".to_owned();
        }
        let valid_ip = listen.parse::<IpAddr>().is_ok()
            || listen
                .split_once('%')
                .is_some_and(|(ip, zone)| !zone.is_empty() && ip.parse::<Ipv6Addr>().is_ok());
        if !valid_ip {
            let message = format!("ParseAddr({listen:?}): unable to parse IP");
            if listen.contains([':', '.']) {
                return Err(ConfigError::Validation(format!(
                    "listener {index}: {message}"
                )));
            }
            return Err(invalid(message));
        }
        Ok(Self {
            name: string("name")?,
            listen,
            ports: named_listener_ports(&string("port")?).map_err(invalid)?,
            network: fields
                .get_string_slice_opt("network")
                .map_err(structure_error)?
                .unwrap_or_default(),
            target: string("target")?,
            proxy: string("proxy")?,
            rule: string("rule")?,
            routing_mark: fields
                .get_i64_opt("routing-mark")
                .map_err(structure_error)?
                .unwrap_or_default() as i32,
        })
    }
}

fn named_listener_ports(raw: &str) -> Result<Vec<RangeInclusive<u16>>, String> {
    let raw = raw.trim();
    let list: Vec<_> = raw.split([',', '/']).collect();
    if list.len() > 28 {
        return Err(
            "intRanges error, too many ranges to use, maximum support 28 ranges".to_owned(),
        );
    }
    let mut ports = Vec::new();
    if raw != "*" {
        for range in list.into_iter().filter(|range| !range.is_empty()) {
            let segment = range.trim();
            let parse = |port: &str| {
                port.trim_matches(['[', ' ', ']'])
                    .parse::<u64>()
                    .map(|port| port as u16)
                    .map_err(|_| format!("invalid range: {segment}"))
            };
            let (start, end) = if segment.is_empty() {
                (0, 0)
            } else if let Some((start, end)) = segment.split_once('-') {
                (parse(start)?, parse(end)?)
            } else {
                let port = parse(segment)?;
                (port, port)
            };
            ports.push(start.min(end)..=start.max(end));
        }
    }
    if ports.is_empty() {
        ports.push(0..=0);
    }
    Ok(ports)
}

impl RawTunnel {
    fn parse(&self) -> Result<TunnelConfig, ConfigError> {
        let line = match self {
            Self::Shorthand(line) => line,
            Self::Mapping(tunnel) => return Ok(tunnel.clone()),
        };
        let parts: Vec<_> = line.split(',').map(str::trim).collect();
        let (network, address, target, proxy) = match parts.as_slice() {
            [network, address, target] => (*network, *address, *target, ""),
            [network, address, target, proxy] => (*network, *address, *target, *proxy),
            _ => {
                return Err(ConfigError::ReferenceDiagnostic(format!(
                    "invalid tunnel config {line}"
                )));
            }
        };
        let mut networks = Vec::new();
        for transport in network.split('/') {
            if !matches!(transport, "tcp" | "udp") {
                return Err(ConfigError::ReferenceDiagnostic(format!(
                    "invalid tunnel network {transport}"
                )));
            }
            networks.push(transport.to_owned());
        }
        for addr in [address, target] {
            if split_tunnel_address(addr).is_none() {
                return Err(ConfigError::ReferenceDiagnostic(format!(
                    "invalid tunnel target or address {addr}"
                )));
            }
        }
        Ok(TunnelConfig {
            network: networks,
            address: address.to_owned(),
            target: target.to_owned(),
            proxy: proxy.to_owned(),
        })
    }
}

/// Splits a tunnel endpoint, allowing omitted hosts and bracketed IPv6 addresses.
pub fn split_tunnel_address(addr: &str) -> Option<(&str, &str)> {
    let (host, port) = addr.rsplit_once(':')?;
    if let Some(host) = host.strip_prefix('[') {
        let host = host.strip_suffix(']')?;
        (!host.contains(['[', ']']) && !port.contains(['[', ']'])).then_some((host, port))
    } else {
        (!host.contains([':', '[', ']']) && !port.contains(['[', ']'])).then_some((host, port))
    }
}

/// `external-controller-cors:` section.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawCors {
    pub allow_origins: Vec<String>,
    pub allow_private_network: bool,
}

impl Default for RawCors {
    fn default() -> Self {
        Self {
            allow_origins: vec!["*".to_owned()],
            allow_private_network: true,
        }
    }
}

/// `dns:` section (27 keys).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawDns {
    pub enable: bool,
    pub prefer_h3: bool,
    pub ipv6: bool,
    pub ipv6_timeout: u32,
    pub use_hosts: bool,
    pub use_system_hosts: bool,
    pub respect_rules: bool,
    pub nameserver: Vec<String>,
    pub fallback: Vec<String>,
    pub fallback_filter: RawFallbackFilter,
    pub fallback_lazy_query: bool,
    pub listen: String,
    pub listen_routing_mark: i32,
    pub enhanced_mode: DnsMode,
    pub fake_ip_range: String,
    pub fake_ip_range6: String,
    pub fake_ip_filter: Vec<String>,
    pub fake_ip_filter_mode: String,
    pub fake_ip_ttl: u32,
    pub default_nameserver: Vec<String>,
    pub cache_algorithm: String,
    pub cache_max_size: usize,
    pub nameserver_policy: IndexMap<String, StringOrVec>,
    pub proxy_server_nameserver: Vec<String>,
    pub proxy_server_nameserver_policy: IndexMap<String, StringOrVec>,
    pub direct_nameserver: Vec<String>,
    pub direct_nameserver_follow_policy: bool,
}

impl RawDns {
    /// Validates the main and bootstrap nameservers without starting the daemon.
    pub fn validate_nameservers(&self) -> Result<(), String> {
        crate::dns_config::primary_nameservers(self).map(|_| ())
    }

    pub fn uses_fake_ip(&self) -> bool {
        self.enhanced_mode == DnsMode::FakeIp
    }

    pub fn fake_ip_uses_rules(&self) -> bool {
        self.uses_fake_ip() && self.fake_ip_filter_mode.eq_ignore_ascii_case("rule")
    }
}

impl Default for RawDns {
    fn default() -> Self {
        Self {
            enable: false,
            prefer_h3: false,
            ipv6: false,
            ipv6_timeout: 100,
            use_hosts: true,
            use_system_hosts: true,
            respect_rules: false,
            nameserver: vec![
                "https://doh.pub/dns-query".to_owned(),
                "tls://223.5.5.5:853".to_owned(),
            ],
            fallback: Vec::new(),
            fallback_filter: RawFallbackFilter::default(),
            fallback_lazy_query: false,
            listen: String::new(),
            listen_routing_mark: 0,
            enhanced_mode: DnsMode::Mapping,
            fake_ip_range: "198.18.0.1/16".to_owned(),
            fake_ip_range6: String::new(),
            fake_ip_filter: vec![
                "dns.msftnsci.com".to_owned(),
                "www.msftnsci.com".to_owned(),
                "www.msftconnecttest.com".to_owned(),
            ],
            fake_ip_filter_mode: "blacklist".to_owned(),
            fake_ip_ttl: 1,
            default_nameserver: vec![
                "114.114.114.114".to_owned(),
                "223.5.5.5".to_owned(),
                "8.8.8.8".to_owned(),
                "1.0.0.1".to_owned(),
            ],
            cache_algorithm: String::new(),
            cache_max_size: 0,
            nameserver_policy: IndexMap::new(),
            proxy_server_nameserver: Vec::new(),
            proxy_server_nameserver_policy: IndexMap::new(),
            direct_nameserver: Vec::new(),
            direct_nameserver_follow_policy: false,
        }
    }
}

/// `dns.fallback-filter:` section.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawFallbackFilter {
    pub geoip: bool,
    pub geoip_code: String,
    pub ipcidr: Vec<String>,
    pub domain: Vec<String>,
    pub geosite: Vec<String>,
}

impl Default for RawFallbackFilter {
    fn default() -> Self {
        Self {
            geoip: true,
            geoip_code: "CN".to_owned(),
            ipcidr: Vec::new(),
            domain: Vec::new(),
            geosite: Vec::new(),
        }
    }
}

/// `ntp:` section.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawNtp {
    pub enable: bool,
    pub server: String,
    pub port: u16,
    pub interval: i32,
    pub dialer_proxy: String,
    pub write_to_system: bool,
}

impl Default for RawNtp {
    fn default() -> Self {
        Self {
            enable: false,
            server: "time.apple.com".to_owned(),
            port: 123,
            interval: 30,
            dialer_proxy: String::new(),
            write_to_system: false,
        }
    }
}

/// `tun:` section (all 52 keys accepted).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawTun {
    pub enable: bool,
    pub device: String,
    pub stack: String,
    pub dns_hijack: Vec<String>,
    pub auto_route: bool,
    pub auto_detect_interface: bool,
    pub mtu: u32,
    pub gso: bool,
    pub gso_max_size: u32,
    pub inet4_address: Vec<String>,
    pub inet6_address: Vec<String>,
    pub auto_redirect: bool,
    pub strict_route: bool,
    pub endpoint_independent_nat: bool,
    pub udp_timeout: i64,
    pub icmp_timeout: i64,
    pub disable_icmp_forwarding: bool,
    pub file_descriptor: i32,
    pub recvmsgx: bool,
    pub sendmsgx: bool,
    pub processors_per_channel: usize,
}

impl Default for RawTun {
    fn default() -> Self {
        Self {
            enable: false,
            device: String::new(),
            stack: "mixed".to_owned(),
            dns_hijack: vec!["0.0.0.0:53".to_owned()],
            auto_route: true,
            auto_detect_interface: true,
            mtu: 0,
            gso: false,
            gso_max_size: 0,
            inet4_address: Vec::new(),
            inet6_address: vec!["fdfe:dcba:9876::1/126".to_owned()],
            auto_redirect: false,
            strict_route: false,
            endpoint_independent_nat: false,
            udp_timeout: 0,
            icmp_timeout: 0,
            disable_icmp_forwarding: false,
            file_descriptor: 0,
            recvmsgx: true,
            sendmsgx: false,
            processors_per_channel: 1,
        }
    }
}

/// `tuic-server:` section.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawTuicServer {
    pub enable: bool,
    pub listen: String,
    pub certificate: String,
    pub private_key: String,
    pub congestion_controller: String,
    pub max_idle_time: i32,
    pub authentication_timeout: i32,
    pub alpn: Vec<String>,
    pub max_udp_relay_packet_size: i32,
}

impl Default for RawTuicServer {
    fn default() -> Self {
        Self {
            enable: false,
            listen: String::new(),
            certificate: String::new(),
            private_key: String::new(),
            congestion_controller: String::new(),
            max_idle_time: 15_000,
            authentication_timeout: 1_000,
            alpn: vec!["h3".to_owned()],
            max_udp_relay_packet_size: 1_500,
        }
    }
}

/// `iptables:` section.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawIpTables {
    pub enable: bool,
    pub inbound_interface: String,
    pub bypass: Vec<String>,
    pub dns_redirect: bool,
}

impl Default for RawIpTables {
    fn default() -> Self {
        Self {
            enable: false,
            inbound_interface: "lo".to_owned(),
            bypass: Vec::new(),
            dns_redirect: true,
        }
    }
}

/// `experimental:` section.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawExperimental {
    pub fingerprints: Vec<String>,
    pub quic_go_disable_gso: bool,
    pub quic_go_disable_ecn: bool,
    pub dialer_ip4p_convert: bool,
}

impl Default for RawExperimental {
    fn default() -> Self {
        Self {
            fingerprints: Vec::new(),
            quic_go_disable_gso: false,
            quic_go_disable_ecn: true,
            dialer_ip4p_convert: false,
        }
    }
}

/// `profile:` section.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawProfile {
    pub store_selected: bool,
    pub store_fake_ip: bool,
}

impl Default for RawProfile {
    fn default() -> Self {
        Self {
            store_selected: true,
            store_fake_ip: false,
        }
    }
}

/// `geox-url:` section.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawGeoXUrl {
    pub geoip: String,
    pub mmdb: String,
    pub asn: String,
    pub geosite: String,
}

impl Default for RawGeoXUrl {
    fn default() -> Self {
        Self {
            mmdb: "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb"
                .to_owned(),
            asn: "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb"
                .to_owned(),
            geoip: "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat"
                .to_owned(),
            geosite:
                "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"
                    .to_owned(),
        }
    }
}

/// `sniffer:` section.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawSniffer {
    pub enable: bool,
    pub override_destination: bool,
    pub sniffing: Vec<String>,
    pub force_domain: Vec<String>,
    pub skip_src_address: Vec<String>,
    pub skip_dst_address: Vec<String>,
    pub skip_domain: Vec<String>,
    pub port_whitelist: Vec<String>,
    pub force_dns_mapping: bool,
    pub parse_pure_ip: bool,
    pub sniff: IndexMap<String, RawSniffingConfig>,
}

impl Default for RawSniffer {
    fn default() -> Self {
        Self {
            enable: false,
            override_destination: true,
            sniffing: Vec::new(),
            force_domain: Vec::new(),
            skip_src_address: Vec::new(),
            skip_dst_address: Vec::new(),
            skip_domain: Vec::new(),
            port_whitelist: Vec::new(),
            force_dns_mapping: true,
            parse_pure_ip: true,
            sniff: IndexMap::new(),
        }
    }
}

/// Per-protocol sniffer settings under `sniffer.sniff.<proto>`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawSniffingConfig {
    pub ports: Vec<String>,
    pub override_destination: Option<bool>,
}

/// `tls:` section — preserves historical mihomo spelling `custom-certifactes` (ADR-002).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawTls {
    pub certificate: String,
    pub private_key: String,
    pub client_auth_type: String,
    pub client_auth_cert: String,
    pub ech_key: String,
    #[serde(rename = "custom-certifactes", alias = "custom-certificates")]
    pub custom_certificates: Vec<String>,
}

/// `clash-for-android:` client metadata block.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawClashForAndroid {
    pub append_system_dns: bool,
}

/// Parsed and validated configuration artifact produced by [`parse_and_validate`].
#[derive(Debug)]
pub struct ValidatedConfig {
    /// Raw deserialized configuration with mihomo defaults applied.
    pub raw: RawConfig,
    /// Compiled top-level routing rules.
    pub rules: Vec<RuleRef>,
    /// Compiled named sub-rule chains.
    pub sub_rules: Arc<HashMap<String, Vec<RuleRef>>>,
    /// Parsed fixed-target port forwards.
    pub tunnels: Vec<TunnelConfig>,
    /// Named fixed-target listeners.
    pub named_tunnels: Vec<NamedTunnelConfig>,
}

impl ValidatedConfig {
    pub(crate) fn all_rules(&self) -> impl Iterator<Item = &RuleRef> {
        self.rules.iter().chain(self.sub_rules.values().flatten())
    }
}

/// Decrypts (if age-armored) and unmarshals `RawConfig` over `DefaultRawConfig`.
pub fn unmarshal_raw_config(buf: &[u8]) -> Result<RawConfig, ConfigError> {
    let decrypted =
        age::decrypt_bytes(buf, &[""]).map_err(|e| ConfigError::Decrypt(e.to_string()))?;
    if decrypted.iter().all(u8::is_ascii_whitespace) {
        return Ok(RawConfig::default());
    }
    yaml::from_slice::<Option<RawConfig>>(&decrypted)
        .map(Option::unwrap_or_default)
        .map_err(ConfigError::Yaml)
}

/// Parses and validates a mihomo YAML configuration buffer (backing `mahoro -t`).
pub fn parse_and_validate(buf: &[u8]) -> Result<ValidatedConfig, ConfigError> {
    let raw = unmarshal_raw_config(buf)?;
    let tunnels = raw
        .tunnels
        .iter()
        .map(RawTunnel::parse)
        .collect::<Result<Vec<_>, _>>()?;
    let mut named_tunnels = Vec::new();
    let mut listener_names = HashSet::new();
    for (index, map) in raw.listeners.iter().enumerate() {
        match map.get("type") {
            Some(DynValue::String(kind)) if kind == "tunnel" => {
                let listener = NamedTunnelConfig::parse(index, map)?;
                if !listener_names.insert(listener.name.clone()) {
                    return Err(ConfigError::ReferenceDiagnostic(format!(
                        "listener {} is the duplicate name",
                        listener.name
                    )));
                }
                named_tunnels.push(listener);
            }
            Some(DynValue::String(_)) => {}
            _ => {
                return Err(ConfigError::ReferenceDiagnostic(format!(
                    "listener {index}: missing type"
                )));
            }
        }
    }

    // Validate DNS fake-ip-range CIDR if DNS is enabled.
    if raw.dns.enable && !raw.dns.fake_ip_range.is_empty() {
        raw.dns
            .fake_ip_range
            .parse::<IpPrefix>()
            .map_err(|e| ConfigError::Validation(format!("invalid dns.fake-ip-range: {e}")))?;
    }

    // Collect known adapter names (built-in + declared proxies + declared proxy-groups).
    let mut adapters: HashSet<String> = BUILTIN_ADAPTERS.iter().map(|s| (*s).to_owned()).collect();
    for (index, proxy) in raw.proxies.iter().enumerate() {
        if let Some(DynValue::String(name)) = proxy.get("name") {
            if matches!(proxy.get("type"), Some(DynValue::String(kind)) if kind.eq_ignore_ascii_case("rematch"))
            {
                let decoder = StructureDecoder::new_proxy_or_inbound(proxy);
                RematchTarget::from_config(name, &decoder).map_err(|error| {
                    ConfigError::ReferenceDiagnostic(format!("proxy {index}: {error}"))
                })?;
            }
            adapters.insert(name.clone());
        }
    }
    for group in &raw.proxy_groups {
        if let Some(DynValue::String(name)) = group.get("name") {
            adapters.insert(name.clone());
        }
    }

    let check_rule_providers = |rule: &RuleRef, location: &str, index: usize, line: &str| {
        for name in rule.provider_names() {
            if !raw.rule_providers.contains_key(&name) {
                return Err(ConfigError::Validation(format!(
                    "{location}[{index}] [{line}] error: rule set [{name}] not found"
                )));
            }
        }
        Ok(())
    };

    // Compile sub-rules first so top-level SUB-RULE entries can reference them.
    let mut sub_map: HashMap<String, Vec<RuleRef>> = HashMap::new();
    for (name, lines) in &raw.sub_rules {
        if name.is_empty() {
            return Err(ConfigError::ReferenceDiagnostic(
                "sub-rule name is empty".to_owned(),
            ));
        }
        let mut parsed_chain = Vec::with_capacity(lines.len());
        for (index, line) in lines.iter().enumerate() {
            let rule = parse_rule_line(line, None).map_err(|error| match error {
                RuleError::EmptyRematchName => ConfigError::ReferenceDiagnostic(format!(
                    "sub-rules[{name}][{index}] [{line}] error: {error}"
                )),
                _ => ConfigError::Validation(format!("sub-rule [{name}] {line}: {error}")),
            })?;
            let target = rule.adapter();
            if rule.rule_type() == mahoro_common::constant::RuleType::SubRules
                && !raw.sub_rules.contains_key(target)
            {
                return Err(ConfigError::ReferenceDiagnostic(format!(
                    "sub-rules[{name}][{index}] [{line}] error: sub-rule [{target}] not found"
                )));
            }
            check_rule_providers(&rule, name, index, line)?;
            parsed_chain.push(rule);
        }
        sub_map.insert(name.clone(), parsed_chain);
    }
    validate_sub_rule_references(&sub_map)?;
    let sub_rules = Arc::new(sub_map);

    // Compile & validate top-level rules.
    let mut rules = Vec::with_capacity(raw.rules.len());
    for (index, line) in raw.rules.iter().enumerate() {
        let rule =
            parse_rule_line(line, Some(Arc::clone(&sub_rules))).map_err(|error| match error {
                RuleError::EmptyRematchName => ConfigError::ReferenceDiagnostic(format!(
                    "rules[{index}] [{line}] error: {error}"
                )),
                _ => ConfigError::Validation(format!("rule [{line}]: {error}")),
            })?;
        if rule.rule_type() == mahoro_common::constant::RuleType::SubRules {
            if !sub_rules.contains_key(rule.adapter()) {
                return Err(ConfigError::Validation(format!(
                    "sub-rule [{}] not found",
                    rule.adapter()
                )));
            }
        } else if !adapters.contains(rule.adapter()) {
            return Err(ConfigError::Validation(format!(
                "Proxy [{}] not found",
                rule.adapter()
            )));
        }
        check_rule_providers(&rule, "rules", index, line)?;
        rules.push(rule);
    }

    for tunnel in &tunnels {
        if !tunnel.proxy.is_empty() && tunnel.proxy != "GLOBAL" && !adapters.contains(&tunnel.proxy)
        {
            return Err(ConfigError::ReferenceDiagnostic(format!(
                "tunnel proxy {} not found",
                tunnel.proxy
            )));
        }
    }

    Ok(ValidatedConfig {
        raw,
        rules,
        sub_rules,
        tunnels,
        named_tunnels,
    })
}

fn validate_sub_rule_references(chains: &HashMap<String, Vec<RuleRef>>) -> Result<(), ConfigError> {
    fn visit<'a>(
        name: &'a str,
        chains: &'a HashMap<String, Vec<RuleRef>>,
        visiting: &mut Vec<&'a str>,
        complete: &mut HashSet<&'a str>,
    ) -> Result<(), ConfigError> {
        if complete.contains(name) {
            return Ok(());
        }
        visiting.push(name);
        for (index, rule) in chains[name].iter().enumerate() {
            if rule.rule_type() != mahoro_common::constant::RuleType::SubRules {
                continue;
            }
            let target = rule.adapter();
            if !chains.contains_key(target) {
                return Err(ConfigError::Validation(format!(
                    "sub-rule[{index}:{name}] error: [{target}] not found"
                )));
            }
            if visiting.contains(&target) {
                visiting.push(target);
                return Err(ConfigError::ReferenceDiagnostic(format!(
                    "sub-rule error: circular references [{}]",
                    visiting.join("->")
                )));
            }
            visit(target, chains, visiting, complete)?;
        }
        visiting.pop();
        complete.insert(name);
        Ok(())
    }
    let mut visiting = Vec::new();
    let mut complete = HashSet::new();
    for name in chains.keys() {
        visit(name, chains, &mut visiting, &mut complete)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::parse_and_validate;

    #[test]
    fn parses_minimal_and_anchor_merge_configs() {
        let yaml = br#"
p: &base
  type: ss
  server: 1.2.3.4
  port: 8388

mixed-port: 7890
mode: rule
log-level: silent
tls:
  custom-certifactes:
    - "-----BEGIN CERTIFICATE-----"
dns:
  enable: true
proxies:
  - name: "NodeA"
    <<: *base
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["NodeA", "DIRECT"]
rules:
  - DOMAIN-SUFFIX,example.com,PROXY
  - MATCH,DIRECT
"#;
        let validated = parse_and_validate(yaml).unwrap();
        assert_eq!(validated.raw.mixed_port, 7890);
        // Partial dns block preserves DefaultRawConfig sub-fields!
        assert!(validated.raw.dns.enable);
        assert!(validated.raw.dns.use_hosts);
        assert_eq!(validated.raw.dns.fake_ip_range, "198.18.0.1/16");
        assert_eq!(validated.raw.tls.custom_certificates.len(), 1);
        assert_eq!(validated.rules.len(), 2);
    }

    #[test]
    fn rejects_invalid_yaml_and_unknown_proxy_target() {
        assert!(parse_and_validate(b"mixed-port: [unclosed\n").is_err());
        let bad_target = b"rules:\n  - DOMAIN,example.com,NO_SUCH_PROXY\n";
        assert!(parse_and_validate(bad_target).is_err());
    }
}
