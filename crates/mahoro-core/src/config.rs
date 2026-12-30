//! Complete mihomo YAML configuration schema (all 65 top-level keys), `age` pre-decryption,
//! `DefaultRawConfig` defaults, and `-t` configuration validation.
//!
//! Ported from `reference/mihomo/config/config.go` following `docs/research/yaml-and-structure.md`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use indexmap::IndexMap;
use mahoro_common::constant::{DnsMode, FindProcessMode, LogLevel, RuleType, TunnelMode};
use mahoro_common::diagnostic;
use mahoro_common::ip_literal as listen_address;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_common::yaml;
use mahoro_crypto::age;
use mahoro_net::interfaces::has_global_ipv6_address;
use mahoro_net::listener::TcpListenOptions;
use mahoro_outbound::adapter::RematchTarget;
use mahoro_outbound::group::GroupPlan;
use mahoro_outbound::outbound::{
    HttpAdapter, parse_proxy_at, validate_easytier, validate_mieru_with_quote, validate_naive,
    validate_openvpn, validate_ssh, validate_tailscale, validate_trusttunnel, validate_zerotier,
};
use mahoro_rules::cidr::IpPrefix;
use mahoro_rules::rule::logic::SubRulesMap;
use mahoro_rules::rule::parser::RuleFields;
use mahoro_rules::rule::{CompiledRuleTable, RuleRef};
use mahoro_transport::hysteria2::GeckoPacketSize;
use serde::{Deserialize, Deserializer};

mod global_listener;
mod global_shadowsocks;
mod global_vmess;
mod mitm;
mod named_hysteria2;
mod named_mieru;
mod named_proxy;
mod named_realm;
mod named_shadowquic;
mod named_sudoku;
mod named_tuic;
mod named_tun;
mod named_tunnel;
mod provider_fields;
mod proxy_fields;
pub(crate) mod string_list;
mod tun;
mod yaml_input;

pub use diagnostic::{format_without_arguments as format_diagnostic, quote as quote_diagnostic};
pub use global_shadowsocks::GlobalShadowsocksConfig;
pub use global_vmess::GlobalVmessConfig;
pub use mitm::{
    CAPTURE_DISABLED_ERROR, DEFAULT_CONFIG_CAPTURE_MAX_BODY_SIZE,
    DEFAULT_CONFIG_CAPTURE_MAX_ENTRIES, DEFAULT_CONFIG_CAPTURE_MAX_MEMORY,
    DEFAULT_CONFIG_CAPTURE_MAX_WS_FRAMES, DEFAULT_HTTP_ENGINE_MAX_BODY_SIZE,
    DEFAULT_MODULE_INTERVAL_SECS, HTTP_ENGINE_DISABLED_ERROR, MAP_LOCAL_DISABLED_ERROR,
    MITM_DISABLED_ERROR, MITM_ENABLED, MITM_SCRIPT_ENABLED, MODULES_DISABLED_ERROR,
    REWRITE_DISABLED_ERROR, RawCapture, RawHttpEngine, RawMapLocalRule, RawMitm, RawModule,
    RawRewriteRule, RawScriptRule, SCRIPTS_DISABLED_ERROR,
};
#[cfg(feature = "mitm")]
pub use mitm::{
    ValidatedCapture, ValidatedHttpEngine, ValidatedMitm, compile_mitm_rules, validate_capture,
    validate_http_engine, validate_mitm,
};
#[cfg(feature = "mitm-script")]
pub use mitm::{
    ValidatedModule, ValidatedModuleSource, ValidatedScriptRule, ValidatedScriptSource,
    compiled_module_to_raw_map_locals, compiled_module_to_raw_rewrites,
    compiled_module_to_raw_scripts, validate_modules, validate_scripts,
};
pub use named_hysteria2::{Hysteria2Masquerade, Hysteria2RealmOptions, NamedHysteria2};
pub use named_mieru::NamedMieru;
pub use named_proxy::{
    JlsListener, KcptunServerOptions, NamedKcptun, NamedProxyConfig, NamedProxyProtocol,
    NamedShadowsocks, NamedSnell, NamedVlessUser, NamedVmessUser, RealityFallbackLimit,
    RealityListener, RestlsListener, ShadowTls, ShadowTlsHandshake, ShadowTlsUser, ShadowTlsV2,
    ShadowTlsV3, ShadowTlsWildcard, TlsMirrorListener,
};
pub use named_realm::NamedRealm;
pub use named_shadowquic::NamedShadowQuic;
pub use named_sudoku::{NamedSudoku, SudokuServerTransport, SudokuV2Config, SudokuV2UdpMode};
pub use named_tuic::{NamedTuic, build_server_options as tuic_server_options};
pub use named_tun::NamedTunConfig;
pub use named_tunnel::{
    NamedListenerConfig, NamedTransparentConfig, NamedTransparentKind, NamedTunnelConfig,
};
pub use tun::{
    DEFAULT_TUN_DEVICE, DEFAULT_TUN_GSO_MAX_SIZE, DEFAULT_TUN_MTU, RawTun, TunPatch,
    check_dns_mode, parse_dns_hijack, tun_inet4_address,
};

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
    /// An opt-in proxy profile rejected by native validation before compatibility dispatch.
    NativeProfile(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decrypt(e) => write!(f, "decrypt config error: {e}"),
            Self::Yaml(e) => e.fmt(f),
            Self::Validation(e) | Self::ReferenceDiagnostic(e) | Self::NativeProfile(e) => {
                f.write_str(e)
            }
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<String> for ConfigError {
    fn from(message: String) -> Self {
        Self::Validation(message)
    }
}

impl From<&str> for ConfigError {
    fn from(message: &str) -> Self {
        Self::Validation(message.to_owned())
    }
}

impl ConfigError {
    pub(crate) fn from_proxy(definition: &IndexMap<String, DynValue>, message: String) -> Self {
        let native = matches!(
            definition.get("type"),
            Some(DynValue::String(kind))
                if (mahoro_outbound::TAILSCALE_ENABLED && kind.eq_ignore_ascii_case("tailscale"))
                    || (mahoro_outbound::ZEROTIER_ENABLED && kind.eq_ignore_ascii_case("zerotier"))
                    || (mahoro_outbound::SSH_ENABLED && kind.eq_ignore_ascii_case("ssh"))
        );
        if native {
            Self::NativeProfile(message)
        } else {
            Self::Validation(message)
        }
    }

    /// Returns a diagnostic ready for a reference-compatible entry point.
    pub fn compatibility_diagnostic(&self) -> Option<&str> {
        match self {
            Self::Yaml(yaml::ReadError::Syntax(message) | yaml::ReadError::Schema(message))
            | Self::ReferenceDiagnostic(message)
            | Self::NativeProfile(message) => Some(message),
            _ => None,
        }
    }
}

/// Polymorphic string or sequence YAML field used in DNS policy.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum StringOrVec {
    /// Single string scalar.
    Single(String),
    /// Sequence of dynamic scalars stringified like Go's `utils.ToStringSlice`.
    List(Vec<DynValue>),
    /// Reject only when the policy is parsed, after the preceding resolvers.
    #[serde(skip)]
    Invalid,
}

/// Complete 65-key mihomo `RawConfig` (`config/config.go:404-472`).
///
/// Unknown fields are intentionally accepted so YAML anchor holders (`p: &p`) work.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawConfig {
    #[serde(deserialize_with = "yaml_input::integer")]
    pub port: isize,
    #[serde(deserialize_with = "yaml_input::integer")]
    pub socks_port: isize,
    #[serde(deserialize_with = "yaml_input::integer")]
    pub redir_port: isize,
    #[serde(deserialize_with = "yaml_input::integer")]
    pub tproxy_port: isize,
    #[serde(deserialize_with = "yaml_input::integer")]
    pub mixed_port: isize,
    pub ss_config: String,
    pub vmess_config: String,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub inbound_tfo: bool,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub inbound_mptcp: bool,
    #[serde(deserialize_with = "null_default")]
    pub authentication: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub skip_auth_prefixes: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub lan_allowed_ips: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub lan_disallowed_ips: Vec<String>,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub allow_lan: bool,
    pub bind_address: String,
    #[serde(deserialize_with = "null_default")]
    pub mode: TunnelMode,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub unified_delay: bool,
    #[serde(deserialize_with = "null_default")]
    pub log_level: LogLevel,
    #[serde(deserialize_with = "yaml_input::bool_or::<true, _>")]
    pub ipv6: bool,
    pub external_controller: String,
    pub connection_notes: bool,
    pub external_controller_routing_mark: i32,
    pub external_controller_pipe: String,
    pub external_controller_unix: String,
    pub external_controller_tls: String,
    #[serde(deserialize_with = "null_default")]
    pub external_controller_cors: RawCors,
    pub external_ui: String,
    pub external_ui_url: String,
    pub external_ui_name: String,
    pub external_doh_server: String,
    pub secret: String,
    pub interface_name: String,
    pub routing_mark: i32,
    #[serde(deserialize_with = "null_default")]
    pub tunnels: Vec<RawTunnel>,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub geo_auto_update: bool,
    pub geo_update_interval: i32,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub geodata_mode: bool,
    pub geodata_loader: String,
    pub geosite_matcher: String,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub tcp_concurrent: bool,
    pub logbook: crate::cache::logbook::Settings,
    #[serde(deserialize_with = "null_default")]
    pub find_process_mode: FindProcessMode,
    pub global_client_fingerprint: String,
    pub global_ua: String,
    #[serde(deserialize_with = "yaml_input::bool_or::<true, _>")]
    pub etag_support: bool,
    pub keep_alive_idle: i32,
    pub keep_alive_interval: i32,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub disable_keep_alive: bool,
    #[serde(deserialize_with = "null_default")]
    pub proxy_providers: IndexMap<String, IndexMap<String, DynValue>>,
    #[serde(deserialize_with = "null_default")]
    pub rule_providers: IndexMap<String, IndexMap<String, DynValue>>,
    #[serde(deserialize_with = "null_default")]
    pub proxies: Vec<IndexMap<String, DynValue>>,
    #[serde(deserialize_with = "null_default")]
    pub proxy_groups: Vec<IndexMap<String, DynValue>>,
    #[serde(deserialize_with = "null_default")]
    pub rules: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub sub_rules: IndexMap<String, Vec<String>>,
    #[serde(deserialize_with = "null_default")]
    pub listeners: Vec<IndexMap<String, DynValue>>,
    #[serde(deserialize_with = "null_default")]
    pub hosts: IndexMap<String, DynValue>,
    #[serde(deserialize_with = "null_default")]
    pub dns: RawDns,
    #[serde(deserialize_with = "null_default")]
    pub ntp: RawNtp,
    #[serde(deserialize_with = "null_default")]
    pub tun: RawTun,
    #[serde(deserialize_with = "null_default")]
    pub tuic_server: RawTuicServer,
    #[serde(deserialize_with = "null_default")]
    pub iptables: RawIpTables,
    #[serde(deserialize_with = "null_default")]
    pub experimental: RawExperimental,
    pub memory_watchdog: crate::pressure::Settings,
    #[serde(deserialize_with = "null_default")]
    pub profile: RawProfile,
    pub traffic_ledger: crate::cache::ledger::Settings,
    #[serde(deserialize_with = "null_default")]
    pub geox_url: RawGeoXUrl,
    #[serde(deserialize_with = "null_default")]
    pub sniffer: RawSniffer,
    #[serde(deserialize_with = "null_default")]
    pub tls: RawTls,
    #[serde(deserialize_with = "null_default")]
    pub mitm: RawMitm,
    #[serde(deserialize_with = "null_default")]
    pub http_engine: RawHttpEngine,
    #[serde(deserialize_with = "null_default")]
    pub rewrite: Vec<RawRewriteRule>,
    #[serde(deserialize_with = "null_default")]
    pub map_local: Vec<RawMapLocalRule>,
    #[serde(deserialize_with = "null_default")]
    pub capture: RawCapture,
    #[serde(deserialize_with = "null_default")]
    pub scripts: Vec<RawScriptRule>,
    #[serde(deserialize_with = "null_default")]
    pub modules: Vec<RawModule>,
    #[serde(deserialize_with = "null_default")]
    pub connection_trace: RawConnectionTrace,
    #[serde(deserialize_with = "null_default")]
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
            connection_notes: false,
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
            logbook: Default::default(),
            find_process_mode: FindProcessMode::Strict,
            global_client_fingerprint: String::new(),
            global_ua: format!("clash.meta/{}", mahoro_common::constant::VERSION),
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
            memory_watchdog: Default::default(),
            profile: RawProfile::default(),
            traffic_ledger: Default::default(),
            geox_url: RawGeoXUrl::default(),
            sniffer: RawSniffer::default(),
            tls: RawTls::default(),
            mitm: RawMitm::default(),
            http_engine: RawHttpEngine::default(),
            rewrite: Vec::new(),
            map_local: Vec::new(),
            capture: RawCapture::default(),
            scripts: Vec::new(),
            modules: Vec::new(),
            connection_trace: RawConnectionTrace::default(),
            clash_for_android: RawClashForAndroid::default(),
        }
    }
}

/// Top-level opt-in `connection-trace:` YAML configuration block (off by default, ADR-002).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawConnectionTrace {
    pub enable: bool,
    pub max_events_per_flow: usize,
    pub max_bytes_per_flow: usize,
    pub max_flows: usize,
    pub max_total_bytes: usize,
    pub retention_ttl_ms: u64,
    pub max_active_lifetime_ms: u64,
}

impl Default for RawConnectionTrace {
    fn default() -> Self {
        let defaults = mahoro_common::conn_trace::ConnectionTraceConfig::default();
        Self {
            enable: defaults.enable,
            max_events_per_flow: defaults.max_events_per_flow,
            max_bytes_per_flow: defaults.max_bytes_per_flow,
            max_flows: defaults.max_flows,
            max_total_bytes: defaults.max_total_bytes,
            retention_ttl_ms: defaults.retention_ttl.as_millis() as u64,
            max_active_lifetime_ms: defaults.max_active_lifetime.as_millis() as u64,
        }
    }
}

impl RawConnectionTrace {
    /// Converts and validates this YAML block into a runtime [`mahoro_common::conn_trace::ConnectionTraceConfig`].
    pub fn to_trace_config(
        &self,
    ) -> Result<mahoro_common::conn_trace::ConnectionTraceConfig, String> {
        let cfg = mahoro_common::conn_trace::ConnectionTraceConfig {
            enable: self.enable,
            max_events_per_flow: self.max_events_per_flow,
            max_bytes_per_flow: self.max_bytes_per_flow,
            max_flows: self.max_flows,
            max_total_bytes: self.max_total_bytes,
            retention_ttl: std::time::Duration::from_millis(self.retention_ttl_ms),
            max_active_lifetime: std::time::Duration::from_millis(self.max_active_lifetime_ms),
        };
        if cfg.enable {
            cfg.validate()?;
        }
        Ok(cfg)
    }
}

impl RawConfig {
    /// Normalize proxy options and check provider declarations for offline diagnostics.
    /// Report each failure in source order within its section, without loading any profiles.
    pub fn prepare_static_options(&mut self, mut invalid: impl FnMut(&'static str, usize, &str)) {
        for (index, proxy) in self.proxies.iter_mut().enumerate() {
            if let Err(error) = proxy_fields::prepare(proxy) {
                invalid("proxies", index, &error);
            }
        }
        for (index, options) in self.proxy_providers.values().enumerate() {
            if let Err(error) = provider_fields::proxy(&StructureDecoder::new_weak(options)) {
                invalid("proxy-providers", index, &error);
            }
        }
        for (index, options) in self.rule_providers.values().enumerate() {
            if let Err(error) = provider_fields::rule(&StructureDecoder::new_weak(options)) {
                invalid("rule-providers", index, &error);
            }
        }
    }

    /// Validates configured hosts without constructing proxy adapters or opening listeners.
    pub fn validate_hosts(&self, warn: impl FnMut(String)) -> Result<(), String> {
        if self.hosts.is_empty() {
            return Ok(());
        }
        crate::hosts_config::parse_hosts(self, warn).map(|_| ())
    }

    /// Outbound sockets bypass automatic TPROXY interception using the same mark as its OUTPUT rule.
    pub fn effective_routing_mark(&self) -> i32 {
        if cfg!(target_os = "linux")
            && self.iptables.enable
            && self.tproxy_port != 0
            && self.routing_mark == 0
        {
            2158
        } else {
            self.routing_mark
        }
    }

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
    #[serde(deserialize_with = "null_default")]
    pub network: Vec<String>,
    pub address: String,
    pub target: String,
    pub proxy: String,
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
    #[serde(deserialize_with = "null_default")]
    pub allow_origins: Vec<String>,
    #[serde(deserialize_with = "yaml_input::bool_or::<true, _>")]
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

pub use crate::dns_config::response::RawDnsResponseRule;

/// `dns:` section.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawDns {
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub enable: bool,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub prefer_h3: bool,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub ipv6: bool,
    pub ipv6_timeout: u32,
    #[serde(deserialize_with = "yaml_input::bool_or::<true, _>")]
    pub use_hosts: bool,
    #[serde(deserialize_with = "yaml_input::bool_or::<true, _>")]
    pub use_system_hosts: bool,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub respect_rules: bool,
    #[serde(deserialize_with = "null_default")]
    pub nameserver: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub fallback: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub fallback_filter: RawFallbackFilter,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub fallback_lazy_query: bool,
    #[serde(deserialize_with = "null_default")]
    pub listen: String,
    pub listen_routing_mark: i32,
    #[serde(deserialize_with = "yaml_input::enhanced_mode")]
    pub enhanced_mode: DnsMode,
    pub fake_ip_range: String,
    pub fake_ip_range6: String,
    #[serde(deserialize_with = "null_default")]
    pub fake_ip_filter: Vec<String>,
    #[serde(deserialize_with = "yaml_input::fake_ip_filter_mode")]
    pub fake_ip_filter_mode: String,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub fake_ip_disable_mapping: bool,
    #[serde(deserialize_with = "yaml_input::fake_ip_ttl")]
    pub fake_ip_ttl: u32,
    #[serde(deserialize_with = "null_default")]
    pub default_nameserver: Vec<String>,
    pub cache_algorithm: String,
    pub cache_max_size: usize,
    #[serde(deserialize_with = "deserialize_dns_policy")]
    pub nameserver_policy: IndexMap<String, StringOrVec>,
    /// Mahoro-only ordered response decisions for DNS clients.
    #[serde(deserialize_with = "crate::dns_config::response::deserialize")]
    pub response_rules: Vec<RawDnsResponseRule>,
    #[serde(deserialize_with = "null_default")]
    pub proxy_server_nameserver: Vec<String>,
    #[serde(deserialize_with = "deserialize_dns_policy")]
    pub proxy_server_nameserver_policy: IndexMap<String, StringOrVec>,
    #[serde(deserialize_with = "null_default")]
    pub direct_nameserver: Vec<String>,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub direct_nameserver_follow_policy: bool,
}

fn deserialize_dns_policy<'de, D>(
    deserializer: D,
) -> Result<IndexMap<String, StringOrVec>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(rename = "__yaml_literal_map")]
    struct LiteralMap(IndexMap<String, DynValue>);

    let Some(LiteralMap(entries)) = Option::deserialize(deserializer)? else {
        return Ok(IndexMap::new());
    };
    // A repeated key replaces its value in place. Defer type errors to
    // parseNameServerPolicy so earlier configuration errors take precedence.
    Ok(entries
        .into_iter()
        .map(|(key, value)| {
            let value = match value {
                DynValue::String(value) => StringOrVec::Single(value),
                DynValue::ByteString(bytes) => {
                    StringOrVec::Single(String::from_utf8_lossy(&bytes).into_owned())
                }
                DynValue::Seq(values) => StringOrVec::List(values),
                _ => StringOrVec::Invalid,
            };
            (key, value)
        })
        .collect())
}

impl RawDns {
    /// Validates the main and bootstrap nameservers and FakeIP prefix syntax.
    pub fn validate_nameservers(&self) -> Result<(), String> {
        crate::dns_config::primary_nameservers(self)?;
        crate::dns_config::bootstrap_nameservers(self)?;
        self.validate_fake_ip_prefixes()
    }

    pub(crate) fn validate_fake_ip_prefixes(&self) -> Result<(), String> {
        for (cidr, ipv6) in [(&self.fake_ip_range, false), (&self.fake_ip_range6, true)] {
            if cidr.is_empty() {
                continue;
            }
            let prefix = cidr
                .parse::<IpPrefix>()
                .map_err(|_| listen_address::invalid_prefix(cidr))?;
            if prefix.addr().is_ipv6() != ipv6 {
                return Err(if ipv6 {
                    "dns.fake-ip-range6 must be a IPv6 prefix"
                } else {
                    "dns.fake-ip-range must be a IPv4 prefix"
                }
                .to_owned());
            }
        }
        Ok(())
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
                "dns.msftncsi.com".to_owned(),
                "www.msftncsi.com".to_owned(),
                "www.msftconnecttest.com".to_owned(),
            ],
            fake_ip_filter_mode: "blacklist".to_owned(),
            fake_ip_disable_mapping: false,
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
            response_rules: Vec::new(),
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
    #[serde(deserialize_with = "yaml_input::bool_or::<true, _>")]
    pub geoip: bool,
    pub geoip_code: String,
    #[serde(deserialize_with = "null_default")]
    pub ipcidr: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub domain: Vec<String>,
    #[serde(deserialize_with = "null_default")]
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
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub enable: bool,
    pub server: String,
    pub port: i64,
    pub interval: i64,
    pub dialer_proxy: String,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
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

// yaml.v3 clears an explicit null collection, even when omitting the key
// would retain a prepopulated list such as dns.fake-ip-filter.
fn null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// `tuic-server:` section (`config.RawTuicServer` + `listener/config.TuicServer`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawTuicServer {
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub enable: bool,
    #[serde(deserialize_with = "null_default")]
    pub listen: String,
    #[serde(deserialize_with = "null_default")]
    pub token: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub users: std::collections::BTreeMap<String, String>,
    pub certificate: String,
    pub private_key: String,
    pub client_auth_type: String,
    pub client_auth_cert: String,
    pub ech_key: String,
    pub congestion_controller: String,
    pub max_idle_time: i32,
    pub authentication_timeout: i32,
    #[serde(deserialize_with = "null_default")]
    pub alpn: Vec<String>,
    pub max_udp_relay_packet_size: i32,
    pub cwnd: i32,
    pub bbr_profile: String,
}

impl Default for RawTuicServer {
    fn default() -> Self {
        Self {
            enable: false,
            listen: String::new(),
            token: Vec::new(),
            users: std::collections::BTreeMap::new(),
            certificate: String::new(),
            private_key: String::new(),
            client_auth_type: String::new(),
            client_auth_cert: String::new(),
            ech_key: String::new(),
            congestion_controller: String::new(),
            max_idle_time: 15_000,
            authentication_timeout: 1_000,
            alpn: vec!["h3".to_owned()],
            max_udp_relay_packet_size: 1_500,
            cwnd: 0,
            bbr_profile: String::new(),
        }
    }
}

impl RawTuicServer {
    /// Returns the normalized active configuration stored by `listener/tuic/server.go`.
    #[must_use]
    pub fn normalized_active(&self) -> Self {
        let mut active = self.clone();
        if active.max_idle_time == 0 {
            active.max_idle_time = 15_000;
        }
        if active.authentication_timeout == 0 {
            active.authentication_timeout = 1_000;
        }
        if active.cwnd == 0 {
            active.cwnd = 32;
        }
        let configured = usize::try_from(active.max_udp_relay_packet_size).unwrap_or_default();
        let (packet_size, _) = mahoro_transport::tuic::server::datagram_limits(configured);
        active.max_udp_relay_packet_size = packet_size as i32;
        active
    }

    /// Controller `GET /configs` JSON matching `listener/config.TuicServer`.
    #[must_use]
    pub fn controller_json(&self) -> serde_json::Value {
        let mut object = serde_json::Map::new();
        object.insert("enable".to_owned(), serde_json::json!(self.enable));
        object.insert("listen".to_owned(), serde_json::json!(self.listen));
        if !self.token.is_empty() {
            object.insert("token".to_owned(), serde_json::json!(self.token));
        }
        if !self.users.is_empty() {
            object.insert("users".to_owned(), serde_json::json!(self.users));
        }
        object.insert(
            "certificate".to_owned(),
            serde_json::json!(self.certificate),
        );
        object.insert(
            "private-key".to_owned(),
            serde_json::json!(self.private_key),
        );
        if !self.client_auth_type.is_empty() {
            object.insert(
                "client-auth-type".to_owned(),
                serde_json::json!(self.client_auth_type),
            );
        }
        if !self.client_auth_cert.is_empty() {
            object.insert(
                "client-auth-cert".to_owned(),
                serde_json::json!(self.client_auth_cert),
            );
        }
        object.insert("ech-key".to_owned(), serde_json::json!(self.ech_key));
        if !self.congestion_controller.is_empty() {
            object.insert(
                "congestion-controller".to_owned(),
                serde_json::json!(self.congestion_controller),
            );
        }
        if self.max_idle_time != 0 {
            object.insert(
                "max-idle-time".to_owned(),
                serde_json::json!(self.max_idle_time),
            );
        }
        if self.authentication_timeout != 0 {
            object.insert(
                "authentication-timeout".to_owned(),
                serde_json::json!(self.authentication_timeout),
            );
        }
        if !self.alpn.is_empty() {
            object.insert("alpn".to_owned(), serde_json::json!(self.alpn));
        }
        if self.max_udp_relay_packet_size != 0 {
            object.insert(
                "max-udp-relay-packet-size".to_owned(),
                serde_json::json!(self.max_udp_relay_packet_size),
            );
        }
        if self.cwnd != 0 {
            object.insert("cwnd".to_owned(), serde_json::json!(self.cwnd));
        }
        if !self.bbr_profile.is_empty() {
            object.insert(
                "bbr-profile".to_owned(),
                serde_json::json!(self.bbr_profile),
            );
        }
        object.insert(
            "mux-option".to_owned(),
            serde_json::json!({"brutal": {"enabled": false}}),
        );
        serde_json::Value::Object(object)
    }

    /// Inactive `GET /configs` JSON (`LC.TuicServer{Enable: false}`).
    #[must_use]
    pub fn disabled_controller_json() -> serde_json::Value {
        serde_json::json!({
            "enable": false,
            "listen": "",
            "certificate": "",
            "private-key": "",
            "ech-key": "",
            "mux-option": {"brutal": {"enabled": false}},
        })
    }
}

/// `iptables:` section.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawIpTables {
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub enable: bool,
    pub inbound_interface: String,
    #[serde(deserialize_with = "null_default")]
    pub bypass: Vec<String>,
    #[serde(deserialize_with = "yaml_input::bool_or::<true, _>")]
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
    #[serde(deserialize_with = "null_default")]
    pub fingerprints: Vec<String>,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub quic_go_disable_gso: bool,
    #[serde(deserialize_with = "yaml_input::bool_or::<true, _>")]
    pub quic_go_disable_ecn: bool,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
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
    #[serde(deserialize_with = "yaml_input::bool_or::<true, _>")]
    pub store_selected: bool,
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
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
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub enable: bool,
    #[serde(deserialize_with = "yaml_input::bool_or::<true, _>")]
    pub override_destination: bool,
    #[serde(deserialize_with = "null_default")]
    pub sniffing: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub force_domain: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub skip_src_address: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub skip_dst_address: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub skip_domain: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub port_whitelist: Vec<String>,
    #[serde(deserialize_with = "yaml_input::bool_or::<true, _>")]
    pub force_dns_mapping: bool,
    #[serde(deserialize_with = "yaml_input::bool_or::<true, _>")]
    pub parse_pure_ip: bool,
    #[serde(deserialize_with = "null_default")]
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
    #[serde(deserialize_with = "null_default")]
    pub ports: Vec<String>,
    #[serde(deserialize_with = "yaml_input::optional_bool")]
    pub override_destination: Option<bool>,
}

/// `tls:` section — preserves historical mihomo spelling `custom-certifactes` (ADR-002).
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawTls {
    pub certificate: String,
    pub private_key: String,
    pub client_auth_type: String,
    pub client_auth_cert: String,
    pub ech_key: String,
    #[serde(
        rename = "custom-certifactes",
        alias = "custom-certificates",
        deserialize_with = "null_default"
    )]
    pub custom_certificates: Vec<String>,
}

/// `clash-for-android:` client metadata block.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawClashForAndroid {
    #[serde(deserialize_with = "yaml_input::bool_or::<false, _>")]
    pub append_system_dns: bool,
}

/// 只解析入口配置，供宿主在不重建出站、规则和 DNS 的情况下重开监听器。
#[derive(Debug)]
pub struct ListenerConfig {
    pub tunnels: Vec<TunnelConfig>,
    pub named_tunnels: Vec<NamedTunnelConfig>,
    pub named_tun: Vec<NamedTunConfig>,
    pub named_transparent: Vec<NamedTransparentConfig>,
    pub named_proxy: Vec<NamedProxyConfig>,
}

/// Parsed and validated configuration artifact produced by [`parse_and_validate`].
#[derive(Debug)]
pub struct ValidatedConfig {
    /// Raw deserialized configuration with mihomo defaults applied.
    pub raw: RawConfig,
    /// Proxy groups validated before listener setup and rule compilation.
    pub proxy_groups: GroupPlan,
    /// Compiled top-level routing rules.
    pub rules: Vec<RuleRef>,
    /// Compiled named sub-rule chains.
    pub sub_rules: Arc<HashMap<String, Vec<RuleRef>>>,
    /// Parsed fixed-target port forwards.
    pub tunnels: Vec<TunnelConfig>,
    /// Named fixed-target listeners.
    pub named_tunnels: Vec<NamedTunnelConfig>,
    /// Named TUN interfaces.
    pub named_tun: Vec<NamedTunConfig>,
    /// Named REDIR and TPROXY listeners.
    pub named_transparent: Vec<NamedTransparentConfig>,
    /// Named HTTP, SOCKS and Mixed proxy listeners.
    pub named_proxy: Vec<NamedProxyConfig>,
    /// Validated MITM policy when `mitm.enable` is true.
    #[cfg(feature = "mitm")]
    pub mitm: Option<ValidatedMitm>,
    /// Validated plaintext HTTP Engine policy when `http-engine.enable` is true.
    #[cfg(feature = "mitm")]
    pub http_engine: Option<ValidatedHttpEngine>,
    /// Compiled `rewrite:` and `map-local:` interceptors when any rules are configured.
    #[cfg(feature = "mitm")]
    pub mitm_rules: Option<Arc<crate::mitm::MitmRules>>,
    /// Validated `capture:` policy when `capture.enable` is true.
    #[cfg(feature = "mitm")]
    pub capture: Option<ValidatedCapture>,
    /// Validated `scripts:` definitions when configured.
    #[cfg(feature = "mitm-script")]
    pub scripts: Vec<ValidatedScriptRule>,
    #[cfg(feature = "mitm-script")]
    pub modules: Vec<ValidatedModule>,
}

impl ValidatedConfig {
    pub(crate) fn all_rules(&self) -> impl Iterator<Item = &RuleRef> {
        self.rules.iter().chain(self.sub_rules.values().flatten())
    }
}

#[derive(Deserialize)]
#[serde(rename = "__yaml_skip_ignored_nodes")]
struct ConfigDocument(RawConfig);

/// Decrypts (if age-armored) and unmarshals `RawConfig` over `DefaultRawConfig`.
pub fn unmarshal_raw_config(buf: &[u8]) -> Result<RawConfig, ConfigError> {
    let decrypted =
        age::decrypt_bytes(buf, &[""]).map_err(|e| ConfigError::Decrypt(e.to_string()))?;
    if decrypted.iter().all(u8::is_ascii_whitespace) {
        return Ok(RawConfig::default());
    }
    let mut raw = if decrypted.len() >= 4096
        && let Some(raw) = yaml_input::with_large_rules(&decrypted)
    {
        raw
    } else {
        yaml::from_slice_with_diagnostic::<Option<ConfigDocument>>(
            &decrypted,
            yaml_input::diagnostic,
        )
        .map(|document| document.map(|ConfigDocument(raw)| raw).unwrap_or_default())
        .map_err(ConfigError::Yaml)?
    };
    raw.tun
        .canonicalize_route_prefixes()
        .map_err(ConfigError::ReferenceDiagnostic)?;
    Ok(raw)
}

/// Validates a single `proxies:` entry via the existing option decoder (used by `lint`).
pub(crate) fn validate_proxy_entry(proxy: &mut IndexMap<String, DynValue>) -> Result<(), String> {
    proxy_fields::prepare(proxy)
}

/// Validates `proxy-providers` and `rule-providers` option schemas (used by `lint`).
pub(crate) fn validate_provider_options(raw: &RawConfig) -> Result<(), ConfigError> {
    provider_fields::proxies(raw)?;
    provider_fields::rules(raw).map_err(ConfigError::ReferenceDiagnostic)?;
    Ok(())
}

/// Parses and validates a mihomo YAML configuration buffer (backing `mahoro -t`).
pub fn parse_and_validate(buf: &[u8]) -> Result<ValidatedConfig, ConfigError> {
    parse_with_home(buf, None, None, &mut |_| Ok(()))
}

/// Parses and validates a configuration using its actual home for owned paths.
pub fn parse_and_validate_at(buf: &[u8], home: &Path) -> Result<ValidatedConfig, ConfigError> {
    parse_with_home(buf, Some(home), None, &mut |_| Ok(()))
}

fn validate_proxies(
    raw: &mut RawConfig,
    home: Option<&Path>,
) -> Result<(HashSet<String>, GroupPlan), ConfigError> {
    // Collect known adapter names (built-in + declared proxies + declared proxy-groups).
    let mut adapters: HashSet<String> = BUILTIN_ADAPTERS.iter().map(|s| (*s).to_owned()).collect();
    for (index, proxy) in raw.proxies.iter_mut().enumerate() {
        proxy_fields::prepare(proxy)
            .map_err(|error| ConfigError::ReferenceDiagnostic(format!("proxy {index}: {error}")))?;
        if let Some(DynValue::String(name)) = proxy.get("name") {
            if let Some(DynValue::String(kind)) = proxy.get("type") {
                let diagnostic =
                    |error| ConfigError::ReferenceDiagnostic(format!("proxy {index}: {error}"));
                let decoder = StructureDecoder::new_proxy_or_inbound(proxy);
                if kind.eq_ignore_ascii_case("rematch") {
                    RematchTarget::from_config(name, &decoder).map_err(diagnostic)?;
                } else if kind.eq_ignore_ascii_case("http") {
                    HttpAdapter::validate_headers(&decoder).map_err(diagnostic)?;
                } else if kind.eq_ignore_ascii_case("easytier") {
                    validate_easytier(name, &decoder).map_err(diagnostic)?;
                } else if kind.eq_ignore_ascii_case("zerotier") && mahoro_outbound::ZEROTIER_ENABLED
                {
                    validate_zerotier(name, &decoder, home).map_err(|error| {
                        ConfigError::NativeProfile(format!("proxy {index}: {error}"))
                    })?;
                } else if kind.eq_ignore_ascii_case("ssh") && mahoro_outbound::SSH_ENABLED {
                    validate_ssh(&decoder, home).map_err(|error| {
                        ConfigError::NativeProfile(format!("proxy {index}: {error}"))
                    })?;
                } else if kind.eq_ignore_ascii_case("tailscale")
                    && mahoro_outbound::TAILSCALE_ENABLED
                {
                    let diagnostic =
                        |error| ConfigError::NativeProfile(format!("proxy {index}: {error}"));
                    validate_tailscale(proxy, home).map_err(diagnostic)?;
                } else if kind.eq_ignore_ascii_case("trusttunnel") {
                    validate_trusttunnel(&decoder).map_err(diagnostic)?;
                } else if kind.eq_ignore_ascii_case("naive") {
                    let server = decoder
                        .get_string_opt("server")
                        .map_err(|error| diagnostic(error.to_string()))?
                        .unwrap_or_default();
                    let port = decoder
                        .get_i64_opt("port")
                        .map_err(|error| diagnostic(error.to_string()))?
                        .unwrap_or_default();
                    validate_naive(&server, port, &decoder).map_err(diagnostic)?;
                } else if kind.eq_ignore_ascii_case("mieru") {
                    validate_mieru_with_quote(name, &decoder, quote_diagnostic)
                        .map_err(diagnostic)?;
                } else if kind.eq_ignore_ascii_case("openvpn") {
                    validate_openvpn(&decoder).map_err(|error| {
                        if error.ends_with(" is unavailable") {
                            ConfigError::Validation(format!("proxy {index}: {error}"))
                        } else {
                            diagnostic(error)
                        }
                    })?;
                } else if kind.eq_ignore_ascii_case("hysteria2")
                    && matches!(proxy.get("realm-opts"), Some(DynValue::Map(_)))
                {
                    // Realm's constructor checks transport conflicts and the control TLS settings.
                    // Certificate files are opened when dialing.
                    parse_proxy_at(proxy, std::path::Path::new(".")).map_err(diagnostic)?;
                } else if kind.eq_ignore_ascii_case("hysteria2")
                    && matches!(proxy.get("obfs"), Some(DynValue::String(value)) if value == "gecko")
                {
                    let packet_size = |key| {
                        decoder
                            .get_i64_opt(key)
                            .map(Option::unwrap_or_default)
                            .map_err(|error| diagnostic(error.to_string()))
                    };
                    GeckoPacketSize::new(
                        packet_size("obfs-min-packet-size")?,
                        packet_size("obfs-max-packet-size")?,
                    )
                    .map_err(diagnostic)?;
                } else if kind.eq_ignore_ascii_case("vless") {
                    if let Ok(Some(flow)) = decoder.get_string_opt("flow")
                        && flow.len() >= 16
                    {
                        let truncated = String::from_utf8_lossy(&flow.as_bytes()[..16]);
                        if truncated != mahoro_transport::vless::FLOW_VISION {
                            return Err(diagnostic(format!(
                                "unsupported xtls flow type: {truncated}"
                            )));
                        }
                    }
                    if let Ok(Some(encryption)) = decoder.get_string_opt("encryption") {
                        mahoro_transport::vless::encryption::ClientInstance::parse(&encryption)
                            .map_err(diagnostic)?;
                    }
                    // Validate XHTTP options here. Disabled features are reported at startup.
                    if matches!(proxy.get("network"), Some(DynValue::String(network)) if network == "xhttp")
                        && let Err(error) = parse_proxy_at(proxy, std::path::Path::new("."))
                        && !error.ends_with(" is unavailable")
                    {
                        return Err(diagnostic(error));
                    }
                }
            }
            if !adapters.insert(name.clone()) {
                return Err(ConfigError::ReferenceDiagnostic(format!(
                    "proxy {name} is the duplicate name"
                )));
            }
        }
    }
    let groups = GroupPlan::parse(
        &raw.proxy_groups,
        adapters.iter().map(String::as_str),
        raw.proxy_providers.keys().map(String::as_str),
    )
    .map_err(ConfigError::ReferenceDiagnostic)?;
    provider_fields::proxies(raw)?;
    adapters.extend(groups.names().map(str::to_owned));

    // The default group is synthesized after the user-supplied proxies and
    // groups. It is available as a target even without a GLOBAL declaration.
    adapters.insert("GLOBAL".to_owned());
    Ok((adapters, groups))
}

impl RawConfig {
    pub fn parse_listeners(&self) -> Result<ListenerConfig, ConfigError> {
        let tunnels = self
            .tunnels
            .iter()
            .map(RawTunnel::parse)
            .collect::<Result<Vec<_>, _>>()?;
        let mut named_tunnels = Vec::new();
        let mut named_tun = Vec::new();
        let mut named_transparent = Vec::new();
        let mut named_proxy = Vec::new();
        let mut listener_names = HashSet::new();
        for (index, map) in self.listeners.iter().enumerate() {
            let name = match map.get("type") {
                Some(DynValue::String(kind)) if kind == "tunnel" => {
                    named_tunnels.push(NamedTunnelConfig::parse(index, map)?);
                    &named_tunnels.last().expect("appended named tunnel").name
                }
                Some(DynValue::String(kind)) if kind == "tun" => {
                    named_tun.push(NamedTunConfig::parse(index, map)?);
                    &named_tun.last().expect("appended named TUN").listener.name
                }
                Some(DynValue::String(kind)) if matches!(kind.as_str(), "redir" | "tproxy") => {
                    named_transparent.push(NamedTransparentConfig::parse(index, map, kind)?);
                    &named_transparent
                        .last()
                        .expect("appended named transparent listener")
                        .listener
                        .name
                }
                Some(DynValue::String(kind))
                    if matches!(
                        kind.as_str(),
                        "http"
                            | "socks"
                            | "mixed"
                            | "trojan"
                            | "anytls"
                            | "shadowsocks"
                            | "snell"
                            | "mieru"
                            | "sudoku"
                            | "shadowquic"
                            | "hysteria2"
                            | "hysteria2-realm"
                            | "tuic"
                            | "trusttunnel"
                            | "naive"
                            | "vless"
                            | "vmess"
                    ) =>
                {
                    named_proxy.push(NamedProxyConfig::parse(index, map, kind)?);
                    &named_proxy
                        .last()
                        .expect("appended named proxy listener")
                        .listener
                        .name
                }
                Some(DynValue::String(kind)) => {
                    return Err(ConfigError::ReferenceDiagnostic(format!(
                        "listener {index}: unsupport proxy type: {kind}"
                    )));
                }
                _ => {
                    return Err(ConfigError::ReferenceDiagnostic(format!(
                        "listener {index}: missing type"
                    )));
                }
            };
            if !listener_names.insert(name.clone()) {
                return Err(ConfigError::ReferenceDiagnostic(format!(
                    "listener {name} is the duplicate name"
                )));
            }
        }
        Ok(ListenerConfig {
            tunnels,
            named_tunnels,
            named_tun,
            named_transparent,
            named_proxy,
        })
    }
}

pub(crate) enum ParseStage<'a> {
    Start,
    Proxies(&'a RawConfig, &'a GroupPlan),
    Rules(&'a RawConfig),
}

pub(crate) fn parse_with_home(
    buf: &[u8],
    home: Option<&Path>,
    previous: Option<&CompiledRuleTable>,
    stage: &mut dyn FnMut(ParseStage<'_>) -> Result<(), ConfigError>,
) -> Result<ValidatedConfig, ConfigError> {
    let mut raw = unmarshal_raw_config(buf)?;
    stage(ParseStage::Start)?;
    raw.memory_watchdog.validate()?;
    raw.logbook.validate()?;
    raw.traffic_ledger.validate()?;
    let (adapters, proxy_groups) = validate_proxies(&mut raw, home)?;
    stage(ParseStage::Proxies(&raw, &proxy_groups))?;
    let ListenerConfig {
        tunnels,
        named_tunnels,
        named_tun,
        named_transparent,
        named_proxy,
    } = raw.parse_listeners()?;

    stage(ParseStage::Rules(&raw))?;
    provider_fields::rules(&raw).map_err(ConfigError::ReferenceDiagnostic)?;

    if !raw.ipv6 || !system_has_ipv6() {
        raw.dns.fake_ip_range6.clear();
        raw.tun.inet6_address.clear();
    }

    fn missing_provider<'a>(rule: &'a RuleRef, raw: &RawConfig) -> Option<&'a str> {
        match rule.rule_type() {
            RuleType::RuleSet => {
                let name = rule.payload();
                (!raw.rule_providers.contains_key(name)).then_some(name)
            }
            RuleType::And | RuleType::Or | RuleType::Not | RuleType::SubRules => rule
                .children()
                .iter()
                .find_map(|child| missing_provider(child, raw)),
            _ => None,
        }
    }

    let compile = |lines: &[String], location: &str, chains: Option<&SubRulesMap>| {
        let mut rules = Vec::with_capacity(lines.len());
        let mut last_adapter = "";
        for (index, line) in lines.iter().enumerate() {
            let diagnostic = |message: String| {
                ConfigError::ReferenceDiagnostic(format!(
                    "{location}[{index}] [{line}] error: {message}"
                ))
            };
            let fields = RuleFields::parse(line, true);
            let target = fields.target();
            if target.is_empty() {
                return Err(diagnostic("format invalid".into()));
            }
            // Mihomo checks the target before parsing the payload. A
            // SUB-RULE can reference a chain declared later in the file.
            if target != last_adapter {
                if adapters.contains(target) {
                    last_adapter = target;
                } else if fields.kind() != "SUB-RULE" {
                    return Err(diagnostic(format!("proxy [{target}] not found")));
                } else if !raw.sub_rules.contains_key(target) {
                    return Err(diagnostic(format!("sub-rule [{target}] not found")));
                }
            }
            // Only the top-level list has a previous table. Target validation
            // above still runs against the candidate's adapters.
            let existing = chains
                .and(previous)
                .and_then(|table| table.rules().get(index))
                .map(|rule| rule.unwrap_inner());
            let rule = fields
                .compile_reusing(chains, existing)
                .map_err(|e| diagnostic(e.to_string()))?;
            if let Some(name) = missing_provider(&rule, &raw) {
                return Err(diagnostic(format!("rule set [{name}] not found")));
            }
            rules.push(rule);
        }
        Ok(rules)
    };
    let mut sub_map = HashMap::with_capacity(raw.sub_rules.len());
    for (name, lines) in &raw.sub_rules {
        if name.is_empty() {
            return Err(ConfigError::ReferenceDiagnostic(
                "sub-rule name is empty".to_owned(),
            ));
        }
        let chain = compile(lines, &format!("sub-rules[{name}]"), None)?;
        sub_map.insert(name.clone(), chain);
    }
    validate_sub_rule_references(&sub_map)?;
    let sub_rules = Arc::new(sub_map);
    let rules = compile(&raw.rules, "rules", Some(&sub_rules))?;

    for tunnel in &tunnels {
        if !tunnel.proxy.is_empty() && !adapters.contains(&tunnel.proxy) {
            return Err(ConfigError::ReferenceDiagnostic(format!(
                "tunnel proxy {} not found",
                tunnel.proxy
            )));
        }
    }

    #[cfg(feature = "mitm")]
    let (mitm, http_engine, mitm_rules, capture) = {
        let mitm = mitm::validate_mitm(&raw.mitm, home)?;
        let http_engine = mitm::validate_http_engine(&raw.http_engine)?;
        mitm::validate_request_rules(&raw, |name| adapters.contains(name))?;
        let default_max_body = http_engine
            .as_ref()
            .map_or(DEFAULT_HTTP_ENGINE_MAX_BODY_SIZE, |he| he.max_body_size);
        let mitm_rules =
            mitm::compile_mitm_rules(&raw.rewrite, &raw.map_local, default_max_body, home)?;
        let capture = mitm::validate_capture(&raw.capture)?;
        (mitm, http_engine, mitm_rules, capture)
    };
    #[cfg(not(feature = "mitm"))]
    mitm::validate_mitm_without_feature(
        &raw.mitm,
        &raw.http_engine,
        &raw.rewrite,
        &raw.map_local,
        &raw.capture,
    )?;

    #[cfg(feature = "mitm-script")]
    let scripts = mitm::validate_scripts(&raw.scripts, home)?;
    #[cfg(feature = "mitm-script")]
    let modules = mitm::validate_modules(&raw.modules, home)?;
    #[cfg(not(feature = "mitm-script"))]
    mitm::validate_scripts_without_feature(&raw.scripts, &raw.modules)?;

    if raw.connection_trace.enable {
        raw.connection_trace
            .to_trace_config()
            .map_err(ConfigError::from)?;
    }

    Ok(ValidatedConfig {
        raw,
        proxy_groups,
        rules,
        sub_rules,
        tunnels,
        named_tunnels,
        named_tun,
        named_transparent,
        named_proxy,
        #[cfg(feature = "mitm")]
        mitm,
        #[cfg(feature = "mitm")]
        http_engine,
        #[cfg(feature = "mitm")]
        mitm_rules,
        #[cfg(feature = "mitm")]
        capture,
        #[cfg(feature = "mitm-script")]
        scripts,
        #[cfg(feature = "mitm-script")]
        modules,
    })
}

fn system_has_ipv6() -> bool {
    std::env::var("SKIP_SYSTEM_IPV6_CHECK")
        .is_ok_and(|value| matches!(value.as_str(), "1" | "t" | "T" | "true" | "TRUE" | "True"))
        // mihomo permits IPv6 when interface enumeration fails, including on Android.
        || has_global_ipv6_address().unwrap_or(true)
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
            if rule.rule_type() != RuleType::SubRules {
                continue;
            }
            let target = rule.adapter();
            if !chains.contains_key(target) {
                return Err(ConfigError::ReferenceDiagnostic(format!(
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
    fn validate_rule_targets_before_payloads_in_both_scopes() {
        for (line, message) in [
            ("MATCH", "format invalid"),
            ("UNKNOWN,broken,Missing", "proxy [Missing] not found"),
            ("UNKNOWN,broken,DIRECT", "unsupported rule type: UNKNOWN"),
            ("RULE-SET,Absent,GLOBAL", "rule set [Absent] not found"),
            (
                "OR,((RULE-SET,First),(NOT,((RULE-SET,Second)))),GLOBAL",
                "rule set [First] not found",
            ),
            (
                "AND,((RULE-SET,Absent),(NETWORK,icmp)),GLOBAL",
                "unsupported network type, only TCP/UDP",
            ),
            ("IN-USER,alice//bob,DIRECT", "in user couldn't be empty"),
            (
                "NETWORK,icmp,REJECT",
                "unsupported network type, only TCP/UDP",
            ),
        ] {
            for (yaml, location) in [
                ("rules", "rules"),
                ("sub-rules:\n  local", "sub-rules[local]"),
            ] {
                let data = format!("{yaml}: ['MATCH,REJECT', '{line}']");
                let Err(err) = parse_and_validate(data.as_bytes()) else {
                    panic!("{data}")
                };
                assert_eq!(
                    err.to_string(),
                    format!("{location}[1] [{line}] error: {message}")
                );
            }
        }
        parse_and_validate(b"rules: ['MATCH,GLOBAL']").unwrap();
    }

    #[test]
    fn listener_ports_decode_as_signed_integers_before_binding() {
        let raw = super::unmarshal_raw_config(
            b"port: -1\nsocks-port: 65536\nredir-port: 124.75\ntproxy-port: null\nmixed-port: 0xA0\n",
        ).expect("signed listener ports");
        assert_eq!(
            (
                raw.port,
                raw.socks_port,
                raw.redir_port,
                raw.tproxy_port,
                raw.mixed_port
            ),
            (-1, 65536, 124, 0, 160)
        );
        for value in ["true", "'8080'", "[]", "{}", "0xffffffffffffffff"] {
            let yaml = format!("port: {value}");
            assert!(
                super::unmarshal_raw_config(yaml.as_bytes()).is_err(),
                "{yaml}"
            );
        }
    }

    #[test]
    fn parses_minimal_and_anchor_merge_configs() {
        let yaml = br#"
p: &base
  type: ss
  server: 1.2.3.4
  port: 8388
  cipher: aes-128-gcm
  password: fixture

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

    #[test]
    fn rejects_unrecognized_listener_types_during_config_validation() {
        let yaml = br#"
listeners:
  - {name: known, type: http, listen: 127.0.0.1, port: 8899}
  - {name: typo, type: misspelled-listener}
"#;
        let error = parse_and_validate(yaml).expect_err("unknown listener type");
        assert_eq!(
            error.to_string(),
            "listener 1: unsupport proxy type: misspelled-listener"
        );
        assert!(parse_and_validate(b"listeners: [{name: named-tun, type: tun}]").is_ok());
    }
}
