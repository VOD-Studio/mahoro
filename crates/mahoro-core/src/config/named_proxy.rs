mod kcptun;
pub(super) mod transport_options;

pub use kcptun::{KcptunServerOptions, NamedKcptun};

use indexmap::IndexMap;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_common::trojan_ss::TrojanSsOptions;
use mahoro_transport::shadowsocks::SsCipherKind;
use mahoro_transport::shadowsocks::embedded::EmbeddedCipher;
use mahoro_transport::simple_obfs::SimpleObfsMode;
use mahoro_transport::sing_mux::MuxOptions;
use mahoro_transport::snell::{SnellVersion, V6Mode, validate_v6_psk};
use mahoro_transport::tlsmirror::{CarrierOptions, EnrollmentOptions};
use mahoro_transport::vless::map_uuid;
use mahoro_transport::{mekya, mkcp};

use super::named_tunnel::{
    NamedListenerConfig, collect_error, decode_flag, decode_int, decode_string_list, decode_text,
    decode_udp, go_kind,
};
use super::{
    ConfigError, NamedHysteria2, NamedMieru, NamedShadowQuic, NamedSudoku, NamedTuic, RawTls,
};

/// Proxy listener declared under `listeners:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedProxyConfig {
    pub listener: NamedListenerConfig,
    pub protocol: NamedProxyProtocol,
    /// HTTP, SOCKS and Mixed inherit global authentication and IP policies when absent.
    pub users: Option<Vec<(String, String)>>,
    pub tls: RawTls,
    pub padding_scheme: String,
    /// A named gRPC service or an explicit path for the listener transport.
    pub grpc_service_name: String,
    /// The route for WebSocket and HTTPUpgrade.
    pub websocket_path: String,
    /// The XHTTP handler of a VLESS listener (`xhttp-config`).
    pub xhttp: Option<mahoro_transport::xhttp::Config>,
    pub trojan_ss: Option<TrojanSsOptions>,
    pub vless_users: Vec<NamedVlessUser>,
    pub vless_decryption: String,
    pub vmess_users: Vec<NamedVmessUser>,
    pub mkcp: Option<mkcp::Config>,
    pub mekya: Option<mekya::ServerOptions>,
    pub mux: MuxOptions,
    pub shadow_tls: Option<ShadowTls>,
    pub jls: Option<JlsListener>,
    pub restls: Option<RestlsListener>,
    pub reality: Option<RealityListener>,
    pub tlsmirror: Option<TlsMirrorListener>,
    pub shadowsocks: Option<NamedShadowsocks>,
    pub snell: Option<NamedSnell>,
    pub mieru: Option<NamedMieru>,
    pub sudoku: Option<NamedSudoku>,
    pub shadowquic: Option<NamedShadowQuic>,
    pub hysteria2: Option<NamedHysteria2>,
    pub tuic: Option<NamedTuic>,
    pub trusttunnel: Option<NamedTrustTunnel>,
    pub naive: Option<NamedNaive>,
    pub realm: Option<super::NamedRealm>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedNaive {
    pub network: Vec<String>,
    pub congestion_controller: String,
    pub cwnd: i64,
    pub bbr_profile: String,
}

impl NamedNaive {
    pub fn validate_transports(&self) -> Result<(bool, bool), String> {
        if self.network.is_empty() {
            return Ok((true, false));
        }
        let mut tcp = false;
        let mut udp = false;
        for network in &self.network {
            match network.to_ascii_lowercase().as_str() {
                "tcp" => tcp = true,
                "udp" => udp = true,
                _ => return Err(format!("naive: unsupported network {network:?}")),
            }
        }
        Ok((tcp, udp))
    }

    #[must_use]
    pub fn transports(&self) -> (bool, bool) {
        self.validate_transports().unwrap_or((false, false))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedTrustTunnel {
    pub network: Vec<String>,
    pub congestion_controller: String,
    pub cwnd: i64,
    pub bbr_profile: String,
}

impl NamedTrustTunnel {
    pub fn transports(&self) -> (bool, bool) {
        let mut tcp = self.network.is_empty();
        let mut udp = false;
        for network in &self.network {
            let network = network.to_ascii_lowercase();
            tcp |= network.starts_with("tcp");
            udp |= network.starts_with("udp");
        }
        (tcp, udp)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedVlessUser {
    pub uuid: [u8; 16],
    pub username: String,
    pub flow: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedVmessUser {
    pub uuid: [u8; 16],
    pub username: String,
    pub alter_id: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsMirrorListener {
    pub carrier: CarrierOptions,
    pub destination: String,
    pub proxy: String,
    pub connection_enrolment: Option<EnrollmentOptions>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RestlsListener {
    pub destination: String,
    pub proxy: String,
    pub password: String,
    pub script: String,
    pub min_record_len: i64,
    pub rate_limit: u64,
}

impl std::fmt::Debug for RestlsListener {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RestlsListener")
            .field("destination", &self.destination)
            .field("proxy", &self.proxy)
            .field("script", &self.script)
            .field("min_record_len", &self.min_record_len)
            .field("rate_limit", &self.rate_limit)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct JlsListener {
    pub destination: String,
    pub proxy: String,
    pub sni: String,
    pub users: Vec<(String, String)>,
    pub alpn: Vec<String>,
    pub rate_limit: u64,
}

impl std::fmt::Debug for JlsListener {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("JlsListener")
            .field("destination", &self.destination)
            .field("proxy", &self.proxy)
            .field("sni", &self.sni)
            .field("alpn", &self.alpn)
            .field("rate_limit", &self.rate_limit)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RealityFallbackLimit {
    pub after_bytes: u64,
    pub bytes_per_sec: u64,
    pub burst_bytes_per_sec: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RealityListener {
    pub destination: String,
    pub private_key: String,
    pub short_ids: Vec<String>,
    pub server_names: Vec<String>,
    pub max_time_difference: i64,
    pub proxy: String,
    pub limit_fallback_upload: RealityFallbackLimit,
    pub limit_fallback_download: RealityFallbackLimit,
}

impl std::fmt::Debug for RealityListener {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RealityListener")
            .field("destination", &self.destination)
            .field("short_id_count", &self.short_ids.len())
            .field("server_names", &self.server_names)
            .field("max_time_difference", &self.max_time_difference)
            .field("proxy", &self.proxy)
            .field("limit_fallback_upload", &self.limit_fallback_upload)
            .field("limit_fallback_download", &self.limit_fallback_download)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct NamedSnell {
    pub psk: Vec<u8>,
    pub udp: bool,
    version: i64,
    mode: String,
    obfs_mode: String,
}

impl std::fmt::Debug for NamedSnell {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NamedSnell")
            .field("version", &self.version)
            .field("mode", &self.mode)
            .field("udp", &self.udp)
            .field("obfs_mode", &self.obfs_mode)
            .finish_non_exhaustive()
    }
}

impl NamedSnell {
    pub fn listener_transport(&self) -> Result<(SnellVersion, Option<SimpleObfsMode>), String> {
        if self.version != 6 && !self.mode.is_empty() {
            return Err("snell inbound mode is only supported on version 6".to_owned());
        }
        if self.psk.is_empty() {
            return Err("snell inbound requires psk".to_owned());
        }
        let obfs = if self.obfs_mode.is_empty() {
            None
        } else {
            Some(
                SimpleObfsMode::parse(&self.obfs_mode)
                    .ok_or_else(|| format!("snell inbound obfs mode error: {}", self.obfs_mode))?,
            )
        };
        let version = match self.version {
            1 => SnellVersion::V1,
            2 => SnellVersion::V2,
            3 => SnellVersion::V3,
            4 | 5 => SnellVersion::V4,
            6 => {
                validate_v6_psk(&self.psk).map_err(|error| format!("snell inbound {error}"))?;
                if obfs.is_some() {
                    return Err(format!(
                        "snell inbound version 6 does not support obfs mode {}",
                        self.obfs_mode
                    ));
                }
                let mode =
                    V6Mode::parse(&self.mode).map_err(|error| format!("snell inbound {error}"))?;
                SnellVersion::V6(mode)
            }
            version => return Err(format!("snell inbound version {version} is not supported")),
        };
        Ok((version, obfs))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct NamedShadowsocks {
    pub method: String,
    pub cipher: Option<SsCipherKind>,
    pub embedded_aead: Option<SsCipherKind>,
    pub password: Vec<u8>,
    pub users: Vec<(String, String)>,
    pub simple_obfs: Option<String>,
    pub kcptun: Option<NamedKcptun>,
}

impl std::fmt::Debug for NamedShadowsocks {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NamedShadowsocks")
            .field("method", &self.method)
            .field("cipher", &self.cipher)
            .field("embedded_aead", &self.embedded_aead)
            .field("simple_obfs", &self.simple_obfs)
            .field("kcptun", &self.kcptun)
            .finish_non_exhaustive()
    }
}

impl NamedShadowsocks {
    pub(super) fn new(method: String, password: Vec<u8>, users: Vec<(String, String)>) -> Self {
        let cipher = match method.as_str() {
            "aes-128-gcm"
            | "aes-192-gcm"
            | "aes-256-gcm"
            | "aes-128-ccm"
            | "aes-192-ccm"
            | "aes-256-ccm"
            | "chacha8-ietf-poly1305"
            | "chacha20-ietf-poly1305"
            | "xchacha8-ietf-poly1305"
            | "xchacha20-ietf-poly1305"
            | "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-aes-128-ccm"
            | "2022-blake3-aes-256-ccm"
            | "2022-blake3-chacha8-poly1305"
            | "2022-blake3-chacha20-poly1305" => SsCipherKind::parse(&method).ok(),
            _ => None,
        };
        Self {
            embedded_aead: if cipher.is_none() {
                SsCipherKind::parse_embedded_aead(&method)
            } else {
                None
            },
            method,
            cipher,
            password,
            users,
            simple_obfs: None,
            kcptun: None,
        }
    }

    pub(super) fn is_supported(&self) -> bool {
        self.cipher.is_some()
            || self.embedded_aead.is_some()
            || self.method == "none"
            || EmbeddedCipher::supports(&self.method)
    }

    fn uses_embedded_listener(&self) -> bool {
        self.users.is_empty() && self.cipher.is_none() && self.method != "none"
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShadowTlsHandshake {
    pub destination: String,
    pub proxy: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowTlsV2 {
    pub password: String,
    pub handshake: ShadowTlsHandshake,
    pub by_server_name: IndexMap<String, ShadowTlsHandshake>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShadowTlsUser {
    pub name: String,
    pub password: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowTlsWildcard {
    Off,
    Authed,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowTlsV3 {
    pub users: Vec<ShadowTlsUser>,
    pub handshake: ShadowTlsHandshake,
    pub by_server_name: IndexMap<String, ShadowTlsHandshake>,
    pub strict: bool,
    pub wildcard: ShadowTlsWildcard,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShadowTls {
    V1(ShadowTlsHandshake),
    V2(ShadowTlsV2),
    V3(ShadowTlsV3),
    Unsupported(i64),
}

impl ShadowTls {
    pub fn validate(&self) -> Result<(), String> {
        let (handshake, by_server_name, requires_default) = match self {
            Self::Unsupported(version) => {
                return Err(format!("shadow-tls: unknown protocol version: {version}"));
            }
            Self::V1(handshake) => (handshake, None, true),
            Self::V2(options) => (&options.handshake, Some(&options.by_server_name), true),
            Self::V3(options) => {
                if options.users.is_empty() {
                    return Err("shadow-tls: at least one user is required".to_owned());
                }
                (
                    &options.handshake,
                    Some(&options.by_server_name),
                    options.wildcard == ShadowTlsWildcard::Off,
                )
            }
        };
        if requires_default && handshake.destination.is_empty() {
            return Err("shadow-tls: missing default handshake information".to_owned());
        }
        if let Some(by_server_name) = by_server_name {
            for (host, handshake) in by_server_name {
                if host.is_empty() || handshake.destination.is_empty() {
                    return Err(format!(
                        "shadow-tls: invalid handshake for server name {host:?}"
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedProxyProtocol {
    Http,
    Socks { udp: bool },
    Mixed { udp: bool },
    Trojan { allow_insecure: bool },
    AnyTls { allow_insecure: bool },
    Vless { allow_insecure: bool },
    Vmess,
    Shadowsocks { udp: bool },
    Snell,
    Mieru,
    Sudoku,
    ShadowQuic,
    Hysteria2,
    Tuic,
    TrustTunnel,
    Naive,
    Realm,
}

impl NamedProxyConfig {
    /// Returns true when the named VLESS listener configures a non-empty, non-`"none"` decryption string.
    #[must_use]
    pub fn has_vless_decryption(&self) -> bool {
        !matches!(self.vless_decryption.as_str(), "" | "none")
    }

    pub(super) fn parse(
        index: usize,
        mapping: &IndexMap<String, DynValue>,
        kind: &str,
    ) -> Result<Self, ConfigError> {
        let fields = StructureDecoder::new_proxy_or_inbound(mapping);
        let trojan = kind == "trojan";
        let is_anytls = kind == "anytls";
        let is_vless = kind == "vless";
        let is_vmess = kind == "vmess";
        let is_shadowsocks = kind == "shadowsocks";
        let is_snell = kind == "snell";
        let is_mieru = kind == "mieru";
        let is_sudoku = kind == "sudoku";
        let is_shadowquic = kind == "shadowquic";
        let is_hysteria2 = kind == "hysteria2";
        let is_tuic = kind == "tuic";
        let is_trusttunnel = kind == "trusttunnel";
        let is_naive = kind == "naive";
        let is_realm = kind == "hysteria2-realm";
        let mut errors = Vec::new();
        let mut reality = None;
        let user_fields: &[&str] = if trojan {
            &["password"]
        } else {
            &["password", "username"]
        };
        let mut users = if is_anytls || is_hysteria2 {
            decode_account_map(fields.get("users"), &mut errors)
        } else if is_shadowsocks
            || is_snell
            || is_mieru
            || is_sudoku
            || is_vless
            || is_vmess
            || is_realm
            || is_tuic
        {
            None
        } else {
            collect_error(&mut errors, decode_users(fields.get("users"), user_fields))
        };
        let mut grpc_service_name = String::new();
        let mut websocket_path = String::new();
        let mut xhttp = None;
        let mut trojan_ss = None;
        let mut vless_users = Vec::new();
        let mut vless_decryption = String::new();
        let mut vmess_users = Vec::new();
        let mut mkcp = None;
        let mut mekya = None;
        let mut mux = MuxOptions::default();
        let mut tls = RawTls::default();
        let mut security_errors = Vec::new();
        let (shadow_tls, restls, jls) =
            if trojan || is_vless || is_vmess || is_anytls || is_shadowsocks || is_snell {
                (
                    collect_error(
                        &mut security_errors,
                        transport_options::shadow_tls(fields.get("shadow-tls")),
                    ),
                    collect_error(
                        &mut security_errors,
                        transport_options::restls(fields.get("res-tls")),
                    ),
                    collect_error(
                        &mut security_errors,
                        transport_options::jls(fields.get("jls-config")),
                    ),
                )
            } else {
                (None, None, None)
            };
        let mut tlsmirror = None;
        let mut shadowsocks = None;
        let mut snell = None;
        let mut mieru = None;
        let mut sudoku = None;
        let mut shadowquic = None;
        let mut hysteria2 = None;
        let mut tuic = None;
        let mut trusttunnel = None;
        let mut naive = None;
        let mut realm = None;
        let mut padding_scheme = String::new();
        let protocol = if matches!(kind, "socks" | "mixed") {
            let udp = collect_error(&mut errors, decode_udp(&fields));
            if kind == "socks" {
                NamedProxyProtocol::Socks { udp }
            } else {
                NamedProxyProtocol::Mixed { udp }
            }
        } else if is_trusttunnel {
            tls = decode_tls(&fields, &mut errors);
            trusttunnel = Some(NamedTrustTunnel {
                network: collect_error(&mut errors, decode_string_list(&fields, "network"))
                    .unwrap_or_default(),
                congestion_controller: collect_error(
                    &mut errors,
                    decode_text(&fields, "congestion-controller", "congestion-controller"),
                ),
                cwnd: collect_error(&mut errors, decode_int(&fields, "cwnd")),
                bbr_profile: collect_error(
                    &mut errors,
                    decode_text(&fields, "bbr-profile", "bbr-profile"),
                ),
            });
            NamedProxyProtocol::TrustTunnel
        } else if is_naive {
            tls = decode_tls(&fields, &mut errors);
            naive = Some(NamedNaive {
                network: collect_error(&mut errors, decode_string_list(&fields, "network"))
                    .unwrap_or_default(),
                congestion_controller: collect_error(
                    &mut errors,
                    decode_text(&fields, "congestion-controller", "congestion-controller"),
                ),
                cwnd: collect_error(&mut errors, decode_int(&fields, "cwnd")),
                bbr_profile: collect_error(
                    &mut errors,
                    decode_text(&fields, "bbr-profile", "bbr-profile"),
                ),
            });
            NamedProxyProtocol::Naive
        } else if is_mieru {
            mieru = Some(NamedMieru::decode(&fields, &mut errors));
            NamedProxyProtocol::Mieru
        } else if is_sudoku {
            sudoku = Some(NamedSudoku::decode(&fields, &mut errors));
            mux = collect_error(
                &mut errors,
                transport_options::mux(fields.get("mux-option")),
            );
            NamedProxyProtocol::Sudoku
        } else if is_shadowquic {
            shadowquic = Some(NamedShadowQuic::decode(&fields, &mut errors));
            mux = collect_error(
                &mut errors,
                transport_options::mux(fields.get("mux-option")),
            );
            NamedProxyProtocol::ShadowQuic
        } else if is_hysteria2 {
            let (options, security, multiplex) = NamedHysteria2::decode(&fields, &mut errors);
            hysteria2 = Some(options);
            tls = security;
            mux = multiplex;
            NamedProxyProtocol::Hysteria2
        } else if is_tuic {
            let tokens = collect_error(&mut errors, decode_string_list(&fields, "token"));
            users = decode_account_map(fields.get("users"), &mut errors);
            tls = decode_tls(&fields, &mut errors);
            tuic = Some(NamedTuic::decode(
                &fields,
                tokens.unwrap_or_default(),
                &mut errors,
            ));
            mux = collect_error(
                &mut errors,
                transport_options::mux(fields.get("mux-option")),
            );
            NamedProxyProtocol::Tuic
        } else if is_realm {
            let (options, security) = super::NamedRealm::decode(&fields, &mut errors);
            realm = Some(options);
            tls = security;
            NamedProxyProtocol::Realm
        } else if trojan || is_vless || is_vmess {
            // Match the declaration order of the three proxy listener options,
            // including validation of nested options when the layer is disabled.
            if is_vless {
                let entries = collect_error(
                    &mut errors,
                    decode_user_fields(
                        fields.get("users"),
                        ["username", "uuid", "flow"],
                        &["uuid"],
                    ),
                );
                for [username, uuid, flow] in entries.unwrap_or_default() {
                    vless_users.push(NamedVlessUser {
                        uuid: *map_uuid(&uuid).as_bytes(),
                        username,
                        flow,
                    });
                }
                vless_decryption = collect_error(
                    &mut errors,
                    decode_text(&fields, "decryption", "decryption"),
                );
            } else if is_vmess {
                vmess_users = collect_error(&mut errors, decode_vmess_users(fields.get("users")));
            }
            websocket_path = collect_error(&mut errors, decode_text(&fields, "ws-path", "ws-path"));
            if is_vless {
                xhttp = collect_error(
                    &mut errors,
                    transport_options::xhttp(fields.get("xhttp-config")),
                );
            }
            grpc_service_name = collect_error(
                &mut errors,
                decode_text(&fields, "grpc-service-name", "grpc-service-name"),
            );
            tls = decode_tls(&fields, &mut errors);
            let allow_insecure = !is_vmess
                && collect_error(&mut errors, decode_flag(&fields, "allow-insecure", false));
            errors.extend(security_errors);
            reality = collect_error(
                &mut errors,
                transport_options::reality(fields.get("reality-config")),
            );
            if is_vmess {
                tlsmirror = collect_error(
                    &mut errors,
                    transport_options::tlsmirror(fields.get("tlsmirror-config")),
                );
                mekya = collect_error(
                    &mut errors,
                    transport_options::mekya(fields.get("mekya-config")),
                );
                mkcp = collect_error(
                    &mut errors,
                    transport_options::mkcp(fields.get("mkcp-config")),
                );
            }
            mux = collect_error(
                &mut errors,
                transport_options::mux(fields.get("mux-option")),
            );
            if trojan {
                trojan_ss = collect_error(
                    &mut errors,
                    transport_options::trojan_ss(fields.get("ss-option")),
                );
                NamedProxyProtocol::Trojan { allow_insecure }
            } else if is_vless {
                NamedProxyProtocol::Vless { allow_insecure }
            } else {
                NamedProxyProtocol::Vmess
            }
        } else if is_anytls {
            tls = decode_tls(&fields, &mut errors);
            errors.extend(security_errors);
            let allow_insecure =
                collect_error(&mut errors, decode_flag(&fields, "allow-insecure", false));
            padding_scheme = collect_error(
                &mut errors,
                decode_text(&fields, "padding-scheme", "padding-scheme"),
            );
            NamedProxyProtocol::AnyTls { allow_insecure }
        } else if is_shadowsocks {
            let password = collect_error(&mut errors, decode_text(&fields, "password", "password"));
            let users = collect_error(&mut errors, decode_shadowsocks_users(&fields));
            let method = collect_error(&mut errors, decode_text(&fields, "cipher", "cipher"));
            let udp = collect_error(&mut errors, decode_udp(&fields));
            mux = collect_error(
                &mut errors,
                transport_options::mux(fields.get("mux-option")),
            );
            let mut options = NamedShadowsocks::new(method, password.into_bytes(), users);
            errors.extend(security_errors);
            let kcptun = collect_error(&mut errors, NamedKcptun::decode(fields.get("kcp-tun")));
            options.simple_obfs = collect_error(
                &mut errors,
                transport_options::simple_obfs(fields.get("simple-obfs")),
            );
            // The embedded service is chosen before the pinned listener applies Kcptun.
            if !options.uses_embedded_listener() {
                options.kcptun = kcptun;
            }
            shadowsocks = Some(options);
            NamedProxyProtocol::Shadowsocks { udp }
        } else if is_snell {
            let psk = collect_error(&mut errors, decode_text(&fields, "psk", "psk")).into_bytes();
            let version = match collect_error(&mut errors, decode_int(&fields, "version")) {
                0 => 4,
                version => version,
            };
            let mode = collect_error(&mut errors, decode_text(&fields, "mode", "mode"));
            let udp = collect_error(&mut errors, decode_udp(&fields));
            let obfs_mode = collect_error(&mut errors, decode_snell_obfs(fields.get("obfs-opts")));
            snell = Some(NamedSnell {
                psk,
                udp,
                version,
                mode,
                obfs_mode,
            });
            errors.extend(security_errors);
            NamedProxyProtocol::Snell
        } else {
            NamedProxyProtocol::Http
        };
        if matches!(kind, "http" | "socks" | "mixed") {
            tls = decode_tls(&fields, &mut errors);
            reality = collect_error(
                &mut errors,
                transport_options::reality(fields.get("reality-config")),
            );
        }
        let required: &[&str] = if trojan || is_vless || is_vmess || is_naive {
            &["name", "users"]
        } else if is_shadowquic {
            &["jls-upstream", "name"]
        } else if is_hysteria2 || is_tuic || is_trusttunnel {
            &["certificate", "name", "private-key"]
        } else if is_realm {
            &["name", "token"]
        } else if is_shadowsocks {
            &["cipher", "name"]
        } else if is_snell {
            &["name", "psk"]
        } else if is_mieru {
            &["name", "transport", "users"]
        } else if is_sudoku {
            &["key", "name"]
        } else {
            &["name"]
        };
        let listener = NamedListenerConfig::decode(index, &fields, errors, required)?;
        if let Some(mieru) = &mieru {
            mieru.validate(index, &listener)?;
        }
        if is_naive && let Some(naive_users) = users.as_deref() {
            let mut seen = std::collections::HashSet::with_capacity(naive_users.len());
            for (username, _) in naive_users {
                if !seen.insert(username.as_str()) {
                    return Err(ConfigError::ReferenceDiagnostic(format!(
                        "listener {index}: naive: duplicate username {username:?}"
                    )));
                }
            }
        }
        if let Some(sudoku) = &sudoku
            && let Err(message) = sudoku.validate()
        {
            return Err(ConfigError::ReferenceDiagnostic(format!(
                "listener {index}: {message}"
            )));
        }
        if let Some(snell) = &snell
            && !(1..=6).contains(&snell.version)
        {
            return Err(ConfigError::ReferenceDiagnostic(format!(
                "listener {index}: snell inbound version {} is not supported",
                snell.version
            )));
        }
        if shadowsocks
            .as_ref()
            .is_some_and(|options| options.password.is_empty() && options.users.is_empty())
        {
            return Err(ConfigError::ReferenceDiagnostic(format!(
                "listener {index}: shadowsocks: missing password"
            )));
        }
        Ok(Self {
            listener,
            protocol,
            users,
            tls,
            padding_scheme,
            grpc_service_name,
            websocket_path,
            xhttp,
            trojan_ss,
            vless_users,
            vless_decryption,
            vmess_users,
            mkcp,
            mekya,
            mux,
            shadow_tls,
            jls,
            restls,
            reality,
            tlsmirror,
            shadowsocks,
            snell,
            mieru,
            sudoku,
            shadowquic,
            hysteria2,
            tuic,
            trusttunnel,
            naive,
            realm,
        })
    }
}

fn decode_snell_obfs(value: Option<&DynValue>) -> Result<String, String> {
    let Some(map) = transport_options::map(value, "obfs-opts")? else {
        return Ok(String::new());
    };
    let fields = StructureDecoder::new_proxy_or_inbound(map);
    let mut errors = Vec::new();
    let mode = collect_error(&mut errors, decode_text(&fields, "mode", "obfs-opts.Mode"));
    let _: String = collect_error(&mut errors, decode_text(&fields, "host", "obfs-opts.Host"));
    let unset: Vec<_> = ["Host", "Mode"]
        .into_iter()
        .filter(|key| fields.get(key).is_none())
        .collect();
    if !unset.is_empty() {
        errors.push(format!(
            "'obfs-opts' has unset fields: {}",
            unset.join(", ")
        ));
    }
    if errors.is_empty() {
        Ok(mode)
    } else {
        Err(errors.join(","))
    }
}

fn decode_shadowsocks_users(
    fields: &StructureDecoder<'_>,
) -> Result<Vec<(String, String)>, String> {
    let users = match fields.get("users") {
        None | Some(DynValue::Null) => return Ok(Vec::new()),
        Some(DynValue::Map(users)) => users,
        value => {
            let kind = if matches!(value, Some(DynValue::Seq(_))) {
                "slice"
            } else {
                go_kind(value)
            };
            return Err(format!("'users' expected a map, got '{kind}'"));
        }
    };
    let entries = StructureDecoder::new_weak(users);
    users
        .iter()
        .map(|(name, value)| {
            let path = format!("users[{name}]");
            if matches!(value, DynValue::Null) {
                return Err(format!("filed {path} invalid"));
            }
            Ok((name.clone(), decode_text(&entries, name, &path)?))
        })
        .collect()
}

pub(super) fn decode_tls(fields: &StructureDecoder<'_>, errors: &mut Vec<String>) -> RawTls {
    let mut text = |key| collect_error(errors, decode_text(fields, key, key));
    RawTls {
        certificate: text("certificate"),
        private_key: text("private-key"),
        client_auth_type: text("client-auth-type"),
        client_auth_cert: text("client-auth-cert"),
        ech_key: text("ech-key"),
        ..RawTls::default()
    }
}

fn decode_account_map(
    value: Option<&DynValue>,
    errors: &mut Vec<String>,
) -> Option<Vec<(String, String)>> {
    let users = collect_error(errors, transport_options::map(value, "users"))?;
    let fields = StructureDecoder::new_weak(users);
    let mut entries = Vec::with_capacity(users.len());
    for (user, value) in users {
        if matches!(value, DynValue::Null) {
            errors.push(format!("filed users[{user}] invalid"));
        } else {
            let password = collect_error(
                errors,
                decode_text(&fields, user, &format!("users[{user}]")),
            );
            entries.push((user.clone(), password));
        }
    }
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    Some(entries)
}

fn decode_users(
    value: Option<&DynValue>,
    required: &[&str],
) -> Result<Option<Vec<(String, String)>>, String> {
    decode_user_fields(value, ["username", "password"], required).map(|entries| {
        entries.map(|users| {
            users
                .into_iter()
                .map(|[name, password]| (name, password))
                .collect()
        })
    })
}

fn decode_user_fields<const N: usize>(
    value: Option<&DynValue>,
    keys: [&str; N],
    required: &[&str],
) -> Result<Option<Vec<[String; N]>>, String> {
    decode_user_entries(
        value,
        required,
        |fields, index, errors| {
            keys.map(|key| {
                collect_error(
                    errors,
                    decode_text(fields, key, &format!("users[{index}].{key}")),
                )
            })
        },
        || std::array::from_fn(|_| String::new()),
    )
}

fn decode_vmess_users(value: Option<&DynValue>) -> Result<Vec<NamedVmessUser>, String> {
    let users = decode_user_entries(
        value,
        &["uuid"],
        |fields, index, errors| {
            let username = collect_error(
                errors,
                decode_text(fields, "username", &format!("users[{index}].username")),
            );
            let uuid = collect_error(
                errors,
                decode_text(fields, "uuid", &format!("users[{index}].uuid")),
            );
            let count = collect_error(
                errors,
                decode_int(fields, "alterId").map_err(|error| {
                    error.replacen("'alterId'", &format!("'users[{index}].alterId'"), 1)
                }),
            );
            let alter_id = if count > 0 {
                collect_error(
                    errors,
                    usize::try_from(count)
                        .map_err(|_| format!("'users[{index}].alterId' is out of range")),
                )
            } else {
                0
            };
            NamedVmessUser {
                uuid: *map_uuid(&uuid).as_bytes(),
                username,
                alter_id,
            }
        },
        || NamedVmessUser {
            uuid: *map_uuid("").as_bytes(),
            username: String::new(),
            alter_id: 0,
        },
    )?;
    Ok(users.unwrap_or_default())
}

fn decode_user_entries<T>(
    value: Option<&DynValue>,
    required: &[&str],
    decode: impl Fn(&StructureDecoder<'_>, usize, &mut Vec<String>) -> T,
    empty: impl Fn() -> T,
) -> Result<Option<Vec<T>>, String> {
    let entries = match value {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Seq(entries)) => entries,
        _ => return Err("'users' is not a slice".to_owned()),
    };
    let mut users = Vec::with_capacity(entries.len());
    for (index, value) in entries.iter().enumerate() {
        let entry = match value {
            DynValue::Null => {
                users.push(empty());
                continue;
            }
            DynValue::Map(entry) => entry,
            value => {
                let kind = if matches!(value, DynValue::Seq(_)) {
                    "slice"
                } else {
                    go_kind(Some(value))
                };
                return Err(format!("'users[{index}]' expected a map, got '{kind}'"));
            }
        };
        let fields = StructureDecoder::new_proxy_or_inbound(entry);
        let mut errors = Vec::new();
        let values = decode(&fields, index, &mut errors);
        let unset: Vec<_> = required
            .iter()
            .copied()
            .filter(|key| fields.get(key).is_none())
            .collect();
        if !unset.is_empty() {
            errors.push(format!(
                "'users[{index}]' has unset fields: {}",
                unset.join(", ")
            ));
        }
        if !errors.is_empty() {
            return Err(
                super::diagnostic::format_without_arguments(&errors.join(",")).into_owned(),
            );
        }
        users.push(values);
    }
    Ok(Some(users))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_tls_diagnostics_precede_reality_and_trusttunnel_network_fields() {
        let entry: IndexMap<String, DynValue> = serde_json::from_str(
            r#"{"name":"test","users":false,"certificate":false,"private-key":"test","network":false,"reality-config":false}"#,
        ).unwrap();
        for (kind, suffix) in [
            ("http", "'reality-config' expected a map, got 'bool'"),
            ("socks", "'reality-config' expected a map, got 'bool'"),
            ("mixed", "'reality-config' expected a map, got 'bool'"),
            ("trusttunnel", "'network' is not a slice"),
            ("naive", "'network' is not a slice"),
        ] {
            let error = NamedProxyConfig::parse(0, &entry, kind).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "listener 0: 'users' is not a slice,'certificate' expected type 'string', got unconvertible type 'bool',{suffix}"
                )
            );
        }
    }

    #[test]
    fn malformed_security_layers_fail_before_binding_even_when_disabled() {
        for kind in ["trojan", "vless", "vmess", "anytls", "shadowsocks", "snell"] {
            for options in [
                r#"{"shadow-tls":{"enable":false,"handshake":{}}}"#,
                r#"{"res-tls":{"enable":1,"dest":"localhost:443"}}"#,
                r#"{"res-tls":{"enable":false}}"#,
                r#"{"jls-config":{"enable":true,"dest":"localhost:443","users":[{}]}}"#,
                r#"{"jls-config":{"enable":false,"dest":"localhost:443","users":[{}]}}"#,
            ] {
                let mut entry: IndexMap<String, DynValue> = serde_json::from_str(options).unwrap();
                entry.insert("name".into(), DynValue::String("test".into()));
                match kind {
                    "anytls" => (),
                    "shadowsocks" => {
                        entry.insert("cipher".into(), DynValue::String("aes-128-gcm".into()));
                        entry.insert("password".into(), DynValue::String("fixture".into()));
                    }
                    "snell" => {
                        entry.insert("psk".into(), DynValue::String("fixture".into()));
                    }
                    _ => {
                        entry.insert("users".into(), DynValue::Seq(Vec::new()));
                    }
                }
                let error = NamedProxyConfig::parse(0, &entry, kind).unwrap_err();
                assert!(error.to_string().contains("has unset fields:"), "{error}");
            }
        }
    }

    #[test]
    fn unknown_shadow_tls_versions_are_listener_errors() {
        for version in [0, 4] {
            let mut entry: IndexMap<String, DynValue> =
                serde_json::from_str(r#"{"name":"test","users":[],"shadow-tls":{"enable":true}}"#)
                    .unwrap();
            let DynValue::Map(layer) = entry.get_mut("shadow-tls").unwrap() else {
                unreachable!()
            };
            if version != 0 {
                layer.insert("version".into(), DynValue::Int(version));
            }
            let config = NamedProxyConfig::parse(0, &entry, "trojan").unwrap();
            assert_eq!(
                config.shadow_tls.unwrap().validate().unwrap_err(),
                format!("shadow-tls: unknown protocol version: {version}"),
            );
        }
    }

    #[test]
    fn naive_listener_validates_required_users_and_duplicate_usernames() {
        let missing: IndexMap<String, DynValue> = serde_json::from_str(r#"{"name":"n"}"#).unwrap();
        let err = NamedProxyConfig::parse(0, &missing, "naive").unwrap_err();
        assert!(err.to_string().contains("users"), "{err}");

        let dup: IndexMap<String, DynValue> = serde_json::from_str(
            r#"{"name":"n","users":[{"username":"alice","password":"a"},{"username":"alice","password":"b"}]}"#,
        )
        .unwrap();
        let err = NamedProxyConfig::parse(0, &dup, "naive").unwrap_err();
        assert_eq!(
            err.to_string(),
            "listener 0: naive: duplicate username \"alice\""
        );

        let valid: IndexMap<String, DynValue> = serde_json::from_str(
            r#"{"name":"n","users":[{"username":"alice","password":"secret"}],"network":["tcp","UDP"]}"#,
        )
        .unwrap();
        let parsed = NamedProxyConfig::parse(0, &valid, "naive").unwrap();
        assert_eq!(parsed.protocol, NamedProxyProtocol::Naive);
        assert_eq!(
            parsed.naive.as_ref().unwrap().validate_transports(),
            Ok((true, true))
        );
    }
}
