use indexmap::IndexMap;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_common::trojan_ss::TrojanSsOptions;
use mahoro_transport::shadowsocks::SsCipherKind;
use mahoro_transport::shadowsocks::embedded::EmbeddedCipher;
use mahoro_transport::simple_obfs::SimpleObfsMode;
use mahoro_transport::sing_mux::{BrutalRates, MuxOptions};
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
    named_hysteria2,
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
    pub realm: Option<super::NamedRealm>,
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
}

impl std::fmt::Debug for NamedShadowsocks {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NamedShadowsocks")
            .field("method", &self.method)
            .field("cipher", &self.cipher)
            .field("embedded_aead", &self.embedded_aead)
            .field("simple_obfs", &self.simple_obfs)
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
        }
    }

    pub(super) fn is_supported(&self) -> bool {
        self.cipher.is_some()
            || self.embedded_aead.is_some()
            || self.method == "none"
            || EmbeddedCipher::supports(&self.method)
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
}

impl ShadowTls {
    pub fn validate(&self) -> Result<(), String> {
        let (handshake, by_server_name, requires_default) = match self {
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
    Socks {
        udp: bool,
    },
    Mixed {
        udp: bool,
    },
    Trojan {
        allow_insecure: bool,
        extra_transport: bool,
    },
    AnyTls {
        allow_insecure: bool,
        extra_transport: bool,
    },
    Vless {
        allow_insecure: bool,
        extra_transport: bool,
    },
    Vmess {
        extra_transport: bool,
    },
    Shadowsocks {
        udp: bool,
        extra_transport: bool,
    },
    Snell {
        extra_transport: bool,
    },
    Mieru,
    Sudoku,
    ShadowQuic,
    Hysteria2,
    Tuic,
    TrustTunnel,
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
        let is_realm = kind == "hysteria2-realm";
        let supports_reality = matches!(
            kind,
            "http" | "socks" | "mixed" | "trojan" | "vless" | "vmess"
        );
        let mut errors = Vec::new();
        let reality = if supports_reality {
            collect_error(&mut errors, decode_reality(fields.get("reality-config")))
        } else {
            None
        };
        let user_fields: &[&str] = if trojan {
            &["password"]
        } else {
            &["password", "username"]
        };
        let users = if is_anytls {
            decode_anytls_users(fields.get("users"), &mut errors)
        } else if is_hysteria2 || is_tuic {
            collect_error(&mut errors, named_hysteria2::users(fields.get("users")))
        } else if is_shadowsocks
            || is_snell
            || is_mieru
            || is_sudoku
            || is_vless
            || is_vmess
            || is_realm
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
        let mut shadow_tls = None;
        let mut jls = None;
        let mut restls = None;
        let mut tlsmirror = None;
        let mut shadowsocks = None;
        let mut snell = None;
        let mut mieru = None;
        let mut sudoku = None;
        let mut shadowquic = None;
        let mut hysteria2 = None;
        let mut tuic = None;
        let mut trusttunnel = None;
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
        } else if is_mieru {
            mieru = Some(NamedMieru::decode(&fields, &mut errors));
            NamedProxyProtocol::Mieru
        } else if is_sudoku {
            sudoku = Some(NamedSudoku::decode(&fields, &mut errors));
            mux = collect_error(&mut errors, decode_mux(fields.get("mux-option")));
            NamedProxyProtocol::Sudoku
        } else if is_shadowquic {
            let options = NamedShadowQuic::decode(&fields, &mut errors);
            shadowquic = collect_error(&mut errors, options.map(Some));
            mux = collect_error(&mut errors, decode_mux(fields.get("mux-option")));
            NamedProxyProtocol::ShadowQuic
        } else if is_hysteria2 {
            mux = collect_error(&mut errors, decode_mux(fields.get("mux-option")));
            hysteria2 = collect_error(&mut errors, NamedHysteria2::decode(&fields).map(Some));
            NamedProxyProtocol::Hysteria2
        } else if is_tuic {
            mux = collect_error(&mut errors, decode_mux(fields.get("mux-option")));
            tuic = collect_error(&mut errors, NamedTuic::decode(&fields).map(Some));
            NamedProxyProtocol::Tuic
        } else if is_realm {
            realm = collect_error(&mut errors, super::NamedRealm::decode(&fields).map(Some));
            NamedProxyProtocol::Realm
        } else if trojan {
            trojan_ss = collect_error(
                &mut errors,
                TrojanSsOptions::parse(fields.get("ss-option"), "ss-option"),
            );
            let allow_insecure =
                collect_error(&mut errors, decode_flag(&fields, "allow-insecure", false));
            websocket_path = collect_error(&mut errors, decode_text(&fields, "ws-path", "ws-path"));
            grpc_service_name = collect_error(
                &mut errors,
                decode_text(&fields, "grpc-service-name", "grpc-service-name"),
            );
            mux = collect_error(&mut errors, decode_mux(fields.get("mux-option")));
            shadow_tls = parse_shadow_tls(fields.get("shadow-tls"));
            jls = parse_jls(fields.get("jls-config"));
            restls = parse_restls(fields.get("res-tls"));
            NamedProxyProtocol::Trojan {
                allow_insecure,
                extra_transport: tls_proxy_needs_extra_transport(
                    &fields,
                    shadow_tls.is_some(),
                    jls.is_some(),
                    restls.is_some(),
                ),
            }
        } else if is_anytls {
            let allow_insecure =
                collect_error(&mut errors, decode_flag(&fields, "allow-insecure", false));
            padding_scheme = collect_error(
                &mut errors,
                decode_text(&fields, "padding-scheme", "padding-scheme"),
            );
            shadow_tls = parse_shadow_tls(fields.get("shadow-tls"));
            jls = parse_jls(fields.get("jls-config"));
            restls = parse_restls(fields.get("res-tls"));
            NamedProxyProtocol::AnyTls {
                allow_insecure,
                extra_transport: encrypted_transport_needed(
                    &fields,
                    shadow_tls.is_some(),
                    jls.is_some(),
                    restls.is_some(),
                ),
            }
        } else if is_vless {
            let allow_insecure =
                collect_error(&mut errors, decode_flag(&fields, "allow-insecure", false));
            let entries = collect_error(
                &mut errors,
                decode_user_fields(fields.get("users"), ["username", "uuid", "flow"], &["uuid"]),
            );
            for [username, uuid, flow] in entries.unwrap_or_default() {
                vless_users.push(NamedVlessUser {
                    uuid: *map_uuid(&uuid).as_bytes(),
                    username,
                    flow,
                });
            }
            websocket_path = collect_error(&mut errors, decode_text(&fields, "ws-path", "ws-path"));
            grpc_service_name = collect_error(
                &mut errors,
                decode_text(&fields, "grpc-service-name", "grpc-service-name"),
            );
            vless_decryption = collect_error(
                &mut errors,
                decode_text(&fields, "decryption", "decryption"),
            );
            mux = collect_error(&mut errors, decode_mux(fields.get("mux-option")));
            shadow_tls = parse_shadow_tls(fields.get("shadow-tls"));
            jls = parse_jls(fields.get("jls-config"));
            restls = parse_restls(fields.get("res-tls"));
            let xhttp_enabled = !valid_optional_map(fields.get("xhttp-config"), |options| {
                ["path", "host", "mode"].into_iter().all(|key| {
                    options
                        .get_string_opt(key)
                        .is_ok_and(|value| value.is_none_or(|text| text.is_empty()))
                })
            });
            if xhttp_enabled && let Some(DynValue::Map(options)) = fields.get("xhttp-config") {
                xhttp = Some(collect_error(
                    &mut errors,
                    mahoro_transport::xhttp::Config::decode(
                        &StructureDecoder::new_proxy_or_inbound(options),
                        mahoro_transport::xhttp::Side::Server,
                    )
                    .map_err(|error| format!("xhttp-config: {error}")),
                ));
            }
            // The reference serves WebSocket and gRPC behind the XHTTP handler. That pairing
            // still runs in the Go implementation.
            let shared_http =
                xhttp_enabled && (!websocket_path.is_empty() || !grpc_service_name.is_empty());
            NamedProxyProtocol::Vless {
                allow_insecure,
                extra_transport: shared_http
                    || (xhttp_enabled && xhttp.is_none())
                    || tls_proxy_needs_extra_transport(
                        &fields,
                        shadow_tls.is_some(),
                        jls.is_some(),
                        restls.is_some(),
                    ),
            }
        } else if is_vmess {
            vmess_users = collect_error(&mut errors, decode_vmess_users(fields.get("users")));
            mkcp = collect_error(&mut errors, decode_mkcp(fields.get("mkcp-config")));
            mekya = collect_error(&mut errors, decode_mekya(fields.get("mekya-config")));
            websocket_path = collect_error(&mut errors, decode_text(&fields, "ws-path", "ws-path"));
            grpc_service_name = collect_error(
                &mut errors,
                decode_text(&fields, "grpc-service-name", "grpc-service-name"),
            );
            mux = collect_error(&mut errors, decode_mux(fields.get("mux-option")));
            shadow_tls = parse_shadow_tls(fields.get("shadow-tls"));
            jls = parse_jls(fields.get("jls-config"));
            restls = parse_restls(fields.get("res-tls"));
            tlsmirror = collect_error(
                &mut errors,
                decode_tlsmirror(fields.get("tlsmirror-config")),
            );
            NamedProxyProtocol::Vmess {
                extra_transport: tls_proxy_needs_extra_transport(
                    &fields,
                    shadow_tls.is_some(),
                    jls.is_some(),
                    restls.is_some(),
                ),
            }
        } else if is_shadowsocks {
            let method = collect_error(&mut errors, decode_text(&fields, "cipher", "cipher"));
            let password = collect_error(&mut errors, decode_text(&fields, "password", "password"));
            let users = collect_error(&mut errors, decode_shadowsocks_users(&fields));
            let udp = collect_error(&mut errors, decode_udp(&fields));
            mux = collect_error(&mut errors, decode_mux(fields.get("mux-option")));
            let mut options = NamedShadowsocks::new(method, password.into_bytes(), users);
            let simple_obfs = parse_simple_obfs(fields.get("simple-obfs"));
            shadow_tls = parse_shadow_tls(fields.get("shadow-tls"));
            jls = parse_jls(fields.get("jls-config"));
            restls = parse_restls(fields.get("res-tls"));
            let extra_transport = !options.is_supported()
                || simple_obfs.is_err()
                || shadowsocks_needs_extra_transport(
                    &fields,
                    &options,
                    shadow_tls.is_some(),
                    jls.is_some(),
                    restls.is_some(),
                );
            options.simple_obfs = simple_obfs.ok().flatten();
            shadowsocks = Some(options);
            NamedProxyProtocol::Shadowsocks {
                udp,
                extra_transport,
            }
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
            shadow_tls = parse_shadow_tls(fields.get("shadow-tls"));
            jls = parse_jls(fields.get("jls-config"));
            restls = parse_restls(fields.get("res-tls"));
            NamedProxyProtocol::Snell {
                extra_transport: encrypted_transport_needed(
                    &fields,
                    shadow_tls.is_some(),
                    jls.is_some(),
                    restls.is_some(),
                ),
            }
        } else {
            NamedProxyProtocol::Http
        };
        let mut text = |key| collect_error(&mut errors, decode_text(&fields, key, key));
        let tls = if is_shadowsocks || is_snell || is_mieru || is_sudoku || is_shadowquic {
            RawTls::default()
        } else {
            RawTls {
                certificate: text("certificate"),
                private_key: text("private-key"),
                client_auth_type: text("client-auth-type"),
                client_auth_cert: text("client-auth-cert"),
                ech_key: text("ech-key"),
                ..RawTls::default()
            }
        };
        let required: &[&str] = if trojan || is_vless || is_vmess {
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
        if sudoku.as_ref().is_some_and(NamedSudoku::missing_key) {
            return Err(ConfigError::ReferenceDiagnostic(format!(
                "listener {index}: sudoku inbound requires key"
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
            realm,
        })
    }
}

fn decode_tlsmirror(value: Option<&DynValue>) -> Result<Option<TlsMirrorListener>, String> {
    let options = match value {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Map(options)) => StructureDecoder::new_proxy_or_inbound(options),
        value => {
            return Err(format!(
                "'tlsmirror-config' expected a map, got '{}'",
                go_kind(value)
            ));
        }
    };
    let carrier =
        CarrierOptions::decode(&options).map_err(|error| format!("tlsmirror-config: {error}"))?;
    let destination = decode_text(&options, "dest", "tlsmirror-config.Dest")?;
    let proxy = decode_text(&options, "proxy", "tlsmirror-config.Proxy")?;
    let connection_enrolment = EnrollmentOptions::decode(&options)
        .map_err(|error| format!("tlsmirror-config: {error}"))?;
    Ok(carrier.enabled().then_some(TlsMirrorListener {
        carrier,
        destination,
        proxy,
        connection_enrolment,
    }))
}

fn decode_snell_obfs(value: Option<&DynValue>) -> Result<String, String> {
    let map = match value {
        None | Some(DynValue::Null) => return Ok(String::new()),
        Some(DynValue::Map(map)) => map,
        value => {
            return Err(format!(
                "'obfs-opts' expected a map, got '{}'",
                go_kind(value)
            ));
        }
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

fn shadowsocks_needs_extra_transport(
    fields: &StructureDecoder<'_>,
    options: &NamedShadowsocks,
    native_shadow_tls: bool,
    native_jls: bool,
    native_restls: bool,
) -> bool {
    // The single-cipher embedded backend is selected before KCP is applied.
    let embedded = options.users.is_empty() && options.cipher.is_none() && options.method != "none";
    encrypted_transport_needed(fields, native_shadow_tls, native_jls, native_restls)
        || !valid_optional_map(fields.get("kcp-tun"), |layer| {
            (disabled(layer) || (embedded && layer.get_bool_opt("enable").is_ok()))
                && valid_text(layer, &["key", "crypt", "mode"])
                && ["nocomp", "acknodelay"]
                    .iter()
                    .all(|field| layer.get_bool_opt(field).is_ok())
                && [
                    "conn",
                    "autoexpire",
                    "scavengettl",
                    "mtu",
                    "ratelimit",
                    "sndwnd",
                    "rcvwnd",
                    "datashard",
                    "parityshard",
                    "dscp",
                    "nodelay",
                    "interval",
                    "resend",
                    "nc",
                    "sockbuf",
                    "smuxver",
                    "smuxbuf",
                    "framesize",
                    "streambuf",
                    "keepalive",
                ]
                .iter()
                .all(|field| layer.get_i64_opt(field).is_ok())
        })
}

fn parse_simple_obfs(value: Option<&DynValue>) -> Result<Option<String>, ()> {
    let map = match value {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Map(map)) => map,
        _ => return Err(()),
    };
    let fields = StructureDecoder::new_proxy_or_inbound(map);
    let enable = decode_flag(&fields, "enable", false).map_err(|_| ())?;
    let mode = decode_text(&fields, "mode", "mode").map_err(|_| ())?;
    Ok(enable.then_some(mode))
}

fn tls_proxy_needs_extra_transport(
    fields: &StructureDecoder<'_>,
    native_shadow_tls: bool,
    native_jls: bool,
    native_restls: bool,
) -> bool {
    encrypted_transport_needed(fields, native_shadow_tls, native_jls, native_restls)
}

fn encrypted_transport_needed(
    fields: &StructureDecoder<'_>,
    native_shadow_tls: bool,
    native_jls: bool,
    native_restls: bool,
) -> bool {
    let unhandled_shadow_tls = !native_shadow_tls
        && !valid_optional_map(fields.get("shadow-tls"), |shadow| {
            disabled(shadow) && valid_shadow_tls(shadow)
        });
    unhandled_shadow_tls
        || (!native_restls
            && !valid_optional_map(fields.get("res-tls"), |restls| {
                disabled(restls) && valid_restls(restls)
            }))
        || (!native_jls
            && !valid_optional_map(fields.get("jls-config"), |jls| {
                disabled(jls) && valid_jls(jls)
            }))
}

// The reference validates the option's shape before deciding whether to start its
// transport. Hand off enabled or malformed layers so they cannot become plain Trojan.
fn disabled(fields: &StructureDecoder<'_>) -> bool {
    fields.get("enable").is_some()
        && matches!(fields.get_bool_opt("enable"), Ok(None | Some(false)))
}

fn parse_shadow_tls(value: Option<&DynValue>) -> Option<ShadowTls> {
    let Some(DynValue::Map(layer)) = value else {
        return None;
    };
    let fields = StructureDecoder::new_proxy_or_inbound(layer);
    if !matches!(fields.get_bool_opt("enable"), Ok(Some(true))) || !valid_shadow_tls(&fields) {
        return None;
    }
    let handshake = shadow_tls_handshake(fields.get("handshake"))?;
    let version = fields.get_i64_opt("version").ok()?;
    if version == Some(1) {
        return Some(ShadowTls::V1(handshake));
    }
    let mut by_server_name = IndexMap::new();
    if let Some(DynValue::Map(entries)) = fields.get("handshake-for-server-name") {
        for (name, entry) in entries {
            by_server_name.insert(name.clone(), shadow_tls_handshake(Some(entry))?);
        }
    }
    match version {
        Some(2) => Some(ShadowTls::V2(ShadowTlsV2 {
            password: decode_text(&fields, "password", "password").ok()?,
            handshake,
            by_server_name,
        })),
        Some(3) => {
            let mut users = Vec::new();
            if let Some(DynValue::Seq(entries)) = fields.get("users") {
                for user in entries {
                    users.push(if let DynValue::Map(user) = user {
                        let user = StructureDecoder::new_proxy_or_inbound(user);
                        ShadowTlsUser {
                            name: decode_text(&user, "name", "name").ok()?,
                            password: decode_text(&user, "password", "password").ok()?,
                        }
                    } else {
                        ShadowTlsUser::default()
                    });
                }
            }
            let wildcard = match fields.get_string_opt("wildcard-sni").ok()?.as_deref() {
                Some("authed") => ShadowTlsWildcard::Authed,
                Some("all") => ShadowTlsWildcard::All,
                _ => ShadowTlsWildcard::Off,
            };
            Some(ShadowTls::V3(ShadowTlsV3 {
                users,
                handshake,
                by_server_name,
                strict: decode_flag(&fields, "strict-mode", false).ok()?,
                wildcard,
            }))
        }
        _ => None,
    }
}

fn shadow_tls_handshake(value: Option<&DynValue>) -> Option<ShadowTlsHandshake> {
    let Some(DynValue::Map(handshake)) = value else {
        return Some(ShadowTlsHandshake::default());
    };
    let handshake = StructureDecoder::new_proxy_or_inbound(handshake);
    Some(ShadowTlsHandshake {
        destination: decode_text(&handshake, "dest", "dest").ok()?,
        proxy: decode_text(&handshake, "proxy", "proxy").ok()?,
    })
}

fn valid_shadow_tls(fields: &StructureDecoder<'_>) -> bool {
    fields.get_i64_opt("version").is_ok()
        && fields.get_bool_opt("strict-mode").is_ok()
        && valid_text(fields, &["password", "wildcard-sni"])
        && valid_optional_map(fields.get("handshake"), valid_shadow_tls_handshake)
        && match fields.get("handshake-for-server-name") {
            None | Some(DynValue::Null) => true,
            Some(DynValue::Map(entries)) => entries
                .values()
                .all(|entry| valid_optional_map(Some(entry), valid_shadow_tls_handshake)),
            _ => false,
        }
        && match fields.get("users") {
            None | Some(DynValue::Null) => true,
            Some(DynValue::Seq(users)) => users.iter().all(|user| {
                valid_optional_map(Some(user), |user| valid_text(user, &["name", "password"]))
            }),
            _ => false,
        }
}

fn valid_shadow_tls_handshake(fields: &StructureDecoder<'_>) -> bool {
    fields.get("dest").is_some() && valid_text(fields, &["dest", "proxy"])
}

fn valid_restls(fields: &StructureDecoder<'_>) -> bool {
    fields.get("dest").is_some()
        && fields.get("password").is_some()
        && valid_text(fields, &["dest", "password", "restls-script", "proxy"])
        && fields.get_i64_opt("min-record-len").is_ok()
        && fields.get_u64_opt("rate-limit").is_ok()
}

fn parse_restls(value: Option<&DynValue>) -> Option<RestlsListener> {
    let Some(DynValue::Map(layer)) = value else {
        return None;
    };
    let fields = StructureDecoder::new_proxy_or_inbound(layer);
    if !matches!(fields.get_bool_opt("enable"), Ok(Some(true))) || !valid_restls(&fields) {
        return None;
    }
    let text = |key| {
        fields
            .get_string_opt(key)
            .ok()
            .map(Option::unwrap_or_default)
    };
    Some(RestlsListener {
        destination: text("dest")?,
        proxy: text("proxy")?,
        password: text("password")?,
        script: text("restls-script")?,
        min_record_len: fields
            .get_i64_opt("min-record-len")
            .ok()?
            .unwrap_or_default(),
        rate_limit: fields.get_u64_opt("rate-limit").ok()?.unwrap_or_default(),
    })
}

fn valid_jls(fields: &StructureDecoder<'_>) -> bool {
    fields.get("dest").is_some()
        && fields.get("users").is_some()
        && decode_users(fields.get("users"), &["username", "password"]).is_ok()
        && valid_text(fields, &["dest", "sni", "proxy"])
        && valid_text_list(fields, "alpn")
        && fields.get_u64_opt("rate-limit").is_ok()
}

fn parse_jls(value: Option<&DynValue>) -> Option<JlsListener> {
    let Some(DynValue::Map(layer)) = value else {
        return None;
    };
    let fields = StructureDecoder::new_proxy_or_inbound(layer);
    if !matches!(fields.get_bool_opt("enable"), Ok(Some(true))) || !valid_jls(&fields) {
        return None;
    }
    let text = |key| {
        fields
            .get_string_opt(key)
            .ok()
            .map(Option::unwrap_or_default)
    };
    let alpn = fields
        .get_string_slice_opt("alpn")
        .ok()?
        .unwrap_or_default();
    Some(JlsListener {
        destination: text("dest")?,
        proxy: text("proxy")?,
        sni: text("sni")?,
        users: decode_users(fields.get("users"), &["username", "password"])
            .ok()?
            .unwrap_or_default(),
        // The reference's inbound config builds a nil list when the input list is empty.
        alpn: if alpn.is_empty() {
            vec!["h2".to_owned(), "http/1.1".to_owned()]
        } else {
            alpn
        },
        rate_limit: fields.get_u64_opt("rate-limit").ok()?.unwrap_or_default(),
    })
}

fn decode_reality(value: Option<&DynValue>) -> Result<Option<RealityListener>, String> {
    let map = match value {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Map(map)) => map,
        Some(other) => {
            return Err(format!(
                "'reality-config' expected a map, got '{}'",
                go_kind(Some(other))
            ));
        }
    };
    let fields = StructureDecoder::new_proxy_or_inbound(map);
    let mut errors = Vec::new();
    let dest = collect_error(&mut errors, decode_text(&fields, "dest", "dest"));
    let private_key = collect_error(
        &mut errors,
        decode_text(&fields, "private-key", "private-key"),
    );
    let short_ids = collect_error(&mut errors, decode_text_list(&fields, "short-id"));
    let server_names = collect_error(&mut errors, decode_text_list(&fields, "server-names"));
    let max_time_difference =
        collect_error(&mut errors, decode_int(&fields, "max-time-difference"));
    let proxy = collect_error(&mut errors, decode_text(&fields, "proxy", "proxy"));
    let limit_fallback_upload = collect_error(
        &mut errors,
        decode_reality_limit(fields.get("limit-fallback-upload"), "limit-fallback-upload"),
    );
    let limit_fallback_download = collect_error(
        &mut errors,
        decode_reality_limit(
            fields.get("limit-fallback-download"),
            "limit-fallback-download",
        ),
    );
    let unset: Vec<_> = ["dest", "private-key", "server-names", "short-id"]
        .into_iter()
        .filter(|key| fields.get(key).is_none())
        .collect();
    if !unset.is_empty() {
        errors.push(format!(
            "'reality-config' has unset fields: {}",
            unset.join(", ")
        ));
    }
    if !errors.is_empty() {
        return Err(super::diagnostic::format_without_arguments(&errors.join(",")).into_owned());
    }
    if private_key.is_empty() {
        return Ok(None);
    }
    Ok(Some(RealityListener {
        destination: dest,
        private_key,
        short_ids,
        server_names,
        max_time_difference,
        proxy,
        limit_fallback_upload,
        limit_fallback_download,
    }))
}

fn decode_text_list(fields: &StructureDecoder<'_>, key: &str) -> Result<Vec<String>, String> {
    match fields.get(key) {
        None | Some(DynValue::Null) => Ok(Vec::new()),
        Some(DynValue::Seq(_)) => fields
            .get_string_slice_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string()),
        Some(other) => Err(format!(
            "'{key}' expected a slice, got '{}'",
            go_kind(Some(other))
        )),
    }
}

fn decode_reality_limit(
    value: Option<&DynValue>,
    field: &str,
) -> Result<RealityFallbackLimit, String> {
    let map = match value {
        None | Some(DynValue::Null) => return Ok(RealityFallbackLimit::default()),
        Some(DynValue::Map(map)) => map,
        Some(other) => {
            return Err(format!(
                "'{field}' expected a map, got '{}'",
                go_kind(Some(other))
            ));
        }
    };
    let fields = StructureDecoder::new_proxy_or_inbound(map);
    let decode_u64 = |key| -> Result<u64, String> {
        fields
            .get_u64_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())
    };
    Ok(RealityFallbackLimit {
        after_bytes: decode_u64("after-bytes")?,
        bytes_per_sec: decode_u64("bytes-per-sec")?,
        burst_bytes_per_sec: decode_u64("burst-bytes-per-sec")?,
    })
}

fn valid_optional_map(
    value: Option<&DynValue>,
    validate: impl FnOnce(&StructureDecoder<'_>) -> bool,
) -> bool {
    match value {
        None | Some(DynValue::Null) => true,
        Some(DynValue::Map(mapping)) => validate(&StructureDecoder::new_proxy_or_inbound(mapping)),
        _ => false,
    }
}

fn valid_text(fields: &StructureDecoder<'_>, keys: &[&str]) -> bool {
    keys.iter().all(|key| fields.get_string_opt(key).is_ok())
}

fn valid_text_list(fields: &StructureDecoder<'_>, key: &str) -> bool {
    matches!(
        fields.get(key),
        None | Some(DynValue::Null | DynValue::Seq(_))
    ) && fields.get_string_slice_opt(key).is_ok()
}

fn decode_mux(value: Option<&DynValue>) -> Result<MuxOptions, String> {
    let fields = match value {
        None | Some(DynValue::Null) => return Ok(MuxOptions::default()),
        Some(DynValue::Map(mapping)) => StructureDecoder::new_proxy_or_inbound(mapping),
        _ => return Err("'mux-option' is not a map".to_owned()),
    };
    let padding = decode_flag(&fields, "padding", false)?;
    let brutal = match fields.get("brutal") {
        None | Some(DynValue::Null) => None,
        Some(DynValue::Map(mapping)) => {
            let brutal = StructureDecoder::new_proxy_or_inbound(mapping);
            let up = decode_text(&brutal, "up", "up")?;
            let down = decode_text(&brutal, "down", "down")?;
            decode_flag(&brutal, "enabled", false)?.then(|| BrutalRates::new(&up, &down))
        }
        _ => return Err("'mux-option.brutal' is not a map".to_owned()),
    };
    Ok(MuxOptions { padding, brutal })
}

fn decode_anytls_users(
    value: Option<&DynValue>,
    errors: &mut Vec<String>,
) -> Option<Vec<(String, String)>> {
    let users = match value {
        None | Some(DynValue::Null) => return None,
        Some(DynValue::Map(users)) => users,
        _ => {
            let kind = match value {
                Some(DynValue::Seq(_)) => "slice",
                _ => go_kind(value),
            };
            errors.push(format!("'users' expected a map, got '{kind}'"));
            return None;
        }
    };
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

fn decode_mkcp(value: Option<&DynValue>) -> Result<Option<mkcp::Config>, String> {
    let fields = match value {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Map(fields)) => StructureDecoder::new_proxy_or_inbound(fields),
        Some(_) => return Err("'mkcp-config' is not a map".to_owned()),
    };
    let config = mkcp::Config::decode(&fields).map_err(|error| format!("mkcp-config: {error}"))?;
    if decode_flag(&fields, "enable", false)? {
        config.validate().map_err(|error| error.to_string())?;
        Ok(Some(config))
    } else {
        Ok(None)
    }
}

fn decode_mekya(value: Option<&DynValue>) -> Result<Option<mekya::ServerOptions>, String> {
    let fields = match value {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Map(fields)) => StructureDecoder::new_proxy_or_inbound(fields),
        Some(_) => return Err("'mekya-config' is not a map".to_owned()),
    };
    let config =
        mekya::ServerOptions::decode(&fields).map_err(|error| format!("mekya-config: {error}"))?;
    if !decode_flag(&fields, "enable", false)? {
        return Ok(None);
    }
    config.validate().map_err(|error| error.to_string())?;
    Ok(Some(config))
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
    fn trojan_hands_off_enabled_or_malformed_security_layers() {
        for options in [
            r#"{"shadow-tls":{"enable":true}}"#,
            r#"{"shadow-tls":{"enable":false,"handshake":{}}}"#,
            r#"{"res-tls":{"enable":1,"dest":"localhost:443"}}"#,
            r#"{"res-tls":{"enable":false}}"#,
            r#"{"jls-config":{"enable":true,"dest":"localhost:443","users":[{}]}}"#,
            r#"{"jls-config":{"enable":false,"dest":"localhost:443","users":[{}]}}"#,
        ] {
            let entry = serde_json::from_str(options).unwrap();
            let fields = StructureDecoder::new_proxy_or_inbound(&entry);
            let shadow = parse_shadow_tls(fields.get("shadow-tls"));
            let jls = parse_jls(fields.get("jls-config"));
            let restls = parse_restls(fields.get("res-tls"));
            assert!(
                tls_proxy_needs_extra_transport(
                    &fields,
                    shadow.is_some(),
                    jls.is_some(),
                    restls.is_some()
                ),
                "{options}"
            );
        }
    }
}
