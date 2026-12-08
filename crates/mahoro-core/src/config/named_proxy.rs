use indexmap::IndexMap;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_common::trojan_ss::TrojanSsOptions;
use mahoro_transport::sing_mux::{BrutalRates, MuxOptions};

use super::named_tunnel::{
    NamedListenerConfig, collect_error, decode_flag, decode_text, decode_udp, go_kind,
};
use super::{ConfigError, RawTls};

/// Proxy listener declared under `listeners:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedProxyConfig {
    pub listener: NamedListenerConfig,
    pub protocol: NamedProxyProtocol,
    /// HTTP, SOCKS and Mixed inherit global authentication and IP policies when absent.
    pub users: Option<Vec<(String, String)>>,
    pub tls: RawTls,
    /// A named Trojan gRPC service or an explicit path.
    pub grpc_service_name: String,
    /// The HTTP route for Trojan WebSocket and HTTPUpgrade.
    pub websocket_path: String,
    pub trojan_ss: Option<TrojanSsOptions>,
    pub mux: MuxOptions,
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
}

impl NamedProxyConfig {
    pub(super) fn parse(
        index: usize,
        mapping: &IndexMap<String, DynValue>,
        kind: &str,
    ) -> Result<Self, ConfigError> {
        let fields = StructureDecoder::new_proxy_or_inbound(mapping);
        let trojan = kind == "trojan";
        if !trojan && !matches!(fields.get("reality-config"), None | Some(DynValue::Null)) {
            return Err(ConfigError::Validation(format!(
                "listener {index}: REALITY is unavailable for named {kind} listeners"
            )));
        }
        let mut errors = Vec::new();
        let user_fields: &[&str] = if trojan {
            &["password"]
        } else {
            &["password", "username"]
        };
        let users = collect_error(&mut errors, decode_users(fields.get("users"), user_fields));
        let mut grpc_service_name = String::new();
        let mut websocket_path = String::new();
        let mut trojan_ss = None;
        let mut mux = MuxOptions::default();
        let protocol = if matches!(kind, "socks" | "mixed") {
            let udp = collect_error(&mut errors, decode_udp(&fields));
            if kind == "socks" {
                NamedProxyProtocol::Socks { udp }
            } else {
                NamedProxyProtocol::Mixed { udp }
            }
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
            let extra_transport = ["shadow-tls", "res-tls", "jls-config", "reality-config"]
                .iter()
                .any(|option| !matches!(fields.get(option), None | Some(DynValue::Null)));
            NamedProxyProtocol::Trojan {
                allow_insecure,
                extra_transport,
            }
        } else {
            NamedProxyProtocol::Http
        };
        let mut text = |key| collect_error(&mut errors, decode_text(&fields, key, key));
        let tls = RawTls {
            certificate: text("certificate"),
            private_key: text("private-key"),
            client_auth_type: text("client-auth-type"),
            client_auth_cert: text("client-auth-cert"),
            ech_key: text("ech-key"),
            ..RawTls::default()
        };
        let required: &[&str] = if trojan {
            &["name", "users"]
        } else {
            &["name"]
        };
        let listener = NamedListenerConfig::decode(index, &fields, errors, required)?;
        Ok(Self {
            listener,
            protocol,
            users,
            tls,
            grpc_service_name,
            websocket_path,
            trojan_ss,
            mux,
        })
    }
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

fn decode_users(
    value: Option<&DynValue>,
    required: &[&str],
) -> Result<Option<Vec<(String, String)>>, String> {
    let entries = match value {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Seq(entries)) => entries,
        _ => return Err("'users' is not a slice".to_owned()),
    };
    let mut users = Vec::with_capacity(entries.len());
    for (index, value) in entries.iter().enumerate() {
        let entry = match value {
            DynValue::Null => {
                users.push((String::new(), String::new()));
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
        let username = collect_error(
            &mut errors,
            decode_text(&fields, "username", &format!("users[{index}].username")),
        );
        let password = collect_error(
            &mut errors,
            decode_text(&fields, "password", &format!("users[{index}].password")),
        );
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
        users.push((username, password));
    }
    Ok(Some(users))
}
