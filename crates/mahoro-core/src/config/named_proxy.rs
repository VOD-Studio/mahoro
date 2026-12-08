use indexmap::IndexMap;
use mahoro_common::structure::{DynValue, StructureDecoder};

use super::named_tunnel::{NamedListenerConfig, collect_error, decode_text, go_kind};
use super::{ConfigError, RawTls};

/// HTTP, SOCKS, or Mixed proxy listener declared under `listeners:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedProxyConfig {
    pub listener: NamedListenerConfig,
    pub protocol: NamedProxyProtocol,
    /// Absent users inherit the global authentication and IP policies.
    pub users: Option<Vec<(String, String)>>,
    pub tls: RawTls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedProxyProtocol {
    Http,
    Socks { udp: bool },
    Mixed { udp: bool },
}

impl NamedProxyConfig {
    pub(super) fn parse(
        index: usize,
        mapping: &IndexMap<String, DynValue>,
        kind: &str,
    ) -> Result<Self, ConfigError> {
        let fields = StructureDecoder::new_proxy_or_inbound(mapping);
        if !matches!(fields.get("reality-config"), None | Some(DynValue::Null)) {
            return Err(ConfigError::Validation(format!(
                "listener {index}: REALITY is unavailable for named {kind} listeners"
            )));
        }
        let mut errors = Vec::new();
        let users = collect_error(&mut errors, decode_users(fields.get("users")));
        let protocol = if matches!(kind, "socks" | "mixed") {
            let udp = collect_error(
                &mut errors,
                fields
                    .get_bool_opt("udp")
                    .map(|udp| udp.unwrap_or(true))
                    .map_err(|_| {
                        format!(
                            "'udp' expected type 'bool', got unconvertible type '{}'",
                            go_kind(fields.get("udp"))
                        )
                    }),
            );
            if kind == "socks" {
                NamedProxyProtocol::Socks { udp }
            } else {
                NamedProxyProtocol::Mixed { udp }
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
        let listener = NamedListenerConfig::decode(index, &fields, errors, &["name"])?;
        Ok(Self {
            listener,
            protocol,
            users,
            tls,
        })
    }
}

fn decode_users(value: Option<&DynValue>) -> Result<Option<Vec<(String, String)>>, String> {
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
        let unset: Vec<_> = ["password", "username"]
            .into_iter()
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
