use std::time::Duration;

use indexmap::IndexMap;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mieru_framing_rs::traffic::TrafficPattern;

use super::named_tunnel::{
    NamedListenerConfig, collect_error, decode_flag, decode_int, decode_text, go_kind,
};
use super::{ConfigError, format_diagnostic, quote_diagnostic};

/// Decode the Mieru option fields before the generic adapter name lookup.
/// The pinned structure decoder gathers conversion errors in declaration
/// order, followed by embedded BasicOption fields and sorted missing keys.
pub(super) fn prepare_proxy(proxy: &mut IndexMap<String, DynValue>) -> Result<(), String> {
    let fields = StructureDecoder::new_proxy_or_inbound(proxy);
    let mut errors = Vec::new();
    for key in [
        "name",
        "server",
        "port",
        "port-range",
        "transport",
        "udp",
        "username",
        "password",
        "multiplexing",
        "handshake-mode",
        "traffic-pattern",
        "tfo",
        "mptcp",
        "interface-name",
        "routing-mark",
        "ip-version",
        "dialer-proxy",
    ] {
        let Some(value) = fields.get(key) else {
            continue;
        };
        match key {
            "port" | "routing-mark" => {
                collect_error(&mut errors, decode_int(&fields, key));
            }
            "udp" | "tfo" | "mptcp" => {
                collect_error(&mut errors, decode_flag(&fields, key, false));
            }
            _ if matches!(
                value,
                DynValue::Bool(_) | DynValue::Seq(_) | DynValue::Map(_)
            ) =>
            {
                let expected = if key == "ip-version" {
                    "constant.DNSPrefer"
                } else {
                    "string"
                };
                errors.push(format!(
                    "'{key}' expected type '{expected}', got unconvertible type '{}'",
                    go_kind(Some(value)),
                ));
            }
            _ => {}
        }
    }
    let missing: Vec<_> = ["name", "password", "server", "transport", "username"]
        .into_iter()
        .filter(|key| fields.get(key).is_none())
        .collect();
    if !missing.is_empty() {
        errors.push(format!("'' has unset fields: {}", missing.join(", ")));
    }
    if !errors.is_empty() {
        return Err(format_diagnostic(&errors.join(",")).into_owned());
    }
    if !matches!(proxy.get("name"), Some(DynValue::String(_))) {
        let name = decode_text(&fields, "name", "name")?;
        proxy.insert("name".to_owned(), DynValue::String(name));
    }
    Ok(())
}

fn decode_users(value: Option<&DynValue>, errors: &mut Vec<String>) -> Vec<(String, String)> {
    let Some(value) = value.filter(|v| !matches!(v, DynValue::Null)) else {
        return Vec::new();
    };
    let DynValue::Map(users) = value else {
        let kind = match value {
            DynValue::Seq(_) => "slice",
            _ => go_kind(Some(value)),
        };
        errors.push(format!("'users' expected a map, got '{kind}'"));
        return Vec::new();
    };
    let decoder = StructureDecoder::new_weak(users);
    let mut decoded = Vec::with_capacity(users.len());
    for (name, value) in users {
        let path = format!("users[{name}]");
        if matches!(value, DynValue::Null) {
            // The pinned diagnostic spells this "filed".
            errors.push(format!("filed {path} invalid"));
        } else {
            let password = collect_error(errors, decode_text(&decoder, name, &path));
            decoded.push((name.clone(), password));
        }
    }
    decoded
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedMieru {
    pub users: Vec<(String, String)>,
    transport: String,
    traffic_pattern: String,
    pub user_hint_is_mandatory: bool,
    tcp_idle_timeout: i64,
    port: String,
}

impl NamedMieru {
    #[must_use]
    pub fn packet_transport(&self) -> bool {
        self.transport == "UDP"
    }

    pub fn traffic_pattern(&self) -> Result<TrafficPattern, String> {
        TrafficPattern::parse(&self.traffic_pattern)
    }

    #[must_use]
    pub fn tcp_idle_timeout(&self) -> Option<Duration> {
        (self.tcp_idle_timeout > 0).then(|| Duration::from_secs(self.tcp_idle_timeout as u64))
    }

    pub(super) fn decode(fields: &StructureDecoder<'_>, errors: &mut Vec<String>) -> Self {
        let transport = collect_error(errors, decode_text(fields, "transport", "transport"));
        let mut users = decode_users(fields.get("users"), errors);
        // Go compares the map by username when deciding whether to replace a live listener.
        users.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
        Self {
            users,
            transport,
            traffic_pattern: collect_error(
                errors,
                decode_text(fields, "traffic-pattern", "traffic-pattern"),
            ),
            user_hint_is_mandatory: collect_error(
                errors,
                decode_flag(fields, "user-hint-is-mandatory", false),
            ),
            tcp_idle_timeout: collect_error(errors, decode_int(fields, "tcp-idle-timeout")),
            // The common listener decoder reports port type errors. Retain the original
            // string for listener equality and to distinguish a missing range from port 0.
            port: decode_text(fields, "port", "port").unwrap_or_default(),
        }
    }

    pub(super) fn validate(
        &self,
        index: usize,
        listener: &NamedListenerConfig,
    ) -> Result<(), ConfigError> {
        let option_error = |error: &str| {
            ConfigError::ReferenceDiagnostic(format!(
                "listener {index}: failed to build mieru server config: failed to validate mieru option: {error}"
            ))
        };
        let server_error = |error: &str| {
            ConfigError::ReferenceDiagnostic(format!(
                "listener {index}: failed to store mieru server config: invalid server config: {error}"
            ))
        };
        if !matches!(self.transport.as_str(), "TCP" | "UDP") {
            return Err(option_error("transport must be TCP or UDP"));
        }
        if self.users.is_empty() {
            return Err(option_error("users is empty"));
        }
        for (username, password) in &self.users {
            if username.is_empty() {
                return Err(option_error("username is empty"));
            }
            if password.is_empty() {
                return Err(option_error("password is empty"));
            }
        }
        self.traffic_pattern()
            .map_err(|error| option_error(&error))?;
        if self.tcp_idle_timeout != 0 && self.tcp_idle_timeout < 60 {
            return Err(option_error(
                "invalid TCP idle timeout: mininum supported value is 60",
            ));
        }
        let port = self.port.trim();
        if port == "*" || port.split([',', '/']).all(str::is_empty) {
            return Err(ConfigError::ReferenceDiagnostic(format!(
                "listener {index}: failed to build mieru server config: port is not set"
            )));
        }
        if listener.listen.contains('%') {
            return Err(server_error(&format!(
                "server listen IP address {} is invalid",
                quote_diagnostic(&listener.listen)
            )));
        }
        for ports in &listener.ports {
            if *ports.start() == 0 {
                let error = if *ports.end() == 0 {
                    "unable to parse port range \"\""
                } else {
                    "port number 0 is invalid"
                };
                return Err(server_error(error));
            }
        }
        for (username, password) in &self.users {
            if username.len() > 64 {
                return Err(server_error("user name exceeds 64 bytes"));
            }
            if password.len() > 64 {
                return Err(server_error("user password exceeds 64 bytes"));
            }
        }
        if self.tcp_idle_timeout > i64::MAX / 1_000_000_000 {
            let timeout = format!("\"{}s\"", self.tcp_idle_timeout);
            return Err(server_error(&format!(
                "TCP idle timeout {timeout} is invalid: time: invalid duration {timeout}"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_errors_follow_option_order_then_missing_fields() {
        let mut proxy = IndexMap::from([
            ("tfo".to_owned(), DynValue::String("true".into())),
            ("port".to_owned(), DynValue::String("?".into())),
            ("server".to_owned(), DynValue::Bool(false)),
        ]);
        assert_eq!(
            prepare_proxy(&mut proxy).unwrap_err(),
            concat!(
                "'server' expected type 'string', got unconvertible type 'bool',",
                "cannot parse 'port' as int: strconv.ParseInt: parsing \"?\": invalid syntax,",
                "'tfo' expected type 'bool', got unconvertible type 'string',",
                "'' has unset fields: name, password, transport, username",
            )
        );
    }

    #[test]
    fn user_map_errors_identify_the_problem_account() {
        let users = DynValue::Map(IndexMap::from([
            ("first".to_owned(), DynValue::Bool(true)),
            ("second".to_owned(), DynValue::Null),
        ]));
        let mut errors = Vec::new();
        decode_users(Some(&users), &mut errors);
        assert_eq!(
            errors,
            [
                "'users[first]' expected type 'string', got unconvertible type 'bool'",
                "filed users[second] invalid",
            ]
        );
    }
}
