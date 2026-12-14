use std::time::Duration;

use mahoro_common::structure::StructureDecoder;
use mieru_framing_rs::traffic::TrafficPattern;

use super::named_tunnel::{
    NamedListenerConfig, collect_error, decode_flag, decode_int, decode_text,
};
use super::{ConfigError, named_hysteria2, quote_diagnostic};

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
    pub fn traffic_pattern(&self) -> Result<TrafficPattern, String> {
        TrafficPattern::parse(&self.traffic_pattern)
    }

    #[must_use]
    pub fn tcp_idle_timeout(&self) -> Option<Duration> {
        (self.tcp_idle_timeout > 0).then(|| Duration::from_secs(self.tcp_idle_timeout as u64))
    }

    pub(super) fn decode(fields: &StructureDecoder<'_>, errors: &mut Vec<String>) -> Self {
        let transport = collect_error(errors, decode_text(fields, "transport", "transport"));
        let mut users =
            collect_error(errors, named_hysteria2::users(fields.get("users"))).unwrap_or_default();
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
        let unavailable = |option| {
            ConfigError::Validation(format!("listener {index}: Mieru {option} is unavailable"))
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
        if self.transport == "UDP" {
            return Err(unavailable("UDP transport"));
        }
        Ok(())
    }
}
