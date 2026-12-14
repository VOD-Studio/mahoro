use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use mahoro_common::structure::StructureDecoder;
use mahoro_transport::shadowquic::CongestionOptions;
use mahoro_transport::tuic::server::{ServerOptions, datagram_limits};
use mahoro_transport::tuic::v4;

use super::named_tunnel::{
    collect_error, decode_int, decode_int_or, decode_string_list, decode_text, decode_text_or,
};

#[derive(Clone, PartialEq, Eq)]
pub struct NamedTuic {
    pub tokens: Vec<String>,
    pub alpn: Vec<String>,
    pub congestion_controller: String,
    pub max_idle_time: i64,
    pub authentication_timeout: i64,
    pub max_udp_relay_packet_size: i64,
    pub cwnd: i64,
    pub bbr_profile: String,
}

impl fmt::Debug for NamedTuic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamedTuic").finish_non_exhaustive()
    }
}

impl NamedTuic {
    pub(super) fn decode(
        fields: &StructureDecoder<'_>,
        tokens: Vec<String>,
        errors: &mut Vec<String>,
    ) -> Self {
        // Preserve explicit zero and empty values when comparing listener options.
        // The server applies its own defaults only after reload selection.
        Self {
            tokens,
            congestion_controller: collect_error(
                errors,
                decode_text_or(
                    fields,
                    "congestion-controller",
                    "congestion-controller",
                    "bbr",
                ),
            ),
            max_idle_time: collect_error(errors, decode_int_or(fields, "max-idle-time", 15_000)),
            authentication_timeout: collect_error(
                errors,
                decode_int_or(fields, "authentication-timeout", 1000),
            ),
            alpn: collect_error(errors, decode_string_list(fields, "alpn"))
                .unwrap_or_else(|| vec!["h3".to_owned()]),
            max_udp_relay_packet_size: collect_error(
                errors,
                decode_int_or(fields, "max-udp-relay-packet-size", 1500),
            ),
            cwnd: collect_error(errors, decode_int(fields, "cwnd")),
            bbr_profile: collect_error(errors, decode_text(fields, "bbr-profile", "bbr-profile")),
        }
    }

    /// Builds transport [`ServerOptions`] using the reference listener defaults and caps.
    #[must_use]
    pub fn server_options(&self, users: Option<&[(String, String)]>) -> ServerOptions {
        build_server_options(
            &self.tokens,
            users
                .unwrap_or_default()
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str())),
            &self.congestion_controller,
            self.cwnd,
            &self.bbr_profile,
            self.max_idle_time,
            self.authentication_timeout,
            self.max_udp_relay_packet_size,
        )
    }
}

/// Builds TUIC [`ServerOptions`] with the same defaults as `listener/tuic/server.go`.
#[expect(
    clippy::too_many_arguments,
    reason = "maps 1:1 to listener/config.TuicServer fields shared by named and global listeners"
)]
pub fn build_server_options<'a>(
    tokens: &[String],
    users: impl IntoIterator<Item = (&'a str, &'a str)>,
    congestion_controller: &str,
    cwnd: i64,
    bbr_profile: &str,
    max_idle_time: i64,
    authentication_timeout: i64,
    max_udp_relay_packet_size: i64,
) -> ServerOptions {
    let max_idle_ms = if max_idle_time <= 0 {
        15_000
    } else {
        max_idle_time as u64
    };
    let auth_timeout_ms = if authentication_timeout <= 0 {
        1_000
    } else {
        authentication_timeout as u64
    };
    let cwnd = if cwnd == 0 { 32 } else { cwnd };
    let configured_udp = usize::try_from(max_udp_relay_packet_size).unwrap_or_default();
    let (max_udp_relay_packet_size, max_datagram_frame_size) = datagram_limits(configured_udp);
    let parsed_users: HashMap<[u8; 16], String> = users
        .into_iter()
        .map(|(raw_uuid, password)| (parse_uuid_or_nil(raw_uuid), password.to_owned()))
        .collect();
    let hashed_tokens: Vec<[u8; 32]> = tokens.iter().map(|token| v4::token(token)).collect();
    ServerOptions {
        tokens: hashed_tokens,
        users: parsed_users,
        congestion: CongestionOptions::from_config(congestion_controller, cwnd, bbr_profile),
        max_idle_time: Duration::from_millis(max_idle_ms),
        authentication_timeout: Duration::from_millis(auth_timeout_ms),
        max_udp_relay_packet_size,
        max_datagram_frame_size,
    }
}

/// Matches Go's `uuid.FromStringOrNil` used in `listener/tuic/server.go`.
#[must_use]
pub fn parse_uuid_or_nil(value: &str) -> [u8; 16] {
    mahoro_transport::uuid::parse_uuid(value.as_bytes()).map_or([0; 16], uuid::Uuid::into_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use indexmap::IndexMap;
    use mahoro_common::structure::DynValue;

    fn decode(options: &IndexMap<String, DynValue>) -> NamedTuic {
        let mut errors = Vec::new();
        let named = NamedTuic::decode(
            &StructureDecoder::new_proxy_or_inbound(options),
            Vec::new(),
            &mut errors,
        );
        assert!(errors.is_empty(), "{errors:?}");
        named
    }

    #[test]
    fn reload_distinguishes_zero_and_empty_from_parser_defaults() {
        let defaults = decode(&IndexMap::new());
        let explicit = decode(
            &serde_json::from_str(
                r#"{"max-idle-time":"0x3a98","authentication-timeout":1000,
            "max-udp-relay-packet-size":1500,"alpn":["h3"]}"#,
            )
            .unwrap(),
        );
        let empty = decode(
            &serde_json::from_str(
                r#"{"max-idle-time":0,"authentication-timeout":0,
            "max-udp-relay-packet-size":0,"alpn":[]}"#,
            )
            .unwrap(),
        );
        assert_eq!(defaults, explicit);
        assert_ne!(defaults, empty);
        assert!(empty.alpn.is_empty());
        let server = empty.server_options(None);
        assert_eq!(server.max_idle_time, Duration::from_secs(15));
        assert_eq!(server.authentication_timeout, Duration::from_secs(1));
        assert_eq!(server.max_datagram_frame_size, 1400);
    }

    #[test]
    fn named_congestion_controller_defaults_only_when_unset() {
        let cases = [
            (None, "bbr"),
            (Some(DynValue::Null), "bbr"),
            (Some(DynValue::String(String::new())), ""),
            (
                Some(DynValue::String("bbr_meta_v2".to_owned())),
                "bbr_meta_v2",
            ),
            (Some(DynValue::String("cubic".to_owned())), "cubic"),
            (Some(DynValue::String("unknown".to_owned())), "unknown"),
        ];
        for (configured, expected) in cases {
            let mut options = IndexMap::new();
            if let Some(configured) = configured {
                options.insert("congestion-controller".to_owned(), configured);
            }
            let named = decode(&options);
            assert_eq!(named.congestion_controller, expected);
            assert_eq!(
                named.server_options(None).congestion,
                CongestionOptions::from_config(expected, 32, ""),
            );
        }
    }
}
