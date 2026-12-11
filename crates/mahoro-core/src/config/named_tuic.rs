use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_transport::shadowquic::CongestionOptions;
use mahoro_transport::tuic::server::{ServerOptions, datagram_limits};
use mahoro_transport::tuic::v4;

use super::named_tunnel::decode_text;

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
    pub(super) fn decode(fields: &StructureDecoder<'_>) -> Result<Self, String> {
        let text = |key| decode_text(fields, key, key);
        let integer = |key| {
            fields
                .get_i64_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let tokens = fields
            .get_string_slice_opt("token")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let mut alpn = fields
            .get_string_slice_opt("alpn")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        if alpn.is_empty() {
            alpn.push("h3".to_owned());
        }
        let congestion_controller = match fields.get("congestion-controller") {
            None | Some(DynValue::Null) => "bbr".to_owned(),
            Some(_) => text("congestion-controller")?,
        };
        Ok(Self {
            tokens,
            alpn,
            congestion_controller,
            max_idle_time: integer("max-idle-time")?,
            authentication_timeout: integer("authentication-timeout")?,
            max_udp_relay_packet_size: integer("max-udp-relay-packet-size")?,
            cwnd: integer("cwnd")?,
            bbr_profile: text("bbr-profile")?,
        })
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
            let named =
                NamedTuic::decode(&StructureDecoder::new_proxy_or_inbound(&options)).unwrap();
            assert_eq!(named.congestion_controller, expected);
            assert_eq!(
                named.server_options(None).congestion,
                CongestionOptions::from_config(expected, 32, ""),
            );
        }
    }
}
