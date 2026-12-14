use std::net::IpAddr;
use std::time::Duration;

use mahoro_common::structure::StructureDecoder;
use mahoro_transport::shadowquic::{
    CongestionOptions, ServerBandwidth, ServerOptions, parse_version_labels,
};

use super::diagnostic;
use super::named_proxy::transport_options;
use super::named_tunnel::{
    collect_error, decode_flag, decode_int, decode_int_or, decode_string_list, decode_text,
    decode_text_or,
};
use super::split_tunnel_address;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedShadowQuic {
    pub upstream: String,
    pub proxy: String,
    upstream_sni: String,
    rate_limit: u64,
    alpn: Vec<String>,
    version_labels: Option<Vec<String>>,
    zero_rtt: bool,
    congestion_controller: String,
    up: String,
    down: String,
    ignore_client_bandwidth: bool,
    max_idle_time: i64,
    max_datagram_size: i64,
    stream_window: i64,
    connection_window: i64,
    disable_mtu_discovery: bool,
    cwnd: i64,
    bbr_profile: String,
}

impl NamedShadowQuic {
    pub(super) fn decode(fields: &StructureDecoder<'_>, errors: &mut Vec<String>) -> Self {
        let upstream = transport_options::decode(
            fields.get("jls-upstream"),
            "jls-upstream",
            &["addr"],
            |nested| {
                (
                    nested.text("addr"),
                    nested.text("sni"),
                    nested.text("proxy"),
                    nested.uint("rate-limit"),
                )
            },
        );
        let (upstream, upstream_sni, proxy, rate_limit) =
            collect_error(errors, upstream).unwrap_or_default();
        Self {
            upstream,
            upstream_sni,
            proxy,
            rate_limit,
            alpn: collect_error(errors, decode_string_list(fields, "alpn"))
                .unwrap_or_else(|| vec!["h3".to_owned()]),
            version_labels: collect_error(errors, decode_string_list(fields, "quic-versions")),
            zero_rtt: collect_error(errors, decode_flag(fields, "zero-rtt", true)),
            congestion_controller: collect_error(
                errors,
                decode_text_or(
                    fields,
                    "congestion-controller",
                    "congestion-controller",
                    "bbr",
                ),
            ),
            up: collect_error(errors, decode_text(fields, "up", "up")),
            down: collect_error(errors, decode_text(fields, "down", "down")),
            ignore_client_bandwidth: collect_error(
                errors,
                decode_flag(fields, "ignore-client-bandwidth", false),
            ),
            max_idle_time: collect_error(errors, decode_int_or(fields, "max-idle-time", 30_000)),
            max_datagram_size: collect_error(
                errors,
                decode_int_or(fields, "max-datagram-frame-size", 1400),
            ),
            stream_window: collect_error(errors, decode_int(fields, "recv-window-conn")),
            connection_window: collect_error(errors, decode_int(fields, "recv-window")),
            disable_mtu_discovery: collect_error(
                errors,
                decode_flag(fields, "disable-mtu-discovery", false),
            ),
            cwnd: collect_error(errors, decode_int(fields, "cwnd")),
            bbr_profile: collect_error(errors, decode_text(fields, "bbr-profile", "bbr-profile")),
        }
    }

    /// Resolves the listener's QUIC versions when the daemon starts it.
    pub fn server_options(&self) -> Result<ServerOptions, String> {
        if self.upstream.trim().is_empty() {
            return Err("shadowquic: jls-upstream.addr is required".to_owned());
        }
        let versions = parse_version_labels(self.version_labels.as_deref().unwrap_or_default())
            .map_err(|label| {
                format!(
                    "unsupported QUIC version {} (supported: v1, v2)",
                    diagnostic::quote(label)
                )
            })?;
        // Apply runtime defaults here. Reload equality uses the original listener
        // fields, even when different controller names select the same algorithm.
        let cwnd = if self.cwnd == 0 { 32 } else { self.cwnd };
        let mut server = ServerOptions {
            alpn: if self.alpn.is_empty() {
                vec!["h3".to_owned()]
            } else {
                self.alpn.clone()
            },
            versions,
            zero_rtt: self.zero_rtt,
            max_idle_time: Duration::from_millis(if self.max_idle_time <= 0 {
                30_000
            } else {
                self.max_idle_time as u64
            }),
            // The Go listener converts its signed fields to uint64 before QUIC
            // limits the largest advertised flow-control window.
            stream_window: (self.stream_window as u64).min((1 << 62) - 1),
            connection_window: (self.connection_window as u64).min((1 << 62) - 1),
            max_datagram_size: if self.max_datagram_size == 0 {
                1400
            } else {
                self.max_datagram_size
            },
            disable_mtu_discovery: self.disable_mtu_discovery,
            congestion: CongestionOptions::from_config(
                &self.congestion_controller,
                cwnd,
                &self.bbr_profile,
            ),
            bandwidth: ServerBandwidth::from_config(
                &self.up,
                &self.down,
                self.ignore_client_bandwidth,
                cwnd,
                &self.bbr_profile,
            ),
            upstream_sni: self.upstream_sni.clone(),
            rate_limit: self.rate_limit,
        };
        if server.upstream_sni.is_empty() {
            let host = split_tunnel_address(&self.upstream)
                .map_or(self.upstream.as_str(), |(host, _)| host);
            if !host.contains(':') && host.parse::<IpAddr>().is_err() {
                server.upstream_sni = host.to_owned();
            }
        }
        Ok(server)
    }
}

#[cfg(test)]
mod tests {
    use mahoro_transport::shadowquic::CongestionOptions;

    use crate::config::parse_and_validate;

    #[test]
    fn typed_listener_defaults_are_separate_from_runtime_fallbacks() {
        let parse = |extra: &str| {
            let yaml = format!(
                "listeners:\n  - name: local\n    type: shadowquic\n    jls-upstream: {{addr: 'localhost:9', rate-limit: -1}}\n{extra}"
            );
            parse_and_validate(yaml.as_bytes()).unwrap().named_proxy[0]
                .shadowquic
                .clone()
                .unwrap()
        };
        let defaults = parse("");
        let explicit =
            parse("    max-idle-time: '0x7530'\n    max-datagram-frame-size: 1400\n    alpn: [h3]");
        let empty = parse("    max-idle-time: 0\n    max-datagram-frame-size: 0\n    alpn: []");
        assert_eq!(defaults, explicit);
        assert_ne!(defaults, empty);
        let server = defaults.server_options().unwrap();
        assert_eq!(server, empty.server_options().unwrap());
        assert_eq!(server.rate_limit, u64::MAX);
        let signed = parse(
            "    recv-window-conn: '-1'\n    recv-window: '0x20000'\n    max-datagram-frame-size: -1",
        );
        let server = signed.server_options().unwrap();
        assert_eq!(server.stream_window, (1 << 62) - 1);
        assert_eq!(server.connection_window, 0x20000);
        assert_eq!(server.max_datagram_size, -1);
    }

    #[test]
    fn named_shadowquic_uses_bbr_for_an_omitted_or_null_controller() {
        let base = r#"
listeners:
  - name: fixture
    type: shadowquic
    jls-upstream: {addr: "127.0.0.1:9"}
    cwnd: 96
"#;
        for (value, controller) in [
            (None, "bbr"),
            (Some("null"), "bbr"),
            (Some("bbr"), "bbr"),
            (Some("\"\""), ""),
            (Some("unknown"), "unknown"),
            (Some("cubic"), "cubic"),
        ] {
            let mut config = base.to_owned();
            if let Some(value) = value {
                config.push_str(&format!("    congestion-controller: {value}\n"));
            }
            let config = parse_and_validate(config.as_bytes()).unwrap();
            let listener = config.named_proxy[0].shadowquic.as_ref().unwrap();
            assert_eq!(
                listener.server_options().unwrap().congestion,
                CongestionOptions::from_config(controller, 96, ""),
                "{value:?}",
            );
        }
    }
}
