use std::net::IpAddr;
use std::time::Duration;

use mahoro_common::structure::{DynValue, StructureDecoder, parse_go_uint};
use mahoro_transport::shadowquic::{
    CongestionOptions, ServerBandwidth, ServerOptions, parse_version_labels,
};

use super::diagnostic;
use super::named_tunnel::{collect_error, decode_flag, decode_string_list, decode_text, go_kind};
use super::split_tunnel_address;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedShadowQuic {
    server: ServerOptions,
    version_labels: Option<Vec<String>>,
    pub upstream: String,
    pub proxy: String,
}

impl NamedShadowQuic {
    pub(super) fn decode(
        fields: &StructureDecoder<'_>,
        errors: &mut Vec<String>,
    ) -> Result<Self, String> {
        let upstream_config = fields.get("jls-upstream");
        let upstream_fields = match upstream_config {
            Some(DynValue::Map(upstream)) => StructureDecoder::new_proxy_or_inbound(upstream),
            None | Some(DynValue::Null) => StructureDecoder::new_proxy_or_inbound(&EMPTY_FIELDS),
            value => {
                return Err(format!(
                    "'jls-upstream' expected a map, got '{}'",
                    go_kind(value)
                ));
            }
        };
        let mut upstream_errors = Vec::new();
        let upstream = collect_error(
            &mut upstream_errors,
            decode_text(&upstream_fields, "addr", "jls-upstream.addr"),
        );
        let sni = collect_error(
            &mut upstream_errors,
            decode_text(&upstream_fields, "sni", "jls-upstream.sni"),
        );
        let proxy = collect_error(
            &mut upstream_errors,
            decode_text(&upstream_fields, "proxy", "jls-upstream.proxy"),
        );
        let rate_limit = collect_error(&mut upstream_errors, decode_rate_limit(&upstream_fields));
        if matches!(upstream_config, Some(DynValue::Map(_)))
            && upstream_fields.get("addr").is_none()
        {
            upstream_errors.push("'jls-upstream' has unset fields: addr".to_owned());
        }
        if !upstream_errors.is_empty() {
            errors.push(
                diagnostic::format_without_arguments(&upstream_errors.join(",")).into_owned(),
            );
        }
        let unsigned = |key, default| {
            fields
                .get_u64_opt(key)
                .map(|value| value.filter(|value| *value != 0).unwrap_or(default))
                .map_err(|error| error.to_string())
        };
        let text = |key| decode_text(fields, key, key);
        let alpn = collect_error(errors, decode_string_list(fields, "alpn"))
            .unwrap_or_else(|| vec!["h3".to_owned()]);
        let version_labels = collect_error(errors, decode_string_list(fields, "quic-versions"));
        let congestion = match fields.get("congestion-controller") {
            None | Some(DynValue::Null) => "bbr".to_owned(),
            Some(_) => text("congestion-controller")?,
        };
        let cwnd = fields
            .get_i64_opt("cwnd")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let profile = text("bbr-profile")?;
        let bandwidth = ServerBandwidth::from_config(
            &text("up")?,
            &text("down")?,
            decode_flag(fields, "ignore-client-bandwidth", false)?,
            cwnd,
            &profile,
        );
        Ok(Self {
            server: ServerOptions {
                alpn,
                versions: Vec::new(),
                zero_rtt: decode_flag(fields, "zero-rtt", true)?,
                max_idle_time: Duration::from_millis(unsigned("max-idle-time", 30_000)?),
                stream_window: unsigned("recv-window-conn", 0)?,
                connection_window: unsigned("recv-window", 0)?,
                max_datagram_size: fields
                    .get_i64_opt("max-datagram-frame-size")
                    .map_err(|error| error.to_string())?
                    .filter(|value| *value != 0)
                    .unwrap_or(1400),
                disable_mtu_discovery: decode_flag(fields, "disable-mtu-discovery", false)?,
                congestion: CongestionOptions::from_config(&congestion, cwnd, &profile),
                bandwidth,
                // Compare the configured name on reload, before applying its default.
                upstream_sni: sni,
                rate_limit,
            },
            version_labels,
            upstream,
            proxy,
        })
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
        let mut server = self.server.clone();
        server.versions = versions;
        // An explicit empty list still uses h3, but differs for listener reload equality.
        if server.alpn.is_empty() {
            server.alpn.push("h3".to_owned());
        }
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

static EMPTY_FIELDS: std::sync::LazyLock<indexmap::IndexMap<String, DynValue>> =
    std::sync::LazyLock::new(indexmap::IndexMap::new);

fn decode_rate_limit(fields: &StructureDecoder<'_>) -> Result<u64, String> {
    let value = fields.get("rate-limit");
    if let Some(DynValue::String(value)) = value {
        return parse_go_uint(value).map_err(|reason| {
            format!(
                "cannot parse 'jls-upstream.rate-limit' as int: strconv.ParseUint: parsing {}: {reason}",
                diagnostic::quote(value),
            )
        });
    }
    fields
        .get_u64_opt("rate-limit")
        .map(Option::unwrap_or_default)
        .map_err(|_| {
            format!(
                "'jls-upstream.rate-limit' expected type 'uint64', got unconvertible type '{}'",
                go_kind(value),
            )
        })
}

#[cfg(test)]
mod tests {
    use mahoro_transport::shadowquic::CongestionOptions;

    use crate::config::parse_and_validate;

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
                listener.server.congestion,
                CongestionOptions::from_config(controller, 96, ""),
                "{value:?}",
            );
        }
    }
}
