use std::net::IpAddr;
use std::time::Duration;

use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_transport::shadowquic::{
    CongestionOptions, ServerBandwidth, ServerOptions, parse_versions,
};

use super::named_tunnel::{decode_flag, decode_text, go_kind};
use super::split_tunnel_address;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedShadowQuic {
    pub server: ServerOptions,
    pub upstream: String,
    pub proxy: String,
}

impl NamedShadowQuic {
    pub(super) fn decode(fields: &StructureDecoder<'_>) -> Result<Self, String> {
        let upstream_fields = match fields.get("jls-upstream") {
            Some(DynValue::Map(upstream)) => StructureDecoder::new_proxy_or_inbound(upstream),
            None | Some(DynValue::Null) => StructureDecoder::new_proxy_or_inbound(&EMPTY_FIELDS),
            value => {
                return Err(format!(
                    "'jls-upstream' expected a map, got '{}'",
                    go_kind(value)
                ));
            }
        };
        let upstream = decode_text(&upstream_fields, "addr", "jls-upstream.addr")?;
        let proxy = decode_text(&upstream_fields, "proxy", "jls-upstream.proxy")?;
        let sni = decode_text(&upstream_fields, "sni", "jls-upstream.sni")?;
        let rate_limit = upstream_fields
            .get_u64_opt("rate-limit")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let unsigned = |key, default| {
            fields
                .get_u64_opt(key)
                .map(|value| value.filter(|value| *value != 0).unwrap_or(default))
                .map_err(|error| error.to_string())
        };
        let text = |key| decode_text(fields, key, key);
        let mut alpn = strings(fields, "alpn")?;
        if alpn.is_empty() {
            alpn.push("h3".to_owned());
        }
        let versions = parse_versions(&strings(fields, "quic-versions")?)?;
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
        let upstream_sni = if sni.is_empty() {
            let host = split_tunnel_address(&upstream).map_or(upstream.as_str(), |(host, _)| host);
            if host.contains(':') || host.parse::<IpAddr>().is_ok() {
                String::new()
            } else {
                host.to_owned()
            }
        } else {
            sni
        };
        Ok(Self {
            server: ServerOptions {
                alpn,
                versions,
                zero_rtt: decode_flag(fields, "zero-rtt", true)?,
                max_idle_time: Duration::from_millis(unsigned("max-idle-time", 30_000)?),
                stream_window: unsigned("recv-window-conn", 0)?,
                connection_window: unsigned("recv-window", 0)?,
                max_datagram_size: unsigned("max-datagram-frame-size", 1400)?,
                disable_mtu_discovery: decode_flag(fields, "disable-mtu-discovery", false)?,
                congestion: CongestionOptions::from_config(&congestion, cwnd, &profile),
                bandwidth,
                upstream_sni,
                rate_limit,
            },
            upstream,
            proxy,
        })
    }
}

static EMPTY_FIELDS: std::sync::LazyLock<indexmap::IndexMap<String, DynValue>> =
    std::sync::LazyLock::new(indexmap::IndexMap::new);

fn strings(fields: &StructureDecoder<'_>, key: &str) -> Result<Vec<String>, String> {
    fields
        .get_string_slice_opt(key)
        .map(Option::unwrap_or_default)
        .map_err(|error| error.to_string())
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
