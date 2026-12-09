use std::net::IpAddr;
use std::time::Duration;

use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_transport::shadowquic::{ServerBandwidth, ServerOptions, parse_versions};

use super::named_tunnel::{decode_flag, decode_text, go_kind};
use super::split_tunnel_address;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedShadowQuic {
    pub server: ServerOptions,
    pub upstream: String,
    pub proxy: String,
    pub unsupported_options: bool,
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
        let congestion = text("congestion-controller")?;
        let bandwidth = ServerBandwidth::from_config(
            &text("up")?,
            &text("down")?,
            decode_flag(fields, "ignore-client-bandwidth", false)?,
        );
        let unsupported_options =
            !bandwidth.supported() || matches!(congestion.as_str(), "bbr" | "bbr_meta_v2");
        let cwnd = fields
            .get_i64_opt("cwnd")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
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
                zero_rtt: decode_flag(fields, "zero-rtt", false)?,
                max_idle_time: Duration::from_millis(unsigned("max-idle-time", 30_000)?),
                stream_window: unsigned("recv-window-conn", 15 * 1024 * 1024 / 10)?,
                connection_window: unsigned("recv-window", 64 * 1024 * 1024 / 10)?,
                max_datagram_size: unsigned("max-datagram-frame-size", 1400)?,
                disable_mtu_discovery: decode_flag(fields, "disable-mtu-discovery", false)?,
                new_reno: congestion == "new_reno",
                bbr_meta_v1: (congestion == "bbr_meta_v1").then_some(cwnd),
                bandwidth,
                upstream_sni,
                rate_limit,
            },
            upstream,
            proxy,
            unsupported_options,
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
