//! Shared YAML proxy option parsers for TLS security layers and stream transports.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use indexmap::IndexMap;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_tls::ca::parse_fingerprint;
use mahoro_tls::client::TlsClientOptions;
use mahoro_tls::jls::{FingerprintedJlsClient, JlsClient};
use mahoro_tls::reality::{RealityClient, RealityClientConfig};
use mahoro_transport::grpc::{GrpcClient, GrpcOptions};
use mahoro_transport::h2stream::Http2Options;
use mahoro_transport::http1stream::Http1Options;
use mahoro_transport::restls::RestlsClient;
use mahoro_transport::trojan;
use mahoro_transport::ws::WsOptions;

use super::transport::ShadowTlsClient;
use super::{ClientKeyFiles, JlsTransport, StreamNetwork, TlsLayer, TlsPlugin, ech, stream_alpn};
use crate::adapter::{DirectIpPreference, ProxyType};

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct NetworkOptions {
    pub(super) interface: Option<String>,
    pub(super) routing_mark: Option<u32>,
    pub(super) ip_preference: DirectIpPreference,
}

impl NetworkOptions {
    pub(super) fn decode(decoder: &StructureDecoder<'_>) -> Result<Self, String> {
        let string = |key| {
            decoder
                .get_string_opt(key)
                .map_err(|error| error.to_string())
        };
        Ok(Self {
            interface: string("interface-name")?.filter(|value| !value.is_empty()),
            routing_mark: decoder
                .get_i64_opt("routing-mark")
                .map_err(|error| error.to_string())?
                .map(|mark| mark as u32)
                .filter(|mark| *mark != 0),
            ip_preference: DirectIpPreference::from_config(
                &string("ip-version")?.unwrap_or_default(),
            ),
        })
    }

    pub(super) fn has_socket_options(&self) -> bool {
        self.interface.is_some() || self.routing_mark.is_some()
    }

    pub(super) fn apply(&self, options: &mut mahoro_net::dialer::DialOptions) {
        if self.interface.is_some() {
            options.interface_name.clone_from(&self.interface);
        }
        options.routing_mark = self.routing_mark.or(options.routing_mark);
    }
}

pub(super) fn get_str(map: &IndexMap<String, DynValue>, key: &str) -> Option<String> {
    match map.get(key)? {
        DynValue::String(s) => Some(s.clone()),
        DynValue::Int(i) => Some(i.to_string()),
        DynValue::Uint(u) => Some(u.to_string()),
        _ => None,
    }
}

pub(super) fn get_u16(map: &IndexMap<String, DynValue>, key: &str) -> Option<u16> {
    StructureDecoder::new_proxy_or_inbound(map)
        .get_i64_opt(key)
        .ok()
        .flatten()
        .and_then(|value| u16::try_from(value).ok())
}

pub(super) fn get_bool(map: &IndexMap<String, DynValue>, key: &str, default: bool) -> bool {
    match map.get(key) {
        Some(DynValue::Bool(b)) => *b,
        Some(DynValue::String(s)) => {
            matches!(s.to_ascii_lowercase().as_str(), "true" | "1" | "yes")
        }
        _ => default,
    }
}

pub(super) fn get_str_list(map: &IndexMap<String, DynValue>, key: &str) -> Vec<String> {
    match map.get(key) {
        Some(DynValue::Seq(items)) => items
            .iter()
            .filter_map(|v| match v {
                DynValue::String(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

pub(super) fn parse_tls_opts(map: &IndexMap<String, DynValue>, server: &str) -> TlsClientOptions {
    let sni = get_str(map, "servername")
        .or_else(|| get_str(map, "sni"))
        .filter(|s| !s.is_empty())
        .or_else(|| Some(server.to_string()));
    TlsClientOptions {
        server_name: sni,
        alpn: get_str_list(map, "alpn"),
        skip_cert_verify: get_bool(map, "skip-cert-verify", false),
        fingerprint: get_str(map, "fingerprint"),
        client_fingerprint: get_str(map, "client-fingerprint"),
        ..Default::default()
    }
}

/// HTTP and SOCKS5 use Mihomo's standard TLS client, which has no browser presets.
pub(super) fn plain_tls_opts(map: &IndexMap<String, DynValue>, server: &str) -> TlsClientOptions {
    TlsClientOptions {
        client_fingerprint: None,
        ..parse_tls_opts(map, server)
    }
}

pub(super) fn parse_shadow_tls(
    fields: &StructureDecoder<'_>,
) -> Result<Option<ShadowTlsClient>, String> {
    let client = parse_shadow_tls_options(fields)?;
    if client.is_some() {
        reject_conflicting_tls_options(
            fields,
            "shadow-tls-opts",
            &[
                (
                    "restls-opts",
                    &["password", "version-hint", "restls-script"],
                ),
                ("jls-opts", &["username", "password"]),
                ("reality-opts", &["public-key"]),
            ],
        )?;
    }
    Ok(client)
}

pub(super) fn parse_shadow_tls_options(
    fields: &StructureDecoder<'_>,
) -> Result<Option<ShadowTlsClient>, String> {
    let options = match fields.get("shadow-tls-opts") {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Map(options)) => StructureDecoder::new_proxy_or_inbound(options),
        Some(_) => return Err("'shadow-tls-opts' is not a map".to_owned()),
    };
    let version = options
        .get_i64_opt("version")
        .map_err(|error| error.to_string())?
        .unwrap_or_default();
    let password = options
        .get_string_opt("password")
        .map_err(|error| error.to_string())?
        .unwrap_or_default();
    if version == 0 && password.is_empty() {
        return Ok(None);
    }
    ShadowTlsClient::new(if version == 0 { 2 } else { version }, password).map(Some)
}

fn security_mode_label(layer: &str) -> &str {
    match layer {
        "shadow-tls-opts" => "ShadowTLS",
        "restls-opts" => "Restls",
        "jls-opts" => "JLS",
        "reality-opts" => "REALITY",
        "tlsmirror-opts" => "TLSMirror",
        other => other,
    }
}

pub(super) fn reject_conflicting_tls_options(
    fields: &StructureDecoder<'_>,
    selected: &str,
    alternatives: &[(&str, &[&str])],
) -> Result<(), String> {
    let mut modes = vec![security_mode_label(selected)];
    for &(layer, keys) in alternatives {
        let other = match fields.get(layer) {
            None | Some(DynValue::Null) => continue,
            Some(DynValue::Map(options)) => StructureDecoder::new_proxy_or_inbound(options),
            Some(_) => return Err(format!("'{layer}' is not a map")),
        };
        for key in keys {
            let value = other
                .get_string_opt(key)
                .map_err(|error| error.to_string())?;
            if value.is_some_and(|value| !value.is_empty()) {
                modes.push(security_mode_label(layer));
                break;
            }
        }
    }
    if modes.len() > 1 {
        return Err(format!(
            "security modes are mutually exclusive: {}",
            modes.join(", ")
        ));
    }
    Ok(())
}

pub(super) fn parse_reality(
    fields: &StructureDecoder<'_>,
) -> Result<Option<RealityClient>, String> {
    let options = match fields.get("reality-opts") {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Map(options)) => StructureDecoder::new_proxy_or_inbound(options),
        Some(_) => return Err("'reality-opts' is not a map".to_owned()),
    };
    let text = |key| {
        options
            .get_string_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())
    };
    let public_key = text("public-key")?;
    let short_id = text("short-id")?;
    let support_x25519mlkem768 = options
        .get_bool_opt("support-x25519mlkem768")
        .map(Option::unwrap_or_default)
        .map_err(|error| error.to_string())?;
    Ok(
        RealityClientConfig::parse(&public_key, &short_id, support_x25519mlkem768)?
            .map(RealityClient::new),
    )
}

pub(super) fn parse_restls(
    fields: &StructureDecoder<'_>,
    browser_profile: bool,
) -> Result<Option<RestlsClient>, String> {
    let options = match fields.get("restls-opts") {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Map(options)) => StructureDecoder::new_proxy_or_inbound(options),
        Some(_) => return Err("'restls-opts' is not a map".to_owned()),
    };
    let text = |key| {
        options
            .get_string_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())
    };
    let (password, hint, script) = (
        text("password")?,
        text("version-hint")?,
        text("restls-script")?,
    );
    if password.is_empty() && hint.is_empty() && script.is_empty() {
        return Ok(None);
    }
    if !browser_profile {
        validate_restls_fingerprint(fields)?;
    }
    reject_conflicting_tls_options(
        fields,
        "restls-opts",
        &[
            ("jls-opts", &["username", "password"]),
            ("reality-opts", &["public-key"]),
        ],
    )?;
    RestlsClient::new(&password, &script, &hint, false).map(Some)
}

pub(super) fn restls_for_carrier(
    client: RestlsClient,
    tls: &TlsClientOptions,
    network: &StreamNetwork,
) -> Result<RestlsClient, String> {
    let mut options = tls.clone();
    if let Some(alpn) = stream_alpn(network, true) {
        options.alpn = vec![alpn.to_owned()];
    }
    client.with_browser_profile(&options)
}

pub(super) fn parse_restls_plugin(
    options: &StructureDecoder<'_>,
    fields: &StructureDecoder<'_>,
) -> Result<TlsPlugin, String> {
    let unset: Vec<_> = ["host", "password", "version-hint"]
        .into_iter()
        .filter(|key| options.get(key).is_none())
        .collect();
    if !unset.is_empty() {
        return Err(format!("'' has unset fields: {}", unset.join(", ")));
    }
    let text = |key| {
        options
            .get_string_opt(key)
            .map_err(|error| error.to_string())
    };
    let flag = |key| {
        options
            .get_bool_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())
    };
    let force_tls12 = flag("force-tls12")?;
    let client = RestlsClient::new(
        &text("password")?.unwrap_or_default(),
        &text("restls-script")?.unwrap_or_default(),
        &text("version-hint")?.unwrap_or_default(),
        force_tls12,
    )?;
    let fingerprint = text("fingerprint")?.filter(|value| !value.is_empty());
    if let Some(value) = &fingerprint {
        parse_fingerprint(value).map_err(|error| error.to_string())?;
    }
    let options = TlsClientOptions {
        server_name: Some(
            options
                .get_string("host")
                .map_err(|error| error.to_string())?,
        ),
        certificate_name: text("name-cert-verify")?.filter(|name| !name.is_empty()),
        alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
        skip_cert_verify: flag("skip-cert-verify")?,
        client_fingerprint: fields
            .get_string_opt("client-fingerprint")
            .map_err(|error| error.to_string())?,
        fingerprint,
        ..TlsClientOptions::default()
    };
    let client = client.with_plugin_browser_profile(&options)?;
    Ok(TlsPlugin {
        layer: TlsLayer::Restls(client),
        options,
        key_files: None,
    })
}

pub(super) fn parse_shadow_tls_plugin(
    options: &StructureDecoder<'_>,
    fields: &StructureDecoder<'_>,
    home: &Path,
) -> Result<TlsPlugin, String> {
    let text = |key| {
        options
            .get_string_opt(key)
            .map_err(|error| error.to_string())
    };
    if options.get("host").is_none() {
        return Err("'' has unset fields: host".to_owned());
    }
    let version = options
        .get_i64_opt("version")
        .map_err(|error| error.to_string())?
        .unwrap_or(2);
    let client = ShadowTlsClient::new(version, text("password")?.unwrap_or_default())?;
    let alpn = parse_alpn(options)?.unwrap_or_else(|| vec!["h2".to_owned(), "http/1.1".to_owned()]);
    let mut tls = TlsClientOptions {
        server_name: text("host")?,
        certificate_name: text("name-cert-verify")?.filter(|name| !name.is_empty()),
        alpn,
        skip_cert_verify: options
            .get_bool_opt("skip-cert-verify")
            .map_err(|error| error.to_string())?
            .unwrap_or_default(),
        fingerprint: text("fingerprint")?,
        client_fingerprint: fields
            .get_string_opt("client-fingerprint")
            .map_err(|error| error.to_string())?,
        ..TlsClientOptions::default()
    };
    let key_files = ClientKeyFiles::configure(
        &mut tls,
        home,
        text("certificate")?,
        text("private-key")?,
        "ShadowTLS",
    )?;
    Ok(TlsPlugin {
        layer: TlsLayer::ShadowTls(client),
        options: tls,
        key_files,
    })
}

pub(super) fn parse_proxy_jls(
    fields: &StructureDecoder<'_>,
    server: &str,
    carrier_alpn: Option<&str>,
    proxy_type: ProxyType,
) -> Result<Option<TlsLayer>, String> {
    let options = match fields.get("jls-opts") {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Map(options)) => StructureDecoder::new_proxy_or_inbound(options),
        Some(_) => return Err("'jls-opts' is not a map".to_owned()),
    };
    let text = |key| {
        options
            .get_string_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())
    };
    let (username, password) = (text("username")?, text("password")?);
    if username.is_empty() && password.is_empty() {
        return Ok(None);
    }
    reject_conflicting_tls_options(fields, "jls-opts", &[("reality-opts", &["public-key"])])?;
    let sni_key = if matches!(proxy_type, ProxyType::Vmess | ProxyType::Vless) {
        "servername"
    } else {
        "sni"
    };
    let sni = fields
        .get_string_opt(sni_key)
        .map_err(|error| error.to_string())?
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| server.to_owned());
    let configured_alpn = fields
        .get_string_slice_opt("alpn")
        .map_err(|error| error.to_string())?;
    let alpn = carrier_alpn
        .map(|protocol| vec![protocol.to_owned()])
        .or(configured_alpn)
        .or_else(|| {
            (proxy_type == ProxyType::Trojan).then(|| {
                trojan::DEFAULT_ALPN
                    .iter()
                    .copied()
                    .map(str::to_owned)
                    .collect()
            })
        });
    parse_jls_transport(sni, &username, &password, alpn, fields)
        .map(TlsLayer::Jls)
        .map(Some)
}

fn parse_jls_transport(
    sni: String,
    username: &str,
    password: &str,
    alpn: Option<Vec<String>>,
    fields: &StructureDecoder<'_>,
) -> Result<JlsTransport, String> {
    if let Some(profile) = fields
        .get_string_opt("client-fingerprint")
        .map_err(|error| error.to_string())?
        .filter(|profile| mahoro_tls::fingerprint::supported(profile))
    {
        FingerprintedJlsClient::new(&sni, username, password, alpn, profile)
            .map(JlsTransport::Fingerprinted)
    } else {
        JlsClient::new(sni, username, password, alpn).map(JlsTransport::Standard)
    }
}

pub(super) fn v2ray_tls_host<'a>(network: &'a StreamNetwork, server: &'a str) -> &'a str {
    match network {
        StreamNetwork::Ws(ws) | StreamNetwork::HttpUpgrade(ws) if !ws.host.is_empty() => &ws.host,
        _ => server,
    }
}

pub(super) fn parse_v2ray_jls(
    fields: &StructureDecoder<'_>,
    host: &str,
    carrier_alpn: Option<&str>,
    proxy_type: ProxyType,
) -> Result<Option<TlsLayer>, String> {
    if let Some(DynValue::Map(options)) = fields.get("jls-opts") {
        let options = StructureDecoder::new_proxy_or_inbound(options);
        let unset: Vec<_> = ["password", "username"]
            .into_iter()
            .filter(|key| options.get(key).is_none())
            .collect();
        if !unset.is_empty() {
            return Err(format!("'jls-opts' has unset fields: {}", unset.join(", ")));
        }
    }
    parse_proxy_jls(fields, host, carrier_alpn, proxy_type)
}

pub(super) fn parse_jls_plugin(
    options: &StructureDecoder<'_>,
    fields: &StructureDecoder<'_>,
) -> Result<JlsTransport, String> {
    let text = |key| {
        options
            .get_string_opt(key)
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())
    };
    parse_jls_transport(
        text("host")?,
        &text("username")?,
        &text("password")?,
        parse_alpn(options)?,
        fields,
    )
}

pub(super) fn parse_alpn(options: &StructureDecoder<'_>) -> Result<Option<Vec<String>>, String> {
    if !matches!(
        options.get("alpn"),
        None | Some(DynValue::Null | DynValue::Seq(_))
    ) {
        return Err("'alpn' is not a slice".to_owned());
    }
    options
        .get_string_slice_opt("alpn")
        .map_err(|error| error.to_string())
}

fn validate_restls_fingerprint(fields: &StructureDecoder<'_>) -> Result<(), String> {
    let fingerprint = fields
        .get_string_opt("client-fingerprint")
        .map_err(|error| error.to_string())?;
    if matches!(
        fingerprint.as_deref(),
        Some("chrome" | "firefox" | "safari" | "ios")
    ) {
        return Err("requested Restls client fingerprint is unavailable".to_owned());
    }
    Ok(())
}

pub(super) fn configured_browser_fingerprint(
    fields: &StructureDecoder<'_>,
) -> Result<bool, String> {
    let fingerprint = fields
        .get_string_opt("client-fingerprint")
        .map_err(|error| error.to_string())?;
    Ok(matches!(
        fingerprint.as_deref(),
        Some(
            "chrome"
                | "firefox"
                | "safari"
                | "ios"
                | "android"
                | "edge"
                | "360"
                | "qq"
                | "random"
                | "chrome120"
                | "firefox120"
                | "safari16"
                | "chrome_psk"
                | "chrome_psk_shuffle"
                | "chrome_padding_psk_shuffle"
                | "chrome_pq"
                | "chrome_pq_psk"
                | "randomized"
        )
    ))
}

pub(super) fn parse_v2ray_tls_opts(
    map: &IndexMap<String, DynValue>,
    server: &str,
    network: &StreamNetwork,
) -> Result<Option<TlsClientOptions>, String> {
    let ech = ech::parse(map.get("ech-opts"))?;
    if !get_bool(map, "tls", false) {
        return Ok(None);
    }
    let mut tls = if ech.is_some()
        && let StreamNetwork::Ws(ws) | StreamNetwork::HttpUpgrade(ws) = network
    {
        let host = if ws.host.is_empty() { server } else { &ws.host };
        let mut tls = parse_tls_opts(map, host);
        tls.alpn = vec!["http/1.1".to_owned()];
        tls
    } else {
        parse_tls_opts(map, server)
    };
    if matches!(network, StreamNetwork::Grpc { .. }) {
        tls.server_name = Some(
            get_str(map, "servername")
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| server.to_owned()),
        );
    }
    tls.ech = ech;
    Ok(Some(tls))
}

/// Matches the cover handshake Mihomo's `StreamTLSConn` builds for VLESS ShadowTLS.
pub(super) fn configure_vless_shadow_tls(
    fields: &StructureDecoder<'_>,
    home: &Path,
    tls: &mut TlsClientOptions,
    host: String,
) -> Result<Option<ClientKeyFiles>, String> {
    let text = |key| {
        fields
            .get_string_opt(key)
            .map(|value| value.filter(|text| !text.is_empty()))
            .map_err(|error| error.to_string())
    };
    tls.server_name = text("servername")?.or(Some(host));
    tls.certificate_name = text("name-cert-verify")?;
    tls.alpn = fields
        .get_string_slice_opt("alpn")
        .map_err(|error| error.to_string())?
        .unwrap_or_else(|| vec!["h2".to_owned(), "http/1.1".to_owned()]);
    ClientKeyFiles::configure(
        tls,
        home,
        text("certificate")?,
        text("private-key")?,
        "ShadowTLS",
    )
}

pub(super) fn configure_gun_tls(
    fields: &StructureDecoder<'_>,
    home: &Path,
    tls: &mut TlsClientOptions,
) -> Result<Option<ClientKeyFiles>, String> {
    let text = |key| {
        fields
            .get_string_opt(key)
            .map_err(|error| error.to_string())
    };
    tls.certificate_name = text("name-cert-verify")?.filter(|name| !name.is_empty());
    ClientKeyFiles::configure(
        tls,
        home,
        text("certificate")?,
        text("private-key")?,
        "gRPC",
    )
}

pub(super) fn parse_stream_network(
    map: &IndexMap<String, DynValue>,
    server: &str,
) -> Result<StreamNetwork, String> {
    let net = get_str(map, "network")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let parse_ws_opts = || -> Result<WsOptions, String> {
        let mut opts = WsOptions {
            path: "/".to_string(),
            host: server.to_string(),
            ..Default::default()
        };
        if let Some(DynValue::Map(ws_map)) = map.get("ws-opts") {
            if let Some(p) = get_str(ws_map, "path") {
                opts.path = p;
            }
            if let Some(DynValue::Map(hdrs)) = ws_map.get("headers") {
                for (k, v) in hdrs {
                    if let DynValue::String(val) = v {
                        if k.eq_ignore_ascii_case("host") {
                            if !val.is_empty() {
                                opts.host.clone_from(val);
                            }
                        } else {
                            opts.headers.push((k.clone(), val.clone()));
                        }
                    }
                }
            }
            opts.early_data_header = get_str(ws_map, "early-data-header-name");
            let decoder = StructureDecoder::new_weak(ws_map);
            opts.max_early_data = decoder
                .get_i64_opt("max-early-data")
                .map_err(|error| error.to_string())?
                .and_then(|size| usize::try_from(size).ok())
                .unwrap_or_default();
            opts.httpupgrade_fast_open = decoder
                .get_bool_opt("v2ray-http-upgrade-fast-open")
                .map_err(|error| error.to_string())?
                .unwrap_or_default();
        }
        opts.apply_early_data_query();
        Ok(opts)
    };

    let v2ray_upgrade = match map.get("ws-opts") {
        Some(DynValue::Map(options)) => get_bool(options, "v2ray-http-upgrade", false),
        _ => false,
    };
    match net.as_str() {
        "ws" if v2ray_upgrade => parse_ws_opts().map(StreamNetwork::HttpUpgrade),
        "ws" => parse_ws_opts().map(StreamNetwork::Ws),
        "httpupgrade" => parse_ws_opts().map(StreamNetwork::HttpUpgrade),
        _ => Ok(StreamNetwork::Tcp),
    }
}

pub(super) fn parse_v2ray_stream_network(
    map: &IndexMap<String, DynValue>,
    server: &str,
    port: u16,
    default_ws_host: &str,
) -> Result<StreamNetwork, String> {
    match get_str(map, "network")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "http" => return parse_http1_options(map.get("http-opts")).map(StreamNetwork::Http1),
        "h2" => {}
        "grpc" => {
            let authority = get_str(map, "servername")
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| {
                    Metadata {
                        host: server.to_owned(),
                        dst_port: port,
                        ..Default::default()
                    }
                    .remote_address()
                });
            return parse_grpc_network(map, authority);
        }
        _ => return parse_stream_network(map, default_ws_host),
    }
    let options = match map.get("h2-opts") {
        Some(DynValue::Map(fields)) => {
            if !matches!(
                fields.get("host"),
                None | Some(DynValue::Null | DynValue::Seq(_))
            ) {
                return Err("'h2-opts.host' is not a slice".to_owned());
            }
            let decoder = StructureDecoder::new_weak(fields);
            Http2Options {
                hosts: decoder
                    .get_string_slice_opt("host")
                    .map_err(|error| error.to_string())?
                    .unwrap_or_default(),
                path: decoder
                    .get_string_opt("path")
                    .map_err(|error| error.to_string())?
                    .unwrap_or_default(),
            }
        }
        Some(DynValue::Null) | None => Http2Options::default(),
        Some(_) => return Err("h2-opts must be a mapping".to_owned()),
    };
    Ok(StreamNetwork::Http2(options))
}

pub(super) fn parse_grpc_network(
    map: &IndexMap<String, DynValue>,
    authority: String,
) -> Result<StreamNetwork, String> {
    let options = match map.get("grpc-opts") {
        Some(DynValue::Map(fields)) => {
            let decoder = StructureDecoder::new_weak(fields);
            let string = |key| {
                decoder
                    .get_string_opt(key)
                    .map(|value| value.unwrap_or_default())
                    .map_err(|error| error.to_string())
            };
            let number = |key| {
                decoder
                    .get_i64_opt(key)
                    .map(|value| value.unwrap_or_default())
                    .map_err(|error| error.to_string())
            };
            GrpcOptions {
                service_name: string("grpc-service-name")?,
                user_agent: string("grpc-user-agent")?,
                ping_interval: Duration::from_nanos(
                    number("ping-interval")?
                        .saturating_mul(1_000_000_000)
                        .max(0) as u64,
                ),
                max_connections: number("max-connections")?,
                min_streams: number("min-streams")?,
                max_streams: number("max-streams")?,
            }
        }
        Some(DynValue::Null) | None => GrpcOptions::default(),
        Some(_) => return Err("grpc-opts must be a mapping".to_owned()),
    };
    Ok(StreamNetwork::Grpc {
        client: Arc::new(GrpcClient::new(options)),
        authority,
    })
}

fn parse_http1_options(options: Option<&DynValue>) -> Result<Http1Options, String> {
    let fields = match options {
        Some(DynValue::Map(fields)) => fields,
        None | Some(DynValue::Null) => return Ok(Http1Options::default()),
        Some(_) => return Err("http-opts must be a mapping".to_owned()),
    };
    let decoder = StructureDecoder::new_weak(fields);
    let method = decoder
        .get_string_opt("method")
        .map_err(|error| error.to_string())?
        .unwrap_or_default();
    if !matches!(
        fields.get("path"),
        None | Some(DynValue::Null | DynValue::Seq(_))
    ) {
        return Err("'http-opts.path' is not a slice".to_owned());
    }
    let paths = decoder
        .get_string_slice_opt("path")
        .map_err(|error| error.to_string())?
        .unwrap_or_default();
    let mut headers = Vec::new();
    match fields.get("headers") {
        Some(DynValue::Map(values)) => {
            let decoder = StructureDecoder::new_weak(values);
            for (key, value) in values {
                match value {
                    DynValue::Null => {
                        return Err(format!("filed http-opts.headers[{key}] invalid"));
                    }
                    DynValue::Seq(_) => {}
                    _ => return Err(format!("'http-opts.headers[{key}]' is not a slice")),
                }
                let choices = decoder
                    .get_string_slice_opt(key)
                    .map_err(|error| error.to_string())?
                    .unwrap_or_default();
                headers.push((key.clone(), choices));
            }
        }
        None | Some(DynValue::Null) => {}
        Some(_) => return Err("http-opts.headers must be a mapping".to_owned()),
    }
    Ok(Http1Options {
        method,
        paths,
        headers,
    })
}
