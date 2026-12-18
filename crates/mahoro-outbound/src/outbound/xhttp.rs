//! VLESS over XHTTP (`network: xhttp`).

use std::fmt;
use std::io;
use std::net::Ipv6Addr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use indexmap::IndexMap;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_net::dialer::DEFAULT_TCP_TIMEOUT;
use mahoro_tls::client::TlsClientOptions;
use mahoro_transport::xhttp::{
    self, Config, DialFn, DialQuicFn, Dialed, HttpVersion, MakeTransport, QuicDialed, ReuseConfig,
    ReuseSet, Side, Transport,
};
use quinn_jls::ClientConfig;
use quinn_jls::crypto::rustls::{QuicClientConfig, mihomo_quic_provider};

use super::{
    ClientKeyFiles, StreamNetwork, StreamTls, TlsLayer, VlessAdapter, configure_vless_shadow_tls,
    dial_server_with_alpn, ech, get_bool, get_str, get_str_list, get_u16, parse_reality,
    parse_restls, parse_shadow_tls_options, parse_v2ray_jls, parse_v2ray_tls_opts, quic_socket,
};
use crate::adapter::{
    BoxedStream, DialContext, DirectIpPreference, PooledDialContext, ProxyType,
    resolve_direct_udp_target, with_remote_ip,
};

/// Proxy keys that `download-settings` can override for the download connection.
const DOWNLOAD_PROXY_KEYS: [&str; 16] = [
    "server",
    "port",
    "tls",
    "alpn",
    "ech-opts",
    "shadow-tls-opts",
    "restls-opts",
    "jls-opts",
    "reality-opts",
    "skip-cert-verify",
    "name-cert-verify",
    "fingerprint",
    "certificate",
    "private-key",
    "servername",
    "client-fingerprint",
];

/// Other security layers in reference order, each with the keys that enable it.
const SECURITY_MODES: [(&str, &str, &[&str]); 3] = [
    (
        "restls-opts",
        "Restls",
        &["password", "version-hint", "restls-script"],
    ),
    ("jls-opts", "JLS", &["username", "password"]),
    ("reality-opts", "REALITY", &["public-key"]),
];

pub struct Network {
    client: xhttp::Client,
    upload: Arc<Route>,
    download: Option<Arc<Route>>,
    reuse: Mutex<Option<(PooledDialContext, Arc<ReuseSet>)>>,
}

impl fmt::Debug for Network {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpNetwork")
            .field("mode", &self.client.mode())
            .field("upload", &self.upload)
            .field("download", &self.download)
            .finish_non_exhaustive()
    }
}

struct Route {
    server: String,
    port: u16,
    tls: Option<CarrierTls>,
    version: HttpVersion,
    keep_alive_secs: i64,
    h2_receive_window: u32,
    /// Address family choice for HTTP/3, which resolves the server itself.
    ip_preference: DirectIpPreference,
}

const MAX_H2_RECEIVE_WINDOW: i64 = (1i64 << 31) - 1;

fn validate_h2_receive_window(value: i64, field: &str) -> Result<u32, String> {
    if !(0..=MAX_H2_RECEIVE_WINDOW).contains(&value) {
        return Err(format!(
            "xhttp {field} must be between 0 and 2147483647 bytes"
        ));
    }
    Ok(value as u32)
}

impl fmt::Debug for Route {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpRoute")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("tls", &self.tls.is_some())
            .field("version", &self.version)
            .finish()
    }
}

struct CarrierTls {
    options: TlsClientOptions,
    layer: Arc<TlsLayer>,
    files: Option<ClientKeyFiles>,
}

/// The Host header Go derives when `host` is empty: the server name, else the server, with
/// IPv6 literals bracketed.
fn default_host(server_name: Option<String>, server: &str) -> String {
    let host = server_name
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| server.to_owned());
    if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host
    }
}

fn options_map<'a>(
    value: Option<&'a DynValue>,
    name: &str,
) -> Result<Option<&'a IndexMap<String, DynValue>>, String> {
    match value {
        None | Some(DynValue::Null) => Ok(None),
        Some(DynValue::Map(map)) => Ok(Some(map)),
        Some(_) => Err(format!("'{name}' is not a map")),
    }
}

pub(super) fn version_tls(mut options: TlsClientOptions, version: HttpVersion) -> TlsClientOptions {
    match version {
        HttpVersion::Http2 => options.alpn = vec!["h2".to_owned()],
        HttpVersion::Http3 => options.alpn = vec!["h3".to_owned()],
        HttpVersion::Http1 => {}
    }
    options
}

/// The reference's name for a security layer that HTTP/3 cannot carry.
fn security_mode(layer: &TlsLayer) -> Option<&'static str> {
    match layer {
        TlsLayer::Standard => None,
        TlsLayer::ShadowTls(_) => Some("ShadowTLS"),
        TlsLayer::Restls(_) => Some("Restls"),
        TlsLayer::Jls(_) => Some("JLS"),
        TlsLayer::Reality(_) => Some("REALITY"),
        TlsLayer::TlsMirror(_) => Some("TLSMirror"),
    }
}

fn ip_preference(map: &IndexMap<String, DynValue>) -> DirectIpPreference {
    DirectIpPreference::from_config(&get_str(map, "ip-version").unwrap_or_default())
}

impl Network {
    pub(super) fn uses_restls(&self) -> bool {
        std::iter::once(&self.upload)
            .chain(self.download.iter())
            .any(|route| {
                route
                    .tls
                    .as_ref()
                    .is_some_and(|tls| matches!(tls.layer.as_ref(), TlsLayer::Restls(_)))
            })
    }

    /// Builds the transport after the adapter's own TLS layer is configured.
    pub(super) fn decode(
        map: &IndexMap<String, DynValue>,
        adapter: &VlessAdapter,
        home: &Path,
    ) -> Result<Self, String> {
        let options = options_map(map.get("xhttp-opts"), "xhttp-opts")?;
        let empty = IndexMap::new();
        let options = options.unwrap_or(&empty);
        let fields = StructureDecoder::new_proxy_or_inbound(options);
        let mut config = Config::decode(&fields, Side::Client)
            .map_err(|error| format!("xhttp-opts: {error}"))?;
        let raw_window = fields
            .get_i64_opt("max-receive-buffer-per-stream")
            .map_err(|error| format!("xhttp-opts: {error}"))?
            .unwrap_or_default();
        let h2_receive_window =
            validate_h2_receive_window(raw_window, "max-receive-buffer-per-stream")?;
        config.max_receive_buffer_per_stream = h2_receive_window;
        let request_host = if config.host.is_empty() {
            default_host(get_str(map, "servername"), &adapter.server)
        } else {
            config.host.clone()
        };
        let reuse = ReuseConfig::decode(options.get("reuse-settings"))?;
        let keep_alive_secs = reuse.as_ref().map_or(0, |(_, secs)| *secs);
        config.reuse = reuse.map(|(reuse, _)| reuse);

        let version = HttpVersion::from_alpn(&get_str_list(map, "alpn"));
        let upload = Route {
            server: adapter.server.clone(),
            port: adapter.port,
            tls: adapter.tls.as_ref().map(|options| CarrierTls {
                options: version_tls(options.clone(), version),
                layer: adapter.tls_layer.clone(),
                files: adapter.client_key_files.clone(),
            }),
            version,
            keep_alive_secs,
            h2_receive_window,
            ip_preference: ip_preference(map),
        };

        let mut download = None;
        if let Some(settings) = options_map(options.get("download-settings"), "download-settings")?
        {
            if config.mode == "stream-one" {
                return Err(
                    r#"xhttp mode "stream-one" cannot be used with download-settings"#.to_owned(),
                );
            }
            let (route, download_config) =
                download_route(map, settings, adapter, home, &config, keep_alive_secs)?;
            config.download = Some(Box::new(download_config));
            download = Some(Arc::new(route));
        }
        config.host = request_host;
        let has_reality = matches!(*adapter.tls_layer, TlsLayer::Reality(_));
        Ok(Self {
            client: xhttp::Client::new(config, has_reality)?,
            upload: Arc::new(upload),
            download,
            reuse: Mutex::new(None),
        })
    }

    fn reuse_set(&self, ctx: &DialContext) -> Arc<ReuseSet> {
        if ctx.enrollment.is_some() {
            return Arc::new(self.client.reuse_set());
        }
        let mut cached = self.reuse.lock().unwrap_or_else(|error| error.into_inner());
        if let Some((route, reuse)) = cached.as_ref()
            && route.matches(ctx)
        {
            return reuse.clone();
        }
        let reuse = Arc::new(self.client.reuse_set());
        *cached = Some((PooledDialContext::new(ctx), reuse.clone()));
        reuse
    }

    pub(super) async fn connect(&self, ctx: &DialContext) -> io::Result<BoxedStream> {
        let reuse = self.reuse_set(ctx);
        let route = PooledDialContext::new(ctx);
        let route = &route;
        let upload = || transport(&self.upload, route);
        let download = self
            .download
            .as_ref()
            .map(|download| move || transport(download, route));
        let download = download
            .as_ref()
            .map(|download| download as &MakeTransport<'_>);
        let stream = self.client.dial(&reuse, &upload, download).await?;
        let peer = stream.peer();
        Ok(with_remote_ip(Box::new(stream), peer))
    }
}

fn transport(route: &Arc<Route>, context: &PooledDialContext) -> Transport {
    let (version, keep_alive_secs, h2_receive_window) = (
        route.version,
        route.keep_alive_secs,
        route.h2_receive_window,
    );
    let (route, context) = (route.clone(), context.clone());
    if version == HttpVersion::Http3 {
        let dial: DialQuicFn = Arc::new(move || {
            let (route, context) = (route.clone(), context.clone());
            Box::pin(async move {
                let ctx = context.context();
                tokio::time::timeout(DEFAULT_TCP_TIMEOUT, dial_quic(&route, &ctx)).await?
            })
        });
        return Transport::http3(dial);
    }
    let dial: DialFn = Arc::new(move || {
        let (route, context) = (route.clone(), context.clone());
        Box::pin(async move {
            let options = match &route.tls {
                Some(tls) => {
                    Some(ClientKeyFiles::tls_options(&tls.options, tls.files.as_ref()).await?)
                }
                None => None,
            };
            let tls = route
                .tls
                .as_ref()
                .zip(options.as_deref())
                .map(|(tls, options)| StreamTls {
                    options,
                    layer: &tls.layer,
                    websocket: false,
                });
            let ctx = context.context();
            let transport = tokio::time::timeout(
                DEFAULT_TCP_TIMEOUT,
                dial_server_with_alpn(&route.server, route.port, tls, false, &ctx),
            )
            .await??;
            Ok(Dialed {
                io: Box::new(transport.stream),
                peer: transport.peer,
            })
        })
    });
    Transport::with_h2_receive_window(version, keep_alive_secs, h2_receive_window, dial)
}

/// Opens the QUIC connection for an HTTP/3 route, failing like the reference when the route
/// has no TLS or uses a security layer QUIC cannot carry.
async fn dial_quic(route: &Route, ctx: &DialContext) -> io::Result<QuicDialed> {
    let Some(tls) = &route.tls else {
        return Err(io::Error::other("xhttp HTTP/3 requires TLS"));
    };
    if let Some(mode) = security_mode(&tls.layer) {
        return Err(io::Error::other(format!(
            "xhttp HTTP/3 does not support {mode}"
        )));
    }
    let options = ech::resolve(&tls.options, &route.server, ctx).await?;
    let mut options = ClientKeyFiles::tls_options(&options, tls.files.as_ref())
        .await?
        .into_owned();
    options
        .custom_ca_pems
        .extend_from_slice(ctx.custom_trust_certificates());
    let server_name = options
        .server_name
        .clone()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| route.server.clone());
    let crypto = mahoro_tls::quic::client_config(&options, mihomo_quic_provider())
        .map_err(io::Error::other)?;
    let crypto = QuicClientConfig::try_from(crypto).map_err(io::Error::other)?;
    let mut config = ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(xhttp::quic_transport_config(
        route.keep_alive_secs,
    )));
    let peer = resolve_direct_udp_target(
        ctx.resolver.proxy_server(),
        &Metadata {
            host: route.server.clone(),
            dst_ip: route.server.parse().ok(),
            dst_port: route.port,
            ..Default::default()
        },
        route.ip_preference,
    )
    .await?;
    let dial_options = ctx.dialer.default_options().clone();
    let endpoint = quic_socket::open_endpoint(ctx, peer, &dial_options, None).await?;
    let connection = endpoint
        .connect_with(config, peer, &server_name)
        .map_err(io::Error::other)?
        .await
        .map_err(io::Error::other)?;
    Ok(QuicDialed {
        connection,
        endpoint,
        peer: Some(peer.ip()),
    })
}

/// Applies `download-settings` over the proxy's own options, as the reference does.
fn download_route(
    map: &IndexMap<String, DynValue>,
    settings: &IndexMap<String, DynValue>,
    adapter: &VlessAdapter,
    home: &Path,
    config: &Config,
    keep_alive_secs: i64,
) -> Result<(Route, Config), String> {
    let mut merged = map.clone();
    for key in DOWNLOAD_PROXY_KEYS {
        if let Some(value) = settings
            .get(key)
            .filter(|value| !matches!(value, DynValue::Null))
        {
            merged.insert(key.to_owned(), value.clone());
        }
    }
    let fields = StructureDecoder::new_proxy_or_inbound(&merged);
    let shadow = parse_shadow_tls_options(&fields)?;
    let mut modes = Vec::new();
    if shadow.is_some() {
        modes.push("ShadowTLS");
    }
    for (key, label, enabling) in SECURITY_MODES {
        let Some(options) = options_map(merged.get(key), key)? else {
            continue;
        };
        let options = StructureDecoder::new_proxy_or_inbound(options);
        for name in enabling {
            let value = options
                .get_string_opt(name)
                .map_err(|error| error.to_string())?;
            if value.is_some_and(|value| !value.is_empty()) {
                modes.push(label);
                break;
            }
        }
    }
    if modes.len() > 1 {
        return Err(format!(
            "xhttp download-settings security modes are mutually exclusive: {}",
            modes.join(", ")
        ));
    }
    if let Some(mode) = modes.first()
        && !get_bool(&merged, "tls", false)
    {
        return Err(format!("xhttp download-settings: {mode} requires TLS"));
    }
    let version = HttpVersion::from_alpn(&get_str_list(&merged, "alpn"));
    let server = get_str(&merged, "server").unwrap_or_else(|| adapter.server.clone());
    let port = get_u16(&merged, "port").unwrap_or(adapter.port);
    let mut tls = parse_v2ray_tls_opts(&merged, &server, &StreamNetwork::Tcp)?
        .map(|tls| version_tls(tls, version));
    let mut files = None;
    let text = |key| {
        fields
            .get_string_opt(key)
            .map_err(|error| error.to_string())
    };
    let jls = parse_v2ray_jls(
        &fields,
        &server,
        (version == HttpVersion::Http2).then_some("h2"),
        ProxyType::Vless,
    )
    .map_err(|error| error.replacen("'jls-opts'", "'xhttp-opts.download-settings.jls-opts'", 1))?;
    let layer = if let Some(shadow) = shadow {
        let tls = tls
            .as_mut()
            .ok_or("xhttp download-settings: ShadowTLS requires TLS")?;
        tls.ech = None;
        files = configure_vless_shadow_tls(&fields, home, tls, server.clone())?;
        *tls = version_tls(std::mem::take(tls), version);
        Arc::new(TlsLayer::ShadowTls(shadow))
    } else if let Some(jls) = jls {
        Arc::new(jls)
    } else if let Some(restls) = parse_restls(&fields, true)? {
        let tls = tls
            .as_mut()
            .ok_or("xhttp download-settings: Restls requires TLS")?;
        let inherits_restls = matches!(settings.get("restls-opts"), None | Some(DynValue::Null));
        if inherits_restls {
            // The inherited Go Restls config retains its original ClientHello profile.
            tls.client_fingerprint = get_str(map, "client-fingerprint");
        }
        tls.server_name = text("servername")?
            .filter(|name| !name.is_empty())
            .or_else(|| Some(server.clone()));
        tls.certificate_name = text("name-cert-verify")?.filter(|name| !name.is_empty());
        tls.ech = None;
        if inherits_restls
            && matches!(adapter.tls_layer.as_ref(), TlsLayer::Restls(_))
            && [
                "alpn",
                "fingerprint",
                "name-cert-verify",
                "skip-cert-verify",
            ]
            .iter()
            .all(|&key| map.get(key) == merged.get(key))
        {
            // Matching TLS policies can share the inherited config's ticket cache.
            adapter.tls_layer.clone()
        } else {
            Arc::new(TlsLayer::Restls(restls.with_browser_profile(tls)?))
        }
    } else if let Some(reality) = parse_reality(&fields)? {
        Arc::new(TlsLayer::Reality(reality))
    } else {
        if let Some(tls) = &mut tls {
            tls.certificate_name = text("name-cert-verify")?.filter(|name| !name.is_empty());
            files = ClientKeyFiles::configure(
                tls,
                home,
                text("certificate")?,
                text("private-key")?,
                "VLESS",
            )?;
        }
        Arc::new(TlsLayer::Standard)
    };

    let download_fields = StructureDecoder::new_proxy_or_inbound(settings);
    let text = |key| {
        download_fields
            .get_string_opt(key)
            .map_err(|error| format!("download-settings: {error}"))
    };
    let mut download = config.clone();
    download.host = text("host")?.unwrap_or_else(|| config.host.clone());
    if download.host.is_empty() {
        download.host = default_host(get_str(&merged, "servername"), &server);
    }
    if let Some(path) = text("path")? {
        download.path = path;
    }
    if settings
        .get("headers")
        .is_some_and(|headers| !matches!(headers, DynValue::Null))
    {
        download.headers = xhttp::decode_headers(settings.get("headers"))?;
    }
    let mut download_keep_alive = keep_alive_secs;
    if let Some((reuse, secs)) = ReuseConfig::decode(settings.get("reuse-settings"))? {
        download.reuse = Some(reuse);
        download_keep_alive = secs;
    }
    let download_h2_receive_window = match settings.get("max-receive-buffer-per-stream") {
        None | Some(DynValue::Null) => config.max_receive_buffer_per_stream,
        Some(_) => {
            let raw = download_fields
                .get_i64_opt("max-receive-buffer-per-stream")
                .map_err(|error| format!("download-settings: {error}"))?
                .unwrap_or_default();
            validate_h2_receive_window(raw, "download-settings.max-receive-buffer-per-stream")?
        }
    };
    download.max_receive_buffer_per_stream = download_h2_receive_window;
    let route = Route {
        server,
        port,
        tls: tls.map(|options| CarrierTls {
            options,
            layer,
            files,
        }),
        version,
        keep_alive_secs: download_keep_alive,
        h2_receive_window: download_h2_receive_window,
        ip_preference: ip_preference(map),
    };
    Ok((route, download))
}
