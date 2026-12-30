//! The named Sudoku outbound and its persistent multiplex carrier.

use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::IpFamily;
use mahoro_net::datagram_queue::{DatagramQueue, wildcard_addr};
use mahoro_net::interfaces::scoped_socket_address;
use mahoro_tls::{
    ca::{global_trust_roots, system_trust_roots},
    client::{TlsClient, TlsClientOptions},
};
use mahoro_transport::hysteria::PATH_MTU_DISCOVERY_AVAILABLE;
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::sudoku::{
    httpmask,
    httpmask::{
        TunnelMode,
        authority::{lookup_host, punycode_host, split_host_port, tls_host, url_authority},
        env_proxy::{ProxyEndpoint, ProxyKind, proxy_for},
        proxy_tunnel::{basic_authorization, connect_http, connect_socks5},
        split_client::{
            SplitClient, SplitDial, SplitDialed, SplitForwardProxy, SplitHttpRoute, SplitReady,
            SplitRouteFactory,
        },
        split_codec::SplitMode,
    },
    multiplex,
    raw::{self, ClientStream, EarlyClient},
    session::{SessionRequest, encode_address},
    tsudoku, uot,
};
use mahoro_transport::trusttunnel::quic::{client_endpoint_config, client_transport_config};
use mahoro_transport::xhttp::QuicDialed;
use quinn_jls::ClientConfig;
use quinn_jls::crypto::rustls::{QuicClientConfig, mihomo_quic_provider};
use quinn_jls::rustls::client::Resumption;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayStore, DialContext, DirectIpPreference,
    PooledDialContext, ProxyAdapter, ProxyType, TrackedDatagram, UdpResolution, with_remote_ip,
};

use super::{quic_socket, resolve_proxy_addrs, resolve_proxy_peer};

pub(super) struct SudokuAdapter {
    name: String,
    mode: SudokuMode,
    delays: DelayStore,
}

enum SudokuMode {
    V1 {
        endpoint: Arc<Endpoint>,
        multiplex: Option<Mutex<Option<CachedRoute>>>,
        split_pool: Option<Mutex<Option<CachedSplitClient>>>,
    },
    V2(Arc<SudokuV2Outbound>),
}

struct SudokuV2Outbound {
    host: String,
    port: u16,
    interface: Option<String>,
    routing_mark: Option<u32>,
    ip_preference: DirectIpPreference,
    handshake: Arc<tsudoku::session::Client>,
    conns: usize,
    cached_client: Mutex<Option<CachedV2Client>>,
    httpht: Option<V2HttphtConfig>,
    cached_httpht: Mutex<Option<CachedV2Httpht>>,
    tcp_quic: bool,
    udp_quic: bool,
}

struct CachedV2Client {
    context: PooledDialContext,
    client: Arc<tsudoku::Client>,
}

struct V2HttphtConfig {
    url: String,
    tls: bool,
    server_name: String,
    server_key: String,
    h3: bool,
}

struct CachedV2Httpht {
    context: PooledDialContext,
    dialer: Arc<tsudoku::httpht::Dialer>,
}

struct Endpoint {
    host: String,
    port: u16,
    config: raw::Config,
    mask: Mask,
    interface: Option<String>,
    routing_mark: Option<u32>,
    ip_preference: DirectIpPreference,
}

enum Mask {
    Disabled,
    Legacy(String),
    Tunnel {
        mode: TunnelMode,
        path_root: String,
        tls: bool,
        host: String,
    },
}

impl SudokuAdapter {
    pub(super) fn from_config(name: String, fields: &StructureDecoder<'_>) -> Result<Self, String> {
        let text = |key| {
            fields
                .get_string_opt(key)
                .map_err(|error| error.to_string())
        };
        let flag = |key| fields.get_bool_opt(key).map_err(|error| error.to_string());
        let integer = |key| fields.get_i64_opt(key).map_err(|error| error.to_string());
        let host = text("server")?
            .filter(|host| !host.is_empty())
            .ok_or("server is required")?;
        let port = integer("port")?.unwrap_or_default();
        let port = u16::try_from(port)
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| format!("invalid port: {port}"))?;
        let key = text("key")?
            .filter(|key| !key.is_empty())
            .ok_or("key is required")?;
        if let Some(server_key) = text("server-key")?.filter(|value| !value.is_empty()) {
            return Self::from_v2_config(name, host, port, key, server_key, fields);
        }
        if text("udp-mode")?.is_some_and(|mode| !mode.is_empty())
            || integer("conns")?.unwrap_or_default() != 0
        {
            return Err("udp-mode and conns are for sudoku v2, which takes server-key".to_owned());
        }
        let mut options = raw::Options {
            key,
            ..raw::Options::default()
        };
        if let Some(method) = text("aead-method")?.filter(|method| !method.is_empty()) {
            options.method = method;
        }
        options.table_type = text("table-type")?.unwrap_or_default();
        options.custom_table = text("custom-table")?.unwrap_or_default();
        options.custom_tables = fields
            .get_string_slice_opt("custom-tables")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let padding_rate = fields
            .get_f64_opt("padding-rate")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        if !(0.0..=1.0).contains(&padding_rate) {
            return Err(format!("padding-rate {padding_rate} is outside [0, 1]"));
        }
        options.padding_rate = padding_rate;
        options.pure_downlink = flag("enable-pure-downlink")?.unwrap_or(options.pure_downlink);

        let mut mask = flag("http-mask")?.unwrap_or(true);
        let mut mode = text("http-mask-mode")?.unwrap_or_default();
        let mut root = text("path-root")?.unwrap_or_default();
        let mut mux = text("multiplex")?.unwrap_or_default();
        if let Some(legacy_mux) =
            text("http-mask-multiplex")?.filter(|value| !value.trim().is_empty())
        {
            mux = legacy_mux;
        }
        let mut mask_tls = flag("http-mask-tls")?.unwrap_or_default();
        let mut mask_host = text("http-mask-host")?.unwrap_or_default();
        match fields.get("httpmask") {
            Some(DynValue::Map(mapping)) => {
                let nested = StructureDecoder::new_proxy_or_inbound(mapping);
                let nested_text = |key| {
                    nested
                        .get_string_opt(key)
                        .map_err(|error| error.to_string())
                };
                mask = !nested
                    .get_bool_opt("disable")
                    .map_err(|error| error.to_string())?
                    .unwrap_or(false);
                mask_tls = nested
                    .get_bool_opt("tls")
                    .map_err(|error| error.to_string())?
                    .unwrap_or_default();
                mask_host = nested_text("host")?.unwrap_or_default();
                if let Some(value) = nested_text("mode")?.filter(|value| !value.is_empty()) {
                    mode = value;
                }
                if let Some(value) =
                    nested_text("path-root")?.filter(|value| !value.trim().is_empty())
                {
                    root = value;
                }
                if let Some(value) =
                    nested_text("multiplex")?.filter(|value| !value.trim().is_empty())
                {
                    mux = value;
                }
            }
            None | Some(DynValue::Null) => {}
            Some(_) => return Err("httpmask must be a mapping".to_owned()),
        }
        let config =
            raw::Config::new(options, raw::Role::Client).map_err(|error| error.to_string())?;
        let mode_kind = mode.trim().to_ascii_lowercase();
        if !matches!(
            mode_kind.as_str(),
            "" | "legacy" | "stream" | "poll" | "auto" | "ws"
        ) {
            return Err(format!(
                "invalid http-mask-mode: {mode}, must be one of: legacy, stream, poll, auto, ws"
            ));
        }
        let root = raw::validate_legacy_path_root(&root).map_err(|error| error.to_string())?;
        let mux = mux.trim().to_ascii_lowercase();
        if !matches!(mux.as_str(), "" | "off" | "auto" | "on") {
            return Err(format!(
                r#"invalid multiplex: {mux:?}, must be one of: off, auto, on"#
            ));
        }
        let tunnel_mode = match mode_kind.as_str() {
            "ws" => Some(TunnelMode::WebSocket),
            "stream" => Some(TunnelMode::Stream),
            "poll" => Some(TunnelMode::Poll),
            "auto" => Some(TunnelMode::Auto),
            _ => None,
        };
        let mask = match (mask, tunnel_mode) {
            (false, _) => Mask::Disabled,
            (true, None) => Mask::Legacy(root.to_owned()),
            (true, Some(mode)) => Mask::Tunnel {
                mode,
                path_root: root.to_owned(),
                tls: mask_tls,
                host: mask_host,
            },
        };
        let split_pool = (mux == "auto"
            && matches!(mask, Mask::Tunnel { mode, .. } if mode != TunnelMode::WebSocket))
        .then(Mutex::default);
        Ok(Self {
            name,
            mode: SudokuMode::V1 {
                endpoint: Arc::new(Endpoint {
                    host,
                    port,
                    config,
                    mask,
                    interface: text("interface-name")?.filter(|name| !name.is_empty()),
                    routing_mark: integer("routing-mark")?
                        .map(|mark| mark as u32)
                        .filter(|mark| *mark != 0),
                    ip_preference: DirectIpPreference::from_config(
                        &text("ip-version")?.unwrap_or_default(),
                    ),
                }),
                multiplex: (mux == "on").then(Mutex::default),
                split_pool,
            },
            delays: DelayStore::new(),
        })
    }

    fn from_v2_config(
        name: String,
        host: String,
        port: u16,
        key: String,
        server_key: String,
        fields: &StructureDecoder<'_>,
    ) -> Result<Self, String> {
        let text = |key| {
            fields
                .get_string_opt(key)
                .map_err(|error| error.to_string())
        };
        let integer = |key| fields.get_i64_opt(key).map_err(|error| error.to_string());
        let padding_rate = fields
            .get_f64_opt("padding-rate")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        if !(0.0..=1.0).contains(&padding_rate) {
            return Err(format!("padding-rate {padding_rate} is outside [0, 1]"));
        }
        let udp_mode_raw = text("udp-mode")?.unwrap_or_default();
        let udp_mode = match udp_mode_raw.as_str() {
            "" => "on",
            "on" | "off" | "force" => udp_mode_raw.as_str(),
            other => return Err(format!(r#"udp-mode: {other:?}: "on", "off" or "force""#)),
        };
        let mut hs = tsudoku::session::Client::new(&server_key, &key, padding_rate)
            .map_err(|error| format!("server-key or key: {error}"))?;
        let table_type = text("table-type")?.unwrap_or_default();
        match table_type.trim().to_ascii_lowercase().as_str() {
            "" | "ascii" | "prefer_ascii" => {}
            "entropy" | "prefer_entropy" => {
                hs = hs.with_layout(tsudoku::Layout::LowEntropy);
            }
            _ => {
                return Err(format!(
                    "table-type {table_type:?}: sudoku v2 takes prefer_ascii or prefer_entropy"
                ));
            }
        }
        let conns = integer("conns")?.unwrap_or_default();
        let conns = if conns <= 0 { 2 } else { conns as usize };
        let addr = format!("{}:{port}", authority_host(&host));

        let mut httpht = None;
        match fields.get("httpmask") {
            Some(DynValue::Map(mapping)) => {
                let nested = StructureDecoder::new_proxy_or_inbound(mapping);
                let disable = nested
                    .get_bool_opt("disable")
                    .map_err(|error| error.to_string())?
                    .unwrap_or(false);
                if !disable {
                    let n_text = |key| {
                        nested
                            .get_string_opt(key)
                            .map_err(|error| error.to_string())
                    };
                    let mode = n_text("mode")?.unwrap_or_default();
                    let path_root = n_text("path-root")?.unwrap_or_default();
                    let mux = n_text("multiplex")?.unwrap_or_default();
                    if !mode.is_empty() || !path_root.is_empty() || !mux.is_empty() {
                        return Err(
                            "httpmask: mode, path-root and multiplex are for sudoku version 1"
                                .to_owned(),
                        );
                    }
                    let mask_host = n_text("host")?.unwrap_or_default();
                    if mask_host.contains('/') {
                        return Err(format!(
                            "httpmask: host {mask_host:?} is not a domain or domain:port"
                        ));
                    }
                    let tls = nested
                        .get_bool_opt("tls")
                        .map_err(|error| error.to_string())?
                        .unwrap_or(false);
                    if udp_mode == "force" && !tls {
                        return Err(
                            "httpmask: udp-mode force takes HTTP/3, which needs tls".to_owned()
                        );
                    }
                    let scheme = if tls { "https" } else { "http" };
                    let authority = if mask_host.is_empty() {
                        addr.clone()
                    } else {
                        mask_host
                    };
                    let url_str = format!("{scheme}://{authority}/");
                    let raw_host = split_host_port(&authority)
                        .map(|(h, _)| h)
                        .unwrap_or(&authority);
                    let server_name = raw_host
                        .strip_prefix('[')
                        .and_then(|h| h.strip_suffix(']'))
                        .unwrap_or(raw_host)
                        .to_owned();
                    httpht = Some(V2HttphtConfig {
                        url: url_str,
                        tls,
                        server_name,
                        server_key,
                        h3: udp_mode == "force",
                    });
                }
            }
            None | Some(DynValue::Null) => {}
            Some(_) => return Err("httpmask must be a mapping".to_owned()),
        }

        let (tcp_quic, udp_quic) = if httpht.is_some() {
            (false, false)
        } else {
            (udp_mode == "force", udp_mode != "off")
        };

        Ok(Self {
            name,
            mode: SudokuMode::V2(Arc::new(SudokuV2Outbound {
                host,
                port,
                interface: text("interface-name")?.filter(|name| !name.is_empty()),
                routing_mark: integer("routing-mark")?
                    .map(|mark| mark as u32)
                    .filter(|mark| *mark != 0),
                ip_preference: DirectIpPreference::from_config(
                    &text("ip-version")?.unwrap_or_default(),
                ),
                handshake: Arc::new(hs),
                conns,
                cached_client: Mutex::default(),
                httpht,
                cached_httpht: Mutex::default(),
                tcp_quic,
                udp_quic,
            })),
            delays: DelayStore::new(),
        })
    }

    fn mux_route(
        endpoint: &Arc<Endpoint>,
        cached: &Mutex<Option<CachedRoute>>,
        context: &DialContext,
    ) -> Arc<MuxRoute> {
        let mut slot = cached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cached) = slot
            .as_ref()
            .filter(|cached| cached.route.context.matches(context))
        {
            return cached.route.clone();
        }
        let route = Arc::new(MuxRoute {
            endpoint: endpoint.clone(),
            context: PooledDialContext::new(context),
            live: AsyncMutex::default(),
        });
        *slot = Some(CachedRoute {
            route: route.clone(),
            maintain: None,
        });
        route
    }

    async fn open_mux(
        endpoint: &Arc<Endpoint>,
        cache: &Mutex<Option<CachedRoute>>,
        context: &DialContext,
        target: &SocksAddr,
    ) -> io::Result<BoxedStream> {
        let mut address = Vec::new();
        encode_address(target, &mut address)?;
        let address = bytes::Bytes::from(address);
        let route = Self::mux_route(endpoint, cache, context);
        let (session, peer) = route.session(context).await?;
        let (stream, peer) = match session.open(address.clone()).await {
            Ok(stream) => (stream, peer),
            Err(_) if session.is_closed() => {
                let (session, peer) = route.session(context).await?;
                (session.open(address).await?, peer)
            }
            Err(error) => return Err(error),
        };
        let mut cache = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cached) = cache
            .as_mut()
            .filter(|entry| Arc::ptr_eq(&entry.route, &route))
        {
            cached
                .maintain
                .get_or_insert_with(|| tokio::spawn(route.clone().maintain()));
        }
        Ok(with_remote_ip(Box::new(stream), peer))
    }
}

impl Endpoint {
    async fn dial_tcp(&self, port: u16, context: &DialContext) -> io::Result<BoxedStream> {
        self.dial_address(&self.host, port, context).await
    }

    async fn dial_address(
        &self,
        host: &str,
        port: u16,
        context: &DialContext,
    ) -> io::Result<BoxedStream> {
        if let Some(upstream) = context.dial_via_proxy(host, port).await? {
            return Ok(upstream);
        }
        let targets = if let Some(address) = scoped_socket_address(host, port) {
            if self
                .ip_preference
                .only()
                .is_some_and(|family| (family == IpFamily::V4) != address.is_ipv4())
            {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "scoped address does not match configured IP family",
                ));
            }
            vec![address]
        } else {
            resolve_proxy_addrs(host, port, self.ip_preference.only(), &context.resolver).await?
        };
        let mut options = context.dialer.default_options().clone();
        options.interface_name = self.interface.clone().or(options.interface_name);
        options.routing_mark = self.routing_mark.or(options.routing_mark);
        let stream = if let Some(family) = self.ip_preference.preferred() {
            context
                .dialer
                .dial_tcp_preferred(&targets, family == IpFamily::V6, Some(&options))
                .await?
        } else {
            context
                .dialer
                .dial_tcp_concurrent(&targets, Some(&options))
                .await?
        };
        context.capture_brutal_socket(&stream);
        Ok(Box::new(stream))
    }

    async fn connect(
        self: &Arc<Self>,
        context: &DialContext,
        pool: Option<&Mutex<Option<CachedSplitClient>>>,
    ) -> io::Result<Connected> {
        if let Mask::Tunnel {
            mode,
            path_root,
            tls,
            host,
        } = &self.mask
        {
            if *mode != TunnelMode::WebSocket {
                let target = HttpMaskTarget::new_split(&self.host, self.port, *tls, host)?;
                let client = self.split_client(context, pool, &target, *tls)?;
                let mut early = if pool.is_some() {
                    None
                } else {
                    Some(self.config.prepare_early_client().await?)
                };
                let result = self
                    .connect_split_mode(&client, *mode, path_root, &mut early)
                    .await;
                if result.is_err()
                    && let Some(pool) = pool
                {
                    let mut cached = pool
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if cached
                        .as_ref()
                        .is_some_and(|cached| cached.client.shares_transport(&client))
                    {
                        cached.take();
                        client.clear_idle();
                    }
                }
                return result;
            }
            let target = HttpMaskTarget::new(&self.host, self.port, *tls, host)?;
            let port = target.port.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "invalid Sudoku HTTPMask port: {}",
                        target.port_text().unwrap_or_default()
                    ),
                )
            })?;
            let stream = self.dial_tcp(port, context).await?;
            let peer = stream.as_ref().remote_ip();
            let stream = self
                .connect_websocket(stream, &target, path_root, *tls)
                .await?;
            return Ok(Connected {
                stream,
                peer,
                ready: None,
            });
        }
        let stream = self.dial_tcp(self.port, context).await?;
        let peer = stream.as_ref().remote_ip();
        let stream = match &self.mask {
            Mask::Legacy(path_root) => {
                let authority = format!("{}:{}", authority_host(&self.host), self.port);
                self.config
                    .connect_legacy(stream, &authority, path_root)
                    .await?
            }
            _ => self.config.connect(stream).await?,
        };
        Ok(Connected {
            stream,
            peer,
            ready: None,
        })
    }

    fn split_client(
        self: &Arc<Self>,
        context: &DialContext,
        pool: Option<&Mutex<Option<CachedSplitClient>>>,
        target: &HttpMaskTarget<'_>,
        tls: bool,
    ) -> io::Result<SplitClient> {
        let mut cached = pool.map(|pool| {
            pool.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        });
        if let Some(cached) = cached.as_ref().and_then(|cache| cache.as_ref())
            && cached.context.matches(context)
        {
            return Ok(cached.client.clone());
        }
        let env_proxy = proxy_for(tls, target.server_name, target.port_text())?;
        let origin_tls = if tls {
            let roots = global_trust_roots(context.custom_trust_certificates());
            Some(Arc::new(
                TlsClient::new_httpmask(roots, true).map_err(io::Error::other)?,
            ))
        } else {
            None
        };
        let context = PooledDialContext::new(context);
        let proxy = env_proxy
            .map(|proxy| {
                SplitProxy::new(
                    proxy,
                    origin_tls.as_ref(),
                    httpmask::authority::tls_host(target.server_name).as_ref(),
                )
            })
            .transpose()?;
        let route = Arc::new(SplitRoute {
            endpoint: self.clone(),
            context: context.clone(),
            dial_host: target.split_dial_host.to_string(),
            port: target.port,
            logical_host: target.logical_host.to_string(),
            server_name: httpmask::authority::tls_host(target.server_name).into_owned(),
            authority: target.canonical_authority.clone(),
            origin_tls,
            proxy,
        });
        let initial = route.http_route()?;
        let redirects: SplitRouteFactory =
            Arc::new(move |scheme, authority| route.redirect(scheme, authority));
        let client = SplitClient::new_routed(
            &target.uri_authority,
            &target.authority,
            &target.host_header,
            tls,
            initial,
            redirects,
            pool.is_some() && env_proxy.is_none(),
        )?;
        if let Some(cached) = &mut cached {
            **cached = Some(CachedSplitClient {
                context,
                client: client.clone(),
            });
        }
        Ok(client)
    }

    async fn connect_split_mode(
        &self,
        client: &SplitClient,
        mode: TunnelMode,
        path_root: &str,
        early: &mut Option<EarlyClient>,
    ) -> io::Result<Connected> {
        if mode == TunnelMode::Poll {
            return self
                .connect_split(client, SplitMode::Poll, path_root, early)
                .await;
        }
        let stream = self.connect_split(client, SplitMode::Stream, path_root, early);
        if mode == TunnelMode::Stream {
            return stream.await;
        }
        let attempt = tokio::time::timeout(Duration::from_secs(20), stream)
            .await
            .map_err(io::Error::from)
            .and_then(|result| result);
        match attempt {
            Ok(connected) => Ok(connected),
            Err(stream) => self
                .connect_split(client, SplitMode::Poll, path_root, early)
                .await
                .map_err(|poll| {
                    io::Error::other(format!(
                        "auto tunnel failed: stream: {stream}; poll: {poll}"
                    ))
                }),
        }
    }

    async fn connect_split(
        &self,
        client: &SplitClient,
        mode: SplitMode,
        path_root: &str,
        early: &mut Option<EarlyClient>,
    ) -> io::Result<Connected> {
        let request = early.as_ref().map_or(&[][..], EarlyClient::request_payload);
        let carrier = client.connect(mode, path_root, request).await?;
        let stream: BoxedStream = Box::new(carrier.stream);
        let stream = if let Some(early) = early.as_mut().filter(|_| !carrier.early.is_empty()) {
            early.handle_response(&carrier.early).await?;
            early.wrap(stream)?
        } else {
            self.config.connect(stream).await?
        };
        Ok(Connected {
            stream,
            peer: carrier.peer,
            ready: Some(carrier.ready),
        })
    }

    async fn connect_websocket(
        &self,
        stream: BoxedStream,
        target: &HttpMaskTarget<'_>,
        path_root: &str,
        tls: bool,
    ) -> io::Result<ClientStream<BoxedStream>> {
        let stream: BoxedStream = if tls {
            let tls =
                TlsClient::new_httpmask(system_trust_roots(), false).map_err(io::Error::other)?;
            let name = tls_host(target.server_name);
            connect_httpmask_tls(&tls, stream, &name).await?.0
        } else {
            stream
        };
        let mut early = self.config.prepare_early_client().await?;
        let (stream, response) = httpmask::connect_websocket(
            stream,
            &target.host_header,
            path_root,
            self.config.seed(),
            early.request_payload(),
        )
        .await?;
        if let Some(response) = response {
            early.handle_response(&response).await?;
            early.wrap(Box::new(stream))
        } else {
            self.config.connect(Box::new(stream) as BoxedStream).await
        }
    }
}

struct Connected {
    stream: ClientStream<BoxedStream>,
    peer: Option<IpAddr>,
    ready: Option<SplitReady>,
}

struct CachedSplitClient {
    context: PooledDialContext,
    client: SplitClient,
}

struct SplitRoute {
    endpoint: Arc<Endpoint>,
    context: PooledDialContext,
    dial_host: String,
    port: Option<u16>,
    logical_host: String,
    server_name: String,
    authority: String,
    origin_tls: Option<Arc<TlsClient>>,
    proxy: Option<SplitProxy>,
}

impl SplitRoute {
    fn http_route(self: &Arc<Self>) -> io::Result<SplitHttpRoute> {
        let forward_proxy = self
            .proxy
            .as_ref()
            .filter(|proxy| self.origin_tls.is_none() && proxy.endpoint.kind() != ProxyKind::Socks5)
            .map(|proxy| {
                let authorization = proxy
                    .credentials()
                    .map(|(username, password)| {
                        http::HeaderValue::from_str(&basic_authorization(username, password))
                    })
                    .transpose()
                    .map_err(io::Error::other)?;
                Ok::<_, io::Error>(SplitForwardProxy { authorization })
            })
            .transpose()?;
        let route = self.clone();
        let dial: SplitDial = Arc::new(move || {
            let route = route.clone();
            Box::pin(async move { route.dial().await })
        });
        Ok(SplitHttpRoute {
            dial,
            forward_proxy,
        })
    }

    fn redirect(&self, scheme: &http::uri::Scheme, authority: &str) -> io::Result<SplitHttpRoute> {
        let tls = scheme == &http::uri::Scheme::HTTPS;
        let (host, port) = split_host_port(authority).unwrap_or((authority, ""));
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        let port_text = if port.is_empty() {
            if tls { "443" } else { "80" }
        } else {
            port
        };
        let authority = format!("{}:{port_text}", authority_host(host));
        let dial_host = if authority == self.authority {
            self.dial_host.clone()
        } else {
            host.to_owned()
        };
        let origin_tls = if tls {
            Some(if let Some(connector) = &self.origin_tls {
                connector.clone()
            } else {
                Arc::new(
                    TlsClient::new_httpmask(system_trust_roots(), false)
                        .map_err(io::Error::other)?,
                )
            })
        } else {
            None
        };
        let proxy = proxy_for(tls, host, Some(port_text))?
            .map(|proxy| SplitProxy::new(proxy, self.origin_tls.as_ref(), &self.server_name))
            .transpose()?;
        let server_name = if self.origin_tls.is_some() {
            self.server_name.clone()
        } else {
            httpmask::authority::tls_host(host).into_owned()
        };
        Arc::new(Self {
            endpoint: self.endpoint.clone(),
            context: self.context.clone(),
            dial_host,
            port: port_text.parse().ok(),
            logical_host: host.to_owned(),
            server_name,
            authority,
            origin_tls,
            proxy,
        })
        .http_route()
    }

    async fn dial(&self) -> io::Result<SplitDialed> {
        let (host, port) = match &self.proxy {
            Some(proxy) => (proxy.endpoint.host.as_str(), proxy.port),
            None => (
                self.dial_host.as_str(),
                self.port.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTPMask target port")
                })?,
            ),
        };
        let context = self.context.context();
        let mut stream = self.endpoint.dial_address(host, port, &context).await?;
        let peer = stream.as_ref().remote_ip();
        if let Some(proxy) = &self.proxy {
            if let Some((connector, name)) = &proxy.tls {
                (stream, _) = split_connect_tls(connector, stream, name).await?;
            }
            stream = match proxy.endpoint.kind() {
                ProxyKind::Socks5 => {
                    let port = self.port.filter(|&port| port != 0).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "invalid HTTPMask SOCKS5 target port",
                        )
                    })?;
                    connect_socks5(stream, &self.logical_host, port, proxy.credentials()).await?
                }
                _ if self.origin_tls.is_some() => {
                    connect_http(stream, &self.authority, proxy.credentials()).await?
                }
                _ => stream,
            };
        }
        let mut http2 = false;
        if let Some(connector) = &self.origin_tls {
            (stream, http2) = split_connect_tls(connector, stream, &self.server_name).await?;
        }
        Ok(SplitDialed {
            stream: Box::new(stream),
            peer,
            http2,
        })
    }
}

struct SplitProxy {
    endpoint: &'static ProxyEndpoint,
    port: u16,
    tls: Option<(Arc<TlsClient>, String)>,
}

impl SplitProxy {
    fn new(
        endpoint: &'static ProxyEndpoint,
        origin_tls: Option<&Arc<TlsClient>>,
        origin_name: &str,
    ) -> io::Result<Self> {
        let port = endpoint.port.parse::<u16>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Sudoku HTTPMask proxy port",
            )
        })?;
        let tls = if endpoint.kind() != ProxyKind::Https {
            None
        } else if let Some(origin_tls) = origin_tls {
            // The pinned CONNECT dialer preserves the configured origin TLS name.
            Some((origin_tls.clone(), origin_name.to_owned()))
        } else {
            let connector =
                TlsClient::new_httpmask(system_trust_roots(), false).map_err(io::Error::other)?;
            Some((
                Arc::new(connector),
                httpmask::authority::tls_host(&endpoint.host).into_owned(),
            ))
        };
        Ok(Self {
            endpoint,
            port,
            tls,
        })
    }

    fn credentials(&self) -> Option<(&[u8], &[u8])> {
        self.endpoint.credentials.as_ref().map(|credentials| {
            (
                credentials.username.as_slice(),
                credentials.password.as_slice(),
            )
        })
    }
}

async fn split_connect_tls(
    connector: &TlsClient,
    stream: BoxedStream,
    name: &str,
) -> io::Result<(BoxedStream, bool)> {
    tokio::time::timeout(
        Duration::from_secs(10),
        connect_httpmask_tls(connector, stream, name),
    )
    .await?
}

async fn connect_httpmask_tls(
    connector: &TlsClient,
    stream: BoxedStream,
    name: &str,
) -> io::Result<(BoxedStream, bool)> {
    if TlsClient::httpmask_uses_raw_name(name) {
        let stream = connector.connect_httpmask_raw_name(stream, name).await?;
        let http2 = stream.alpn_protocol() == Some(b"h2");
        return Ok((Box::new(stream), http2));
    }
    let stream = connector
        .connect(stream, name)
        .await
        .map_err(io::Error::other)?;
    let http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
    Ok((Box::new(stream), http2))
}

struct HttpMaskTarget<'a> {
    port: Option<u16>,
    server_name: &'a str,
    host_header: String,
    authority: String,
    uri_authority: String,
    canonical_authority: String,
    logical_host: Cow<'a, str>,
    split_dial_host: Cow<'a, str>,
}

impl<'a> HttpMaskTarget<'a> {
    fn new(
        server: &'a str,
        server_port: u16,
        tls: bool,
        host_override: &'a str,
    ) -> io::Result<Self> {
        let original_port = server_port.to_string();
        let (host, port) = if host_override.is_empty() {
            (server, original_port.as_str())
        } else if let Some((host, port)) = split_host_port(host_override) {
            (
                if host.is_empty() { host_override } else { host },
                if port.is_empty() {
                    original_port.as_str()
                } else {
                    port
                },
            )
        } else {
            (host_override, original_port.as_str())
        };
        let authority = url_authority(host, port)?;
        let header_host = authority_host(host);
        let canonical_authority = format!("{header_host}:{port}");
        let host_header = if port == if tls { "443" } else { "80" } {
            header_host.into_owned()
        } else {
            canonical_authority.clone()
        };
        Ok(Self {
            port: port.parse().ok(),
            server_name: host,
            host_header,
            uri_authority: authority.clone(),
            authority,
            canonical_authority,
            logical_host: Cow::Borrowed(host),
            split_dial_host: Cow::Borrowed(server),
        })
    }

    fn new_split(
        server: &'a str,
        server_port: u16,
        tls: bool,
        host_override: &'a str,
    ) -> io::Result<Self> {
        let mut target = Self::new(server, server_port, tls, host_override)?;
        let host = lookup_host(target.server_name);
        let port = target
            .port_text()
            .expect("HTTPMask authority has an explicit port");
        let uri_host = if host.contains(':') {
            Cow::Borrowed(host.as_ref())
        } else {
            punycode_host(&host)?
        };
        let uri_authority = url_authority(&uri_host, port)?;
        let canonical_authority = format!("{}:{port}", authority_host(&host));
        target.uri_authority = uri_authority;
        target.canonical_authority = canonical_authority;
        target.host_header = punycode_host(&target.host_header)?.into_owned();
        if host != target.server_name {
            // Go's custom dialer remaps the original URL authority only if it
            // matches the canonical address used by the HTTP transport.
            target.split_dial_host = host.clone();
        }
        target.logical_host = host;
        Ok(target)
    }

    fn port_text(&self) -> Option<&str> {
        split_host_port(&self.authority).map(|(_, port)| port)
    }
}

fn authority_host(host: &str) -> Cow<'_, str> {
    if host.contains(':') {
        Cow::Owned(format!("[{host}]"))
    } else {
        Cow::Borrowed(host)
    }
}

struct CachedRoute {
    route: Arc<MuxRoute>,
    maintain: Option<JoinHandle<()>>,
}

impl Drop for CachedRoute {
    fn drop(&mut self) {
        if let Some(maintain) = &self.maintain {
            maintain.abort();
        }
    }
}

struct MuxRoute {
    endpoint: Arc<Endpoint>,
    context: PooledDialContext,
    live: AsyncMutex<Option<(multiplex::Session, Option<IpAddr>)>>,
}

impl MuxRoute {
    async fn session(
        &self,
        context: &DialContext,
    ) -> io::Result<(multiplex::Session, Option<IpAddr>)> {
        let mut live = self.live.lock().await;
        if let Some(live) = live.as_ref().filter(|(session, _)| !session.is_closed()) {
            return Ok(live.clone());
        }
        let Connected {
            mut stream,
            peer,
            ready,
        } = self.endpoint.connect(context, None).await?;
        SessionRequest::Multiplex.write(&mut stream).await?;
        if let Some(mut ready) = ready {
            ready.wait().await?;
        }
        let session = (multiplex::Session::client(stream), peer);
        *live = Some(session.clone());
        Ok(session)
    }

    async fn maintain(self: Arc<Self>) {
        const RETRY: Duration = Duration::from_millis(250);
        const MAX_RETRY: Duration = Duration::from_secs(5);
        let mut delay = RETRY;
        loop {
            match self.session(&self.context.context()).await {
                Ok((session, _)) => {
                    delay = RETRY;
                    session.closed().await;
                    tokio::time::sleep(delay).await;
                }
                Err(_) => {
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(MAX_RETRY);
                }
            }
        }
    }
}

fn validate_destination(metadata: &Metadata) -> io::Result<()> {
    if metadata.dst_port == 0 || !metadata.valid() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid metadata for sudoku outbound",
        ));
    }
    Ok(())
}

impl ProxyAdapter for SudokuAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::Sudoku
    }

    fn support_udp(&self) -> bool {
        true
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            validate_destination(metadata)?;
            let target = SocksAddr::parse_host_port(&metadata.host_or_ip(), metadata.dst_port);
            match &self.mode {
                SudokuMode::V1 {
                    endpoint,
                    multiplex,
                    split_pool,
                } => {
                    if let Some(cache) = multiplex {
                        return Self::open_mux(endpoint, cache, context, &target).await;
                    }
                    let Connected {
                        mut stream, peer, ..
                    } = endpoint.connect(context, split_pool.as_ref()).await?;
                    SessionRequest::Tcp(target).write(&mut stream).await?;
                    Ok(with_remote_ip(Box::new(stream), peer))
                }
                SudokuMode::V2(v2) => v2.dial_tcp(&target, context).await,
            }
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            validate_destination(metadata)?;
            let resolution = UdpResolution::Main(match &self.mode {
                SudokuMode::V1 { endpoint, .. } => endpoint.ip_preference,
                SudokuMode::V2(v2) => v2.ip_preference,
            });
            let destination = resolution.resolve(&context.resolver, metadata).await?;
            match &self.mode {
                SudokuMode::V1 {
                    endpoint,
                    split_pool,
                    ..
                } => {
                    let Connected { mut stream, .. } =
                        endpoint.connect(context, split_pool.as_ref()).await?;
                    SessionRequest::UdpOverTcp.write(&mut stream).await?;
                    Ok(TrackedDatagram::new(
                        self,
                        Box::new(uot::Client::new(stream)),
                        destination,
                        resolution,
                        endpoint.host.clone(),
                    ))
                }
                SudokuMode::V2(v2) => {
                    let dgrams = v2.listen_datagrams(context).await?;
                    Ok(TrackedDatagram::new(
                        self,
                        Box::new(V2DatagramSocket(dgrams)),
                        destination,
                        resolution,
                        v2.host.clone(),
                    ))
                }
            }
        })
    }

    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
}

impl SudokuV2Outbound {
    // A pooled QUIC connection already owns its UDP route. Match the dial
    // context before asking the client to reuse it, not just on fresh dials.
    fn client(&self, context: &DialContext) -> Arc<tsudoku::Client> {
        let mut slot = self
            .cached_client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cached) = slot.as_ref().filter(|c| c.context.matches(context)) {
            return cached.client.clone();
        }
        let client = Arc::new(tsudoku::Client::new(self.handshake.clone(), self.conns));
        *slot = Some(CachedV2Client {
            context: PooledDialContext::new(context),
            client: client.clone(),
        });
        client
    }

    async fn dial_raw_tcp(&self, context: &DialContext) -> io::Result<BoxedStream> {
        if let Some(upstream) = context.dial_via_proxy(&self.host, self.port).await? {
            return Ok(upstream);
        }
        let targets = if let Some(address) = scoped_socket_address(&self.host, self.port) {
            if self
                .ip_preference
                .only()
                .is_some_and(|family| (family == IpFamily::V4) != address.is_ipv4())
            {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "scoped address does not match configured IP family",
                ));
            }
            vec![address]
        } else {
            resolve_proxy_addrs(
                &self.host,
                self.port,
                self.ip_preference.only(),
                &context.resolver,
            )
            .await?
        };
        let mut options = context.dialer.default_options().clone();
        options.interface_name = self.interface.clone().or(options.interface_name);
        options.routing_mark = self.routing_mark.or(options.routing_mark);
        let stream = if let Some(family) = self.ip_preference.preferred() {
            context
                .dialer
                .dial_tcp_preferred(&targets, family == IpFamily::V6, Some(&options))
                .await?
        } else {
            context
                .dialer
                .dial_tcp_concurrent(&targets, Some(&options))
                .await?
        };
        context.capture_brutal_socket(&stream);
        Ok(Box::new(stream))
    }

    fn stream_dialer(self: &Arc<Self>, context: &DialContext) -> tsudoku::StreamDialFn {
        if let Some(cfg) = &self.httpht {
            let dialer = self.get_or_create_httpht(cfg, context);
            return Arc::new(move || {
                let dialer = dialer.clone();
                Box::pin(async move {
                    Ok(Box::new(dialer.dial()) as Box<dyn mahoro_transport::sing_mux::MuxStream>)
                })
            });
        }
        let this = self.clone();
        let pooled = PooledDialContext::new(context);
        Arc::new(move || {
            let this = this.clone();
            let ctx = pooled.context();
            Box::pin(async move {
                let stream = this.dial_raw_tcp(&ctx).await?;
                Ok(Box::new(stream) as Box<dyn mahoro_transport::sing_mux::MuxStream>)
            })
        })
    }

    fn udp_dialer(self: &Arc<Self>, context: &DialContext) -> tsudoku::UdpDialFn {
        let this = self.clone();
        let pooled = PooledDialContext::new(context);
        Arc::new(move || {
            let this = this.clone();
            let ctx = pooled.context();
            Box::pin(async move {
                let peer =
                    resolve_proxy_peer(&this.host, this.port, this.ip_preference, &ctx.resolver)
                        .await?;
                if let Some(socket) = ctx.dial_datagram_via_proxy(peer).await? {
                    let relay = quic_socket::ConnectedProxy::new(socket, peer, true);
                    return Ok(tsudoku::UdpCarrier::Routed(DatagramQueue::new(Box::new(
                        relay,
                    ))));
                }
                let mut options = ctx.dialer.default_options().clone();
                options.interface_name = this.interface.clone().or(options.interface_name);
                options.routing_mark = this.routing_mark.or(options.routing_mark);
                let socket = ctx
                    .dialer
                    .bind_udp_for(wildcard_addr(peer), peer, Some(&options))?;
                Ok(tsudoku::UdpCarrier::Direct(socket, peer))
            })
        })
    }

    fn get_or_create_httpht(
        self: &Arc<Self>,
        cfg: &V2HttphtConfig,
        context: &DialContext,
    ) -> Arc<tsudoku::httpht::Dialer> {
        let mut slot = self
            .cached_httpht
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cached) = slot.as_ref().filter(|c| c.context.matches(context)) {
            return cached.dialer.clone();
        }
        let pooled = PooledDialContext::new(context);
        let dialer = if cfg.h3 {
            let this = self.clone();
            let server_name = cfg.server_name.clone();
            let h3_dial: tsudoku::httpht::H3DialFn = Arc::new(move || {
                let this = this.clone();
                let ctx = pooled.context();
                let server_name = server_name.clone();
                Box::pin(async move {
                    let mut dial_options = ctx.dialer.default_options().clone();
                    dial_options.interface_name =
                        this.interface.clone().or(dial_options.interface_name);
                    dial_options.routing_mark = this.routing_mark.or(dial_options.routing_mark);
                    let mut tls_opts = TlsClientOptions {
                        alpn: vec!["h3".to_owned()],
                        ..Default::default()
                    };
                    tls_opts
                        .custom_ca_pems
                        .extend_from_slice(ctx.custom_trust_certificates());
                    let mut tls =
                        mahoro_tls::quic::client_config(&tls_opts, mihomo_quic_provider())
                            .map_err(io::Error::other)?;
                    tls.resumption = Resumption::disabled();
                    let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
                    let mut config = ClientConfig::new(Arc::new(crypto));
                    config.transport_config(Arc::new(client_transport_config()));
                    let peer = resolve_proxy_peer(
                        &this.host,
                        this.port,
                        this.ip_preference,
                        &ctx.resolver,
                    )
                    .await?;
                    let endpoint = quic_socket::open_endpoint_config(
                        &ctx,
                        peer,
                        &dial_options,
                        None,
                        client_endpoint_config(),
                        PATH_MTU_DISCOVERY_AVAILABLE,
                    )
                    .await?;
                    let connection = endpoint
                        .connect_with(config, peer, &server_name)
                        .map_err(io::Error::other)?
                        .await
                        .map_err(io::Error::other)?;
                    Ok(QuicDialed {
                        connection,
                        endpoint,
                        peer: Some(peer.ip().to_canonical()),
                    })
                })
            });
            Arc::new(tsudoku::httpht::Dialer::new_h3(
                &cfg.url,
                &cfg.server_key,
                h3_dial,
            ))
        } else {
            let this = self.clone();
            let use_tls = cfg.tls;
            let server_name = cfg.server_name.clone();
            let http_dial: tsudoku::httpht::HttpDialFn = Arc::new(move || {
                let this = this.clone();
                let ctx = pooled.context();
                let server_name = server_name.clone();
                Box::pin(async move {
                    let stream = this.dial_raw_tcp(&ctx).await?;
                    if use_tls {
                        let roots = global_trust_roots(ctx.custom_trust_certificates());
                        let tls = TlsClient::new_httpmask(roots, true).map_err(io::Error::other)?;
                        let (wrapped, h2) = split_connect_tls(&tls, stream, &server_name).await?;
                        Ok((
                            Box::new(wrapped) as Box<dyn mahoro_transport::sing_mux::MuxStream>,
                            h2,
                        ))
                    } else {
                        Ok((
                            Box::new(stream) as Box<dyn mahoro_transport::sing_mux::MuxStream>,
                            false,
                        ))
                    }
                })
            });
            Arc::new(tsudoku::httpht::Dialer::new_http(
                &cfg.url,
                &cfg.server_key,
                http_dial,
            ))
        };
        *slot = Some(CachedV2Httpht {
            context: PooledDialContext::new(context),
            dialer: dialer.clone(),
        });
        dialer
    }

    async fn dial_tcp(
        self: &Arc<Self>,
        target: &SocksAddr,
        context: &DialContext,
    ) -> io::Result<BoxedStream> {
        if self.tcp_quic {
            let udp = self.udp_dialer(context);
            let stream = self.client(context).dial_quic_tcp(target, &udp).await?;
            Ok(Box::new(stream))
        } else {
            let dial = self.stream_dialer(context);
            let stream = self.client(context).dial_tcp(target, &dial).await?;
            Ok(Box::new(stream))
        }
    }

    async fn listen_datagrams(
        self: &Arc<Self>,
        context: &DialContext,
    ) -> io::Result<tsudoku::Datagrams> {
        if self.udp_quic {
            let udp = self.udp_dialer(context);
            self.client(context).listen_quic_udp(&udp).await
        } else {
            let dial = self.stream_dialer(context);
            self.client(context).listen_udp(&dial).await
        }
    }
}

struct V2DatagramSocket(tsudoku::Datagrams);

impl DatagramSocket for V2DatagramSocket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let addr = SocksAddr::from_socket_addr(target);
            if let Some(wire) = tsudoku::encode_datagram(&addr, payload) {
                self.0.write_datagram(&wire)?;
            }
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            loop {
                let msg = self.0.read_datagram().await?;
                let Some((addr, payload)) = tsudoku::decode_datagram(&msg) else {
                    continue;
                };
                let Some(sock) = addr.to_socket_addr() else {
                    continue;
                };
                let n = payload.len().min(buffer.len());
                buffer[..n].copy_from_slice(&payload[..n]);
                return Ok((n, sock));
            }
        })
    }
}

impl DatagramSocket for uot::Client<ClientStream<BoxedStream>> {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(uot::Client::send_to(self, payload, target))
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(uot::Client::recv_from(self, buffer))
    }
}

#[cfg(test)]
mod v2_tests;

#[cfg(test)]
mod authority_tests {
    use super::*;

    #[test]
    fn split_idna_lookup_and_wire_host_use_distinct_profiles() {
        let physical = "127.0.0.2";
        let raw = "Bücher.Fixture.test:80";
        let split = HttpMaskTarget::new_split(physical, 18443, false, raw).unwrap();
        assert_eq!(split.authority, "B%C3%BCcher.Fixture.test:80");
        assert_eq!(split.uri_authority, "xn--bcher-kva.fixture.test:80");
        assert_eq!(split.canonical_authority, "xn--bcher-kva.fixture.test:80");
        assert_eq!(split.host_header, "xn--Bcher-kva.Fixture.test");
        assert_eq!(split.logical_host, "xn--bcher-kva.fixture.test");
        assert_eq!(split.split_dial_host, "xn--bcher-kva.fixture.test");
        assert_eq!(split.port, Some(80));
        assert_eq!(split.server_name, "Bücher.Fixture.test");

        let ws = HttpMaskTarget::new(physical, 18443, false, raw).unwrap();
        assert_eq!(ws.host_header, "Bücher.Fixture.test");
        assert_eq!(ws.server_name, "Bücher.Fixture.test");

        let ascii =
            HttpMaskTarget::new_split(physical, 18443, true, "xn--bcher-kva.fixture.test:443")
                .unwrap();
        assert_eq!(ascii.split_dial_host, physical);
        assert_eq!(ascii.server_name, "xn--bcher-kva.fixture.test");
        assert_eq!(ascii.host_header, "xn--bcher-kva.fixture.test");
    }

    #[test]
    fn scoped_ip_and_effective_port_match_the_pinned_wire() {
        let physical = "127.0.0.2";
        let scoped = "[fe80::1%fixture]:0443";
        let split = HttpMaskTarget::new_split(physical, 18443, true, scoped).unwrap();
        assert_eq!(split.port, Some(443));
        assert_eq!(split.port_text(), Some("0443"));
        assert_eq!(split.uri_authority, "[fe80::1%25fixture]:0443");
        assert_eq!(split.canonical_authority, "[fe80::1%fixture]:0443");
        assert_eq!(split.host_header, scoped);
        assert_eq!(split.split_dial_host, physical);
        assert_eq!(split.server_name, "fe80::1%fixture");

        let ws = HttpMaskTarget::new(physical, 18443, true, scoped).unwrap();
        assert_eq!(ws.host_header, scoped);
        let ipv6 = HttpMaskTarget::new_split(physical, 18443, false, "2001:db8::5").unwrap();
        assert_eq!(ipv6.host_header, "[2001:db8::5]:18443");
        let ipv6 = HttpMaskTarget::new_split(physical, 18443, false, "[2001:db8::5]:80").unwrap();
        assert_eq!(ipv6.host_header, "[2001:db8::5]");
    }

    #[test]
    fn split_preserves_port_text_outside_socket_range() {
        for port in ["65536", "00065536", "18446744073709551616"] {
            let cover = format!("cover.fixture.test:{port}");
            let target = HttpMaskTarget::new_split("127.0.0.2", 18443, false, &cover).unwrap();
            assert_eq!(target.port, None);
            assert_eq!(target.port_text(), Some(port));
            assert_eq!(target.uri_authority, cover);
            assert_eq!(target.canonical_authority, cover);
            assert_eq!(target.host_header, cover);
        }
    }

    #[test]
    fn malformed_logical_authorities_fail_before_dial_in_both_modes() {
        for host in [
            "[2001:db8::5]",
            "cover.fixture.test:+80",
            ":80",
            "foo bar:80",
            "foo\nbar:80",
        ] {
            assert!(
                HttpMaskTarget::new("127.0.0.2", 18443, false, host).is_err(),
                "{host:?}"
            );
            assert!(
                HttpMaskTarget::new_split("127.0.0.2", 18443, false, host).is_err(),
                "{host:?}"
            );
        }
    }

    #[test]
    fn tcp_resolves_scoped_literals_without_dns() {
        let address = scoped_socket_address("fe80::1%42", 7440).unwrap();
        let SocketAddr::V6(address) = address else {
            panic!("expected IPv6 scope")
        };
        assert_eq!(address.ip().to_string(), "fe80::1");
        assert_eq!(address.port(), 7440);
        assert_eq!(address.scope_id(), 42);
        assert_eq!(
            scoped_socket_address("::ffff:127.0.0.1%42", 7440)
                .unwrap()
                .to_string(),
            "127.0.0.1:7440"
        );
        assert!(scoped_socket_address("example.com%42", 7440).is_none());
    }

    #[test]
    fn sudoku_v2_outbound_validates_options() {
        let (_srv_priv, srv_pub) = tsudoku::session::generate_key().unwrap();
        let (usr_priv, _) = tsudoku::session::generate_key().unwrap();

        let make = |extra: Vec<(&str, DynValue)>| {
            let mut map = indexmap::IndexMap::new();
            map.insert(
                "server".to_owned(),
                DynValue::String("127.0.0.1".to_owned()),
            );
            map.insert("port".to_owned(), DynValue::Int(8443));
            map.insert("key".to_owned(), DynValue::String(usr_priv.clone()));
            map.insert("server-key".to_owned(), DynValue::String(srv_pub.clone()));
            for (k, v) in extra {
                map.insert(k.to_owned(), v);
            }
            let dec = StructureDecoder::new_proxy_or_inbound(&map);
            SudokuAdapter::from_config("v2".to_owned(), &dec)
        };

        assert!(make(vec![]).is_ok());
        assert!(
            make(vec![(
                "table-type",
                DynValue::String("prefer_entropy".to_owned())
            )])
            .is_ok()
        );
        assert!(make(vec![("udp-mode", DynValue::String("force".to_owned()))]).is_ok());
        assert!(make(vec![("udp-mode", DynValue::String("off".to_owned()))]).is_ok());
        assert!(make(vec![("padding-rate", DynValue::Float(1.5))]).is_err());
        assert!(make(vec![("udp-mode", DynValue::String("bad".to_owned()))]).is_err());
        assert!(
            make(vec![(
                "table-type",
                DynValue::String("up_ascii_down_entropy".to_owned())
            )])
            .is_err()
        );

        let mut hm_force_no_tls = indexmap::IndexMap::new();
        hm_force_no_tls.insert(
            "host".to_owned(),
            DynValue::String("example.com".to_owned()),
        );
        assert!(
            make(vec![
                ("udp-mode", DynValue::String("force".to_owned())),
                ("httpmask", DynValue::Map(hm_force_no_tls)),
            ])
            .is_err()
        );

        let mut hm_v1_mode = indexmap::IndexMap::new();
        hm_v1_mode.insert("mode".to_owned(), DynValue::String("ws".to_owned()));
        assert!(make(vec![("httpmask", DynValue::Map(hm_v1_mode))]).is_err());

        let mut hm_valid = indexmap::IndexMap::new();
        hm_valid.insert(
            "host".to_owned(),
            DynValue::String("example.com".to_owned()),
        );
        hm_valid.insert("tls".to_owned(), DynValue::Bool(true));
        assert!(
            make(vec![
                ("udp-mode", DynValue::String("force".to_owned())),
                ("httpmask", DynValue::Map(hm_valid)),
            ])
            .is_ok()
        );
    }
}
