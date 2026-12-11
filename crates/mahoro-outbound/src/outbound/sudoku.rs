//! The named Sudoku outbound and its persistent multiplex carrier.

use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::IpFamily;
use mahoro_tls::{
    ca::{global_trust_roots, system_trust_roots},
    client::TlsClient,
};
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::sudoku::{
    httpmask,
    httpmask::{
        TunnelMode,
        env_proxy::{ProxyEndpoint, ProxyKind, proxy_for},
        proxy_tunnel::{basic_authorization, connect_http, connect_socks5},
        split_client::{SplitClient, SplitDial, SplitDialed, SplitReady},
        split_codec::SplitMode,
    },
    multiplex,
    raw::{self, ClientStream, EarlyClient},
    session::{SessionRequest, encode_address},
    uot,
};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext,
    DirectIpPreference, PooledDialContext, ProxyAdapter, ProxyType, TrackedDatagram,
    resolve_udp_target, with_remote_ip,
};

use super::resolve_target_addrs;

pub(super) struct SudokuAdapter {
    name: String,
    endpoint: Arc<Endpoint>,
    multiplex: Option<Mutex<Option<CachedRoute>>>,
    split_pool: Option<Mutex<Option<CachedSplitClient>>>,
    delays: DelayStore,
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
        let min = integer("padding-min")?;
        let max = integer("padding-max")?;
        let default_min = i64::from(options.padding_min);
        let default_max = i64::from(options.padding_max);
        let padding_min =
            min.unwrap_or_else(|| max.map_or(default_min, |max| default_min.min(max)));
        let padding_max =
            max.unwrap_or_else(|| min.map_or(default_max, |min| default_max.max(min)));
        for (name, padding) in [("padding-min", padding_min), ("padding-max", padding_max)] {
            if !(0..=100).contains(&padding) {
                return Err(format!("{name} must be between 0 and 100, got {padding}"));
            }
        }
        options.padding_min = padding_min as i32;
        options.padding_max = padding_max as i32;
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
            delays: DelayStore::new(),
        })
    }

    fn mux_route(
        &self,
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
            endpoint: self.endpoint.clone(),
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
        &self,
        cache: &Mutex<Option<CachedRoute>>,
        context: &DialContext,
        target: &SocksAddr,
    ) -> io::Result<BoxedStream> {
        let mut address = Vec::new();
        encode_address(target, &mut address)?;
        let address = bytes::Bytes::from(address);
        let route = self.mux_route(cache, context);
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
        let resolver = context.resolver.proxy_server();
        let targets = if let Some(family) = self.ip_preference.only() {
            resolver
                .resolve_real_ip_family(host, family)
                .await
                .map_err(io::Error::other)?
                .ips
                .into_iter()
                .map(|address| SocketAddr::new(address.to_canonical(), port))
                .collect()
        } else {
            resolve_target_addrs(host, None, port, resolver).await?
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
            let target = HttpMaskTarget::new(&self.host, self.port, *tls, host)?;
            if *mode != TunnelMode::WebSocket {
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
            let stream = self.dial_tcp(target.port, context).await?;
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
            let mut config =
                TlsClient::rustls_config_with_trust_roots(roots).map_err(io::Error::other)?;
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Some(Arc::new(TlsClient::from_rustls_config(config, None)))
        } else {
            None
        };
        let context = PooledDialContext::new(context);
        let proxy = env_proxy
            .map(|proxy| SplitProxy::new(proxy, origin_tls.as_ref(), target.server_name))
            .transpose()?;
        let forward_proxy = proxy
            .as_ref()
            .filter(|proxy| !tls && proxy.endpoint.kind() != ProxyKind::Socks5);
        let authorization = forward_proxy
            .and_then(SplitProxy::credentials)
            .map(|(username, password)| {
                http::HeaderValue::from_str(&basic_authorization(username, password))
            })
            .transpose()
            .map_err(io::Error::other)?;
        let forward = forward_proxy.is_some();
        let route = Arc::new(SplitRoute {
            endpoint: self.clone(),
            context: context.clone(),
            port: target.port,
            server_name: target.server_name.to_owned(),
            authority: target.authority.clone(),
            origin_tls,
            proxy,
        });
        let dial: SplitDial = Arc::new(move || {
            let route = route.clone();
            Box::pin(async move { route.dial().await })
        });
        let client = if forward {
            SplitClient::new_forward_proxy(
                &target.authority,
                &target.host_header,
                authorization,
                dial,
            )?
        } else if pool.is_some() && env_proxy.is_none() {
            SplitClient::new_reused(&target.host_header, tls, dial)?
        } else {
            SplitClient::new(&target.host_header, tls, dial)?
        };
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
                TlsClient::new_with_trust_roots(system_trust_roots()).map_err(io::Error::other)?;
            Box::new(
                tls.connect(stream, target.server_name)
                    .await
                    .map_err(io::Error::other)?,
            )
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
    port: u16,
    server_name: String,
    authority: String,
    origin_tls: Option<Arc<TlsClient>>,
    proxy: Option<SplitProxy>,
}

impl SplitRoute {
    async fn dial(&self) -> io::Result<SplitDialed> {
        let (host, port) = self
            .proxy
            .as_ref()
            .map_or((self.endpoint.host.as_str(), self.port), |proxy| {
                (proxy.endpoint.host.as_str(), proxy.port)
            });
        let context = self.context.context();
        let mut stream = self.endpoint.dial_address(host, port, &context).await?;
        let peer = stream.as_ref().remote_ip();
        if let Some(proxy) = &self.proxy {
            if let Some((connector, name)) = &proxy.tls {
                (stream, _) = split_connect_tls(connector, stream, name).await?;
            }
            stream = match proxy.endpoint.kind() {
                ProxyKind::Socks5 => {
                    connect_socks5(stream, &self.server_name, self.port, proxy.credentials())
                        .await?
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
                TlsClient::new_with_trust_roots(system_trust_roots()).map_err(io::Error::other)?;
            Some((Arc::new(connector), endpoint.host.clone()))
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
    let stream = tokio::time::timeout(Duration::from_secs(10), connector.connect(stream, name))
        .await?
        .map_err(io::Error::other)?;
    let http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
    Ok((Box::new(stream), http2))
}

struct HttpMaskTarget<'a> {
    port: u16,
    server_name: &'a str,
    host_header: String,
    authority: String,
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
        let socket_port = port.parse::<u16>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid Sudoku HTTPMask port: {port}"),
            )
        })?;
        let authority_host = authority_host(host);
        let authority = format!("{authority_host}:{port}");
        let host_header = if port == if tls { "443" } else { "80" } {
            authority_host.into_owned()
        } else {
            authority.clone()
        };
        Ok(Self {
            port: socket_port,
            server_name: host,
            host_header,
            authority,
        })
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

fn split_host_port(authority: &str) -> Option<(&str, &str)> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, port) = bracketed.split_once("]:")?;
        (!port.contains(':')).then_some((host, port))
    } else {
        let (host, port) = authority.rsplit_once(':')?;
        (!host.contains(':')).then_some((host, port))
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
            if let Some(cache) = &self.multiplex {
                return self.open_mux(cache, context, &target).await;
            }
            let Connected {
                mut stream, peer, ..
            } = self
                .endpoint
                .connect(context, self.split_pool.as_ref())
                .await?;
            SessionRequest::Tcp(target).write(&mut stream).await?;
            Ok(with_remote_ip(Box::new(stream), peer))
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            validate_destination(metadata)?;
            let destination = resolve_udp_target(&context.resolver, metadata).await?;
            let Connected { mut stream, .. } = self
                .endpoint
                .connect(context, self.split_pool.as_ref())
                .await?;
            SessionRequest::UdpOverTcp.write(&mut stream).await?;
            Ok(TrackedDatagram {
                socket: Box::new(uot::Client::new(stream)),
                destination,
                direct_ip_preference: None,
                chain: vec![self.name.clone()],
                provider_chain: vec![self.provider_name().to_owned()],
                remote_destination: self.endpoint.host.clone(),
            })
        })
    }

    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }

    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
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
