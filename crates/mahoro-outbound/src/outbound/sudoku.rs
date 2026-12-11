//! The named Sudoku outbound and its persistent multiplex carrier.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::IpFamily;
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::sudoku::{
    multiplex,
    raw::{self, ClientStream},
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
    delays: DelayStore,
}

struct Endpoint {
    host: String,
    port: u16,
    config: raw::Config,
    legacy_path_root: Option<String>,
    interface: Option<String>,
    routing_mark: Option<u32>,
    ip_preference: DirectIpPreference,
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
        // These flat fields are used by the tunnel modes.
        flag("http-mask-tls")?;
        text("http-mask-host")?;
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
                nested
                    .get_bool_opt("tls")
                    .map_err(|error| error.to_string())?;
                nested_text("host")?;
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
        if mask && !matches!(mode_kind.as_str(), "" | "legacy") {
            return Err(format!(
                "Sudoku HTTPMask {mode_kind} outbound is unavailable"
            ));
        }
        Ok(Self {
            name,
            endpoint: Arc::new(Endpoint {
                host,
                port,
                config,
                legacy_path_root: mask.then(|| root.to_owned()),
                interface: text("interface-name")?.filter(|name| !name.is_empty()),
                routing_mark: integer("routing-mark")?
                    .map(|mark| mark as u32)
                    .filter(|mark| *mark != 0),
                ip_preference: DirectIpPreference::from_config(
                    &text("ip-version")?.unwrap_or_default(),
                ),
            }),
            multiplex: (mux == "on").then(Mutex::default),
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
    async fn dial_tcp(&self, context: &DialContext) -> io::Result<BoxedStream> {
        if let Some(upstream) = context.dial_via_proxy(&self.host, self.port).await? {
            return Ok(upstream);
        }
        let resolver = context.resolver.proxy_server();
        let targets = if let Some(family) = self.ip_preference.only() {
            resolver
                .resolve_real_ip_family(&self.host, family)
                .await
                .map_err(io::Error::other)?
                .ips
                .into_iter()
                .map(|address| SocketAddr::new(address.to_canonical(), self.port))
                .collect()
        } else {
            resolve_target_addrs(&self.host, None, self.port, resolver).await?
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
        &self,
        context: &DialContext,
    ) -> io::Result<(ClientStream<BoxedStream>, Option<IpAddr>)> {
        let stream = self.dial_tcp(context).await?;
        let peer = stream.remote_ip();
        let stream = if let Some(path_root) = &self.legacy_path_root {
            let authority = if self.host.contains(':') {
                format!("[{}]:{}", self.host, self.port)
            } else {
                format!("{}:{}", self.host, self.port)
            };
            self.config
                .connect_legacy(stream, &authority, path_root)
                .await?
        } else {
            self.config.connect(stream).await?
        };
        Ok((stream, peer))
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
        let (mut stream, peer) = self.endpoint.connect(context).await?;
        SessionRequest::Multiplex.write(&mut stream).await?;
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
            let (mut stream, peer) = self.endpoint.connect(context).await?;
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
            let (mut stream, _) = self.endpoint.connect(context).await?;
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
