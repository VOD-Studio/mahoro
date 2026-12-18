//! Mihomo's GOST relay outbound.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::IpFamily;
use mahoro_tls::client::TlsClientOptions;
use mahoro_transport::gost::{self, Datagrams};
use mahoro_transport::smux::{self, KeepAlive, SessionOptions};
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::ws::{WsOptions, connect_ws};

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext,
    DirectIpPreference, ProxyAdapter, ProxyType, TrackedDatagram, resolve_direct_udp_target,
    with_remote_ip,
};

use super::{
    ClientKeyFiles, StreamTls, TlsLayer, metadata_to_socks_addr, resolve_target_addrs,
    wrap_server_tls,
};

pub(super) struct GostRelay {
    name: String,
    server: String,
    port: u16,
    username: String,
    password: String,
    forward: bool,
    udp: bool,
    mux: bool,
    ws: Option<WsOptions>,
    tls: Option<TlsClientOptions>,
    key_files: Option<ClientKeyFiles>,
    interface: Option<String>,
    routing_mark: Option<u32>,
    preference: DirectIpPreference,
    delays: DelayStore,
}

impl GostRelay {
    pub(super) fn from_config(
        name: String,
        fields: &StructureDecoder<'_>,
        home: &Path,
    ) -> Result<Self, String> {
        let text = |field| {
            fields
                .get_string_opt(field)
                .map_err(|error| error.to_string())
        };
        let integer = |field| fields.get_i64_opt(field).map_err(|error| error.to_string());
        let flag = |field| {
            fields
                .get_bool_opt(field)
                .map(|value| value.unwrap_or_default())
                .map_err(|error| error.to_string())
        };
        let server = text("server")?.filter(|server| !server.is_empty());
        let port = integer("port")?
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port != 0);
        let (Some(server), Some(port)) = (server, port) else {
            return Err(format!(
                "gost-relay {name} requires a valid server and port"
            ));
        };
        let ws_enabled = flag("ws")?;
        let mut ws_host_header = None;
        let ws = if ws_enabled {
            let mut opts = WsOptions {
                path: "/ws".to_owned(),
                host: server.clone(),
                ..WsOptions::default()
            };
            match fields.get("ws-opts") {
                None | Some(DynValue::Null) => {}
                Some(DynValue::Map(ws_map)) => {
                    let ws_decoder = StructureDecoder::new_weak(ws_map);
                    if let Some(path) = ws_decoder
                        .get_string_opt("path")
                        .map_err(|error| error.to_string())?
                        .filter(|path| !path.is_empty())
                    {
                        opts.path = path;
                    }
                    match ws_map.get("headers") {
                        None | Some(DynValue::Null) => {}
                        Some(DynValue::Map(headers)) => {
                            let hdr_decoder = StructureDecoder::new_weak(headers);
                            for key in headers.keys() {
                                if let Some(value) = hdr_decoder
                                    .get_string_opt(key)
                                    .map_err(|error| error.to_string())?
                                {
                                    if key.eq_ignore_ascii_case("host") {
                                        if !value.is_empty() {
                                            ws_host_header = Some(value.clone());
                                            opts.host = value;
                                        }
                                    } else {
                                        opts.headers.push((key.clone(), value));
                                    }
                                }
                            }
                        }
                        Some(_) => return Err("'ws-opts.headers' is not a map".to_owned()),
                    }
                }
                Some(_) => return Err("'ws-opts' is not a map".to_owned()),
            }
            Some(opts)
        } else {
            None
        };
        let mut key_files = None;
        let tls = if flag("tls")? {
            let server_name = text("sni")?
                .filter(|name| !name.is_empty())
                .or(ws_host_header);
            let mut options = TlsClientOptions {
                server_name,
                certificate_name: text("name-cert-verify")?.filter(|name| !name.is_empty()),
                alpn: if ws_enabled {
                    vec!["http/1.1".to_owned()]
                } else {
                    Vec::new()
                },
                skip_cert_verify: flag("skip-cert-verify")?,
                fingerprint: text("fingerprint")?,
                client_fingerprint: text("client-fingerprint")?,
                ..Default::default()
            };
            key_files = ClientKeyFiles::configure(
                &mut options,
                home,
                text("certificate")?,
                text("private-key")?,
                "gost-relay",
            )?;
            Some(options)
        } else {
            None
        };
        Ok(Self {
            name,
            server,
            port,
            username: text("username")?.unwrap_or_default(),
            password: text("password")?.unwrap_or_default(),
            forward: flag("forward")?,
            udp: flag("udp")?,
            mux: flag("mux")?,
            ws,
            tls,
            key_files,
            interface: text("interface-name")?.filter(|name| !name.is_empty()),
            routing_mark: integer("routing-mark")?
                .map(|mark| mark as u32)
                .filter(|mark| *mark != 0),
            preference: DirectIpPreference::from_config(&text("ip-version")?.unwrap_or_default()),
            delays: DelayStore::default(),
        })
    }

    async fn tcp(&self, ctx: &DialContext) -> io::Result<BoxedStream> {
        if let Some(upstream) = ctx.dial_via_proxy(&self.server, self.port).await? {
            return Ok(upstream);
        }
        let resolver = ctx.resolver.proxy_server();
        let targets = if let Some(family) = self.preference.only() {
            resolver
                .resolve_real_ip_family(&self.server, family)
                .await
                .map_err(io::Error::other)?
                .ips
                .into_iter()
                .map(|address| SocketAddr::new(address.to_canonical(), self.port))
                .collect()
        } else {
            resolve_target_addrs(&self.server, None, self.port, resolver).await?
        };
        let mut options = ctx.dialer.default_options().clone();
        options.interface_name = self.interface.clone().or(options.interface_name);
        options.routing_mark = self.routing_mark.or(options.routing_mark);
        let stream = if let Some(family) = self.preference.preferred() {
            ctx.dialer
                .dial_tcp_preferred(&targets, family == IpFamily::V6, Some(&options))
                .await?
        } else {
            ctx.dialer
                .dial_tcp_concurrent(&targets, Some(&options))
                .await?
        };
        Ok(Box::new(stream))
    }

    async fn connect(
        &self,
        target: &SocksAddr,
        udp: bool,
        ctx: &DialContext,
    ) -> io::Result<BoxedStream> {
        let tcp = self.tcp(ctx).await?;
        let peer = tcp.remote_ip();
        let mut stream = if let Some(tls) = &self.tls {
            let options = ClientKeyFiles::tls_options(tls, self.key_files.as_ref()).await?;
            wrap_server_tls(
                tcp,
                &self.server,
                Some(StreamTls {
                    options: options.as_ref(),
                    layer: &TlsLayer::Standard,
                    websocket: self.ws.is_some(),
                }),
                false,
                ctx,
            )
            .await?
            .stream
        } else {
            tcp
        };
        if let Some(ws) = &self.ws {
            stream = Box::new(connect_ws(stream, ws).await?);
        }
        if self.mux {
            let options = SessionOptions {
                keep_alive: Some(
                    KeepAlive::new(Duration::from_secs(10), Duration::from_secs(30))
                        .expect("default smux keepalive is valid"),
                ),
                ..SessionOptions::default()
            };
            stream = Box::new(smux::open_single_with_options(stream, options).await?);
        }
        let destination = (!self.forward).then_some(target);
        let stream = gost::open(stream, destination, udp, &self.username, &self.password).await?;
        Ok(with_remote_ip(Box::new(stream), peer))
    }

    fn connect_error(&self, udp: bool, error: io::Error) -> io::Error {
        let addr = SocksAddr::parse_host_port(&self.server, self.port);
        let protocol = if udp { "udp connect" } else { "connect" };
        io::Error::new(error.kind(), format!("{addr} {protocol} error: {error}"))
    }
}

impl ProxyAdapter for GostRelay {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::GostRelay
    }

    fn support_udp(&self) -> bool {
        self.udp
    }

    fn support_smux(&self) -> bool {
        self.mux
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            self.connect(&metadata_to_socks_addr(metadata)?, false, ctx)
                .await
                .map_err(|error| self.connect_error(false, error))
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let destination = resolve_direct_udp_target(&ctx.resolver, metadata, self.preference)
                .await
                .map_err(|error| {
                    io::Error::new(error.kind(), format!("can't resolve ip: {error}"))
                })?;
            let stream = self
                .connect(&SocksAddr::from_socket_addr(destination), true, ctx)
                .await
                .map_err(|error| self.connect_error(true, error))?;
            Ok(TrackedDatagram {
                socket: Box::new(Datagrams::new(stream, destination)),
                destination,
                direct_ip_preference: Some(self.preference),
                chain: vec![self.name.clone()],
                provider_chain: vec![self.provider_name().to_owned()],
                remote_destination: self.server.clone(),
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

impl DatagramSocket for Datagrams<BoxedStream> {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(Datagrams::send_to(self, payload, target))
    }

    fn recv_from<'a>(
        &'a self,
        output: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(Datagrams::recv_from(self, output))
    }
}
