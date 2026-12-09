use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use indexmap::IndexMap;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::IpFamily;
use mahoro_tls::client::TlsClientOptions;
use mahoro_tls::fingerprint;
use mahoro_transport::anytls::{PoolOptions, SessionPool};
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::uot::{UotClient, UotVersion};

use crate::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, DirectIpPreference,
    ProxyAdapter, ProxyType, TrackedDatagram, resolve_udp_target, with_remote_ip,
};

use super::{
    ClientKeyFiles, ShadowTlsClient, StreamNetwork, StreamTls, TlsLayer, ech,
    metadata_to_socks_addr, parse_proxy_jls, parse_restls, parse_shadow_tls, parse_tls_opts,
    resolve_target_addrs, wrap_server_tls,
};

pub(super) struct AnyTlsAdapter {
    name: String,
    server: String,
    port: u16,
    tls: TlsClientOptions,
    tls_layer: TlsLayer,
    client_key_files: Option<ClientKeyFiles>,
    interface: Option<String>,
    routing_mark: Option<u32>,
    preference: DirectIpPreference,
    pool: SessionPool,
    udp: bool,
    delays: DelayStore,
}

impl AnyTlsAdapter {
    pub(super) fn from_config(
        name: String,
        server: String,
        port: u16,
        map: &IndexMap<String, DynValue>,
        home: &Path,
    ) -> Result<Self, String> {
        let fields = StructureDecoder::new_proxy_or_inbound(map);
        let text = |key| {
            fields
                .get_string_opt(key)
                .map_err(|error| error.to_string())
        };
        let integer = |key| {
            fields
                .get_i64_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let flag = |key| {
            fields
                .get_bool_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let password =
            text("password")?.ok_or_else(|| format!("anytls proxy `{name}` missing `password`"))?;
        let duration = |key| {
            integer(key).map(|seconds: i64| {
                Duration::from_nanos(seconds.wrapping_mul(1_000_000_000).max(0) as u64)
            })
        };
        let pool = SessionPool::new(
            password.into_bytes(),
            text("client-metadata")?.unwrap_or_default(),
            PoolOptions {
                idle_check_interval: duration("idle-session-check-interval")?,
                idle_timeout: duration("idle-session-timeout")?,
                min_idle_sessions: usize::try_from(integer("min-idle-session")?)
                    .unwrap_or_default(),
                disable_reuse: flag("disable-reuse")?,
            },
        )
        .map_err(|error| error.to_string())?;

        let mut tls = parse_tls_opts(map, &server);
        tls.server_name = text("sni")?
            .filter(|sni| !sni.is_empty())
            .or_else(|| Some(server.clone()));
        tls.certificate_name = text("name-cert-verify")?.filter(|name| !name.is_empty());
        tls.client_fingerprint = text("client-fingerprint")?;
        let ech = ech::parse(map.get("ech-opts"))?;
        let tls_layer = if let Some(layer) = parse_shadow_tls(&fields, true)? {
            if !map.contains_key("alpn") {
                tls.alpn = ["h2", "http/1.1"].map(str::to_owned).to_vec();
            }
            TlsLayer::ShadowTls(layer)
        } else if let Some(layer) = parse_restls(&fields, true)? {
            TlsLayer::Restls(layer.with_browser_profile(&tls)?)
        } else if let Some(layer) =
            parse_proxy_jls(&fields, &server, &StreamNetwork::Tcp, "sni", true)?
        {
            layer
        } else {
            tls.ech = ech;
            TlsLayer::Standard
        };
        let profile = tls.client_fingerprint.as_deref();
        let native_fingerprint = match tls_layer {
            TlsLayer::Standard
            | TlsLayer::Restls(_)
            | TlsLayer::FingerprintedJls(_)
            | TlsLayer::ShadowTls(ShadowTlsClient::V1 | ShadowTlsClient::V2(_)) => true,
            TlsLayer::ShadowTls(ShadowTlsClient::V3(_)) => profile != Some("randomized"),
            _ => false,
        };
        if !native_fingerprint && profile.is_some_and(fingerprint::supported) {
            return Err(
                "requested AnyTLS client fingerprint is unavailable for this TLS layer".to_owned(),
            );
        }
        let client_key_files = if matches!(tls_layer, TlsLayer::Standard | TlsLayer::ShadowTls(_)) {
            ClientKeyFiles::configure(
                &mut tls,
                home,
                text("certificate")?,
                text("private-key")?,
                "AnyTLS",
            )?
        } else {
            None
        };
        Ok(Self {
            name,
            server,
            port,
            tls,
            tls_layer,
            client_key_files,
            pool,
            interface: text("interface-name")?.filter(|name| !name.is_empty()),
            routing_mark: Some(integer("routing-mark")? as u32).filter(|&mark| mark != 0),
            preference: DirectIpPreference::from_config(&text("ip-version")?.unwrap_or_default()),
            udp: flag("udp")?,
            delays: DelayStore::default(),
        })
    }

    async fn transport(&self, ctx: &DialContext) -> io::Result<(BoxedStream, Option<IpAddr>)> {
        let tcp: BoxedStream =
            if let Some(stream) = ctx.dial_via_proxy(&self.server, self.port).await? {
                stream
            } else {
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
                let tcp = if let Some(family) = self.preference.preferred() {
                    ctx.dialer
                        .dial_tcp_preferred(&targets, family == IpFamily::V6, Some(&options))
                        .await?
                } else {
                    ctx.dialer
                        .dial_tcp_concurrent(&targets, Some(&options))
                        .await?
                };
                Box::new(tcp)
            };
        let options =
            ClientKeyFiles::tls_options(&self.tls, self.client_key_files.as_ref()).await?;
        if matches!(self.tls_layer, TlsLayer::Standard)
            && options
                .client_fingerprint
                .as_deref()
                .is_some_and(fingerprint::supported)
        {
            let peer = tcp.remote_ip();
            let options = ech::resolve(&options, &self.server, ctx).await?;
            let stream = fingerprint::connect(tcp, &options, &self.server, false)
                .await
                .map_err(|(error, _)| io::Error::other(error))?;
            return Ok((Box::new(stream), peer));
        }
        let tls = StreamTls {
            options: &options,
            layer: &self.tls_layer,
        };
        let transport = wrap_server_tls(tcp, &self.server, Some(tls), false, ctx).await?;
        Ok((transport.stream, transport.peer))
    }

    async fn open(&self, target: &SocksAddr, ctx: &DialContext) -> io::Result<BoxedStream> {
        let (stream, peer) = self.pool.connect(target, self.transport(ctx)).await?;
        Ok(with_remote_ip(Box::new(stream), peer))
    }
}

impl ProxyAdapter for AnyTlsAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::AnyTls
    }

    fn support_udp(&self) -> bool {
        self.udp
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move { self.open(&metadata_to_socks_addr(metadata)?, ctx).await })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            if !self.udp {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "AnyTLS UDP is disabled",
                ));
            }
            let destination = resolve_udp_target(&ctx.resolver, metadata).await?;
            let version = UotVersion::V2;
            let stream = self.open(&version.destination(), ctx).await?;
            let socket = UotClient::connect(stream, version, destination).await?;
            Ok(TrackedDatagram {
                socket: Box::new(socket),
                destination,
                direct_ip_preference: None,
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
