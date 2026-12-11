//! TrustTunnel outbound over TLS and HTTP/2.

use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::IpFamily;
use mahoro_tls::client::TlsClientOptions;
use mahoro_transport::trusttunnel::Client;

use super::{
    ClientKeyFiles, StreamTls, ech, metadata_to_socks_addr, resolve_target_addrs, wrap_server_tls,
};
use crate::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, DirectIpPreference,
    ProxyAdapter, ProxyType, with_remote_ip,
};

pub(super) struct TrustTunnel {
    name: String,
    server: String,
    port: u16,
    tls: TlsClientOptions,
    key_files: Option<ClientKeyFiles>,
    interface: Option<String>,
    routing_mark: Option<u32>,
    preference: DirectIpPreference,
    client: Client,
    delays: DelayStore,
}

pub(super) fn parse_alpn(fields: &StructureDecoder<'_>) -> Result<(bool, Vec<String>), String> {
    let quic = fields
        .get_bool_opt("quic")
        .map_err(|error| error.to_string())?
        .unwrap_or_default();
    let required = if quic { "h3" } else { "h2" };
    let mut alpn = fields
        .get_string_slice_opt("alpn")
        .map_err(|error| error.to_string())?
        .unwrap_or_default();
    if alpn.is_empty() {
        alpn.push(required.to_owned());
    } else if !alpn.iter().any(|protocol| protocol == required) {
        return Err(format!("require alpn {required}"));
    }
    Ok((quic, alpn))
}

impl TrustTunnel {
    pub(super) fn from_config(
        name: String,
        server: String,
        port: u16,
        fields: &StructureDecoder<'_>,
        home: &Path,
    ) -> Result<Self, String> {
        let text = |key| {
            fields
                .get_string_opt(key)
                .map_err(|error| error.to_string())
        };
        let number = |key| {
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
        let (quic, alpn) = parse_alpn(fields)?;
        if quic || flag("udp")? || flag("health-check")? {
            return Err("trusttunnel outbound is unavailable".to_owned());
        }
        let mut tls = TlsClientOptions {
            server_name: text("sni")?.filter(|name| !name.is_empty()),
            certificate_name: text("name-cert-verify")?.filter(|name| !name.is_empty()),
            skip_cert_verify: flag("skip-cert-verify")?,
            fingerprint: text("fingerprint")?,
            client_fingerprint: text("client-fingerprint")?,
            alpn,
            ech: ech::parse(fields.get("ech-opts"))?,
            ..Default::default()
        };
        let key_files = ClientKeyFiles::configure(
            &mut tls,
            home,
            text("certificate")?,
            text("private-key")?,
            "trusttunnel",
        )?;
        let credential = |key| match fields.get(key) {
            Some(DynValue::ByteString(bytes)) => Ok(Cow::Borrowed(bytes.as_slice())),
            _ => Ok::<_, String>(Cow::Owned(text(key)?.unwrap_or_default().into_bytes())),
        };
        let client = Client::new(
            credential("username")?.as_ref(),
            credential("password")?.as_ref(),
            number("max-connections")?,
            number("min-streams")?,
            number("max-streams")?,
        );
        let routing_mark = number("routing-mark")? as u32;
        Ok(Self {
            name,
            server,
            port,
            tls,
            key_files,
            interface: text("interface-name")?.filter(|name| !name.is_empty()),
            routing_mark: (routing_mark != 0).then_some(routing_mark),
            preference: DirectIpPreference::from_config(&text("ip-version")?.unwrap_or_default()),
            client,
            delays: DelayStore::default(),
        })
    }

    async fn dial_server(&self, ctx: &DialContext) -> io::Result<(BoxedStream, Option<IpAddr>)> {
        let tcp = if let Some(stream) = ctx.dial_via_proxy(&self.server, self.port).await? {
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
            let stream = if let Some(family) = self.preference.preferred() {
                ctx.dialer
                    .dial_tcp_preferred(&targets, family == IpFamily::V6, Some(&options))
                    .await?
            } else {
                ctx.dialer
                    .dial_tcp_concurrent(&targets, Some(&options))
                    .await?
            };
            Box::new(stream)
        };
        let tls = ClientKeyFiles::tls_options(&self.tls, self.key_files.as_ref()).await?;
        // The Go client sends the HTTP/2 preface even without negotiated ALPN.
        let transport = wrap_server_tls(
            tcp,
            &self.server,
            Some(StreamTls::from(tls.as_ref())),
            false,
            ctx,
        )
        .await?;
        Ok((transport.stream, transport.peer))
    }
}

impl ProxyAdapter for TrustTunnel {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::TrustTunnel
    }

    fn support_udp(&self) -> bool {
        false
    }

    fn support_uot(&self) -> bool {
        true
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let target = metadata_to_socks_addr(metadata)?;
            let (stream, peer) = self.client.dial(&target, || self.dial_server(ctx)).await?;
            Ok(with_remote_ip(Box::new(stream), peer))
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
