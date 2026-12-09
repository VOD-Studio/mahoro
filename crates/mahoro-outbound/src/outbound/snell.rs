use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_tls::client::TlsClientOptions;
use mahoro_tls::jls::JlsClient;
use mahoro_transport::restls::RestlsClient;
use mahoro_transport::snell::{
    SnellClient, SnellDatagrams, SnellPool, SnellVersion, V6Mode, validate_v6_psk,
};

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext, ProxyAdapter,
    ProxyType, TrackedDatagram, resolve_udp_target, with_remote_ip,
};

use super::{
    ClientKeyFiles, ShadowTlsClient, SimpleObfsOptions, StreamTls, configured_browser_fingerprint,
    dial_server_transport, validate_shadow_tls_fingerprint,
};

pub(super) struct SnellAdapter {
    name: String,
    server: String,
    port: u16,
    version: SnellVersion,
    udp: bool,
    psk: Vec<u8>,
    obfs: Option<SnellObfs>,
    pool: Option<Arc<SnellPool<BoxedStream>>>,
    delays: DelayStore,
}

enum SnellObfs {
    Simple(SimpleObfsOptions),
    ShadowTls(Box<SnellShadowTls>),
    Jls(JlsClient),
    Restls(Box<RestlsClient>),
}

struct SnellShadowTls {
    client: ShadowTlsClient,
    options: TlsClientOptions,
    key_files: Option<ClientKeyFiles>,
}

impl SnellObfs {
    fn parse(fields: &StructureDecoder<'_>, home: &Path) -> Result<Option<Self>, String> {
        let value = fields.get("obfs-opts");
        if let Some(DynValue::Map(options)) = value {
            let options = StructureDecoder::new_weak(options);
            match options
                .get_string_opt("mode")
                .map_err(|error| error.to_string())?
                .as_deref()
            {
                Some("shadow-tls") => {
                    return SnellShadowTls::parse(&options, fields, home)
                        .map(|shadow| Some(Self::ShadowTls(Box::new(shadow))));
                }
                Some("jls") => {
                    if configured_browser_fingerprint(fields)? {
                        return Err("requested JLS client fingerprint is unavailable".to_owned());
                    }
                    let text = |key| {
                        options
                            .get_string_opt(key)
                            .map(Option::unwrap_or_default)
                            .map_err(|error| error.to_string())
                    };
                    return JlsClient::new(
                        text("host")?,
                        &text("username")?,
                        &text("password")?,
                        parse_alpn(&options)?,
                    )
                    .map(|client| Some(Self::Jls(client)));
                }
                Some("restls") => {
                    return Self::restls(&options, fields)
                        .map(|client| Some(Self::Restls(Box::new(client))));
                }
                _ => {}
            }
        }
        Ok(SimpleObfsOptions::parse_optional(value)?.map(Self::Simple))
    }

    fn restls(
        options: &StructureDecoder<'_>,
        fields: &StructureDecoder<'_>,
    ) -> Result<RestlsClient, String> {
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
        let fingerprint = fields
            .get_string_opt("client-fingerprint")
            .map_err(|error| error.to_string())?;
        if matches!(
            fingerprint.as_deref(),
            Some("chrome" | "firefox" | "safari" | "ios")
        ) {
            return Err("requested Restls client fingerprint is unavailable".to_owned());
        }
        let tls = TlsClientOptions {
            server_name: text("host")?,
            certificate_name: text("name-cert-verify")?.filter(|name| !name.is_empty()),
            alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
            skip_cert_verify: flag("skip-cert-verify")?,
            fingerprint: text("fingerprint")?,
            ..TlsClientOptions::default()
        };
        RestlsClient::new(
            &text("password")?.unwrap_or_default(),
            &text("restls-script")?.unwrap_or_default(),
            &text("version-hint")?.unwrap_or_default(),
            flag("force-tls12")?,
            tls,
        )
    }
}

impl SnellShadowTls {
    fn parse(
        options: &StructureDecoder<'_>,
        fields: &StructureDecoder<'_>,
        home: &Path,
    ) -> Result<Self, String> {
        let text = |key| {
            options
                .get_string_opt(key)
                .map_err(|error| error.to_string())
        };
        if options.get("host").is_none() {
            return Err("snell ShadowTLS requires an obfs-opts host".to_owned());
        }
        let version = options
            .get_i64_opt("version")
            .map_err(|error| error.to_string())?
            .unwrap_or(2);
        let client = ShadowTlsClient::new(version, text("password")?.unwrap_or_default())?;
        validate_shadow_tls_fingerprint(&client, fields)?;
        let alpn =
            parse_alpn(options)?.unwrap_or_else(|| vec!["h2".to_owned(), "http/1.1".to_owned()]);
        let mut tls = TlsClientOptions {
            server_name: text("host")?,
            certificate_name: text("name-cert-verify")?.filter(|name| !name.is_empty()),
            alpn,
            skip_cert_verify: options
                .get_bool_opt("skip-cert-verify")
                .map_err(|error| error.to_string())?
                .unwrap_or_default(),
            fingerprint: text("fingerprint")?,
            ..TlsClientOptions::default()
        };
        let key_files = ClientKeyFiles::configure(
            &mut tls,
            home,
            text("certificate")?,
            text("private-key")?,
            "ShadowTLS",
        )?;
        Ok(Self {
            client,
            options: tls,
            key_files,
        })
    }
}

fn parse_alpn(options: &StructureDecoder<'_>) -> Result<Option<Vec<String>>, String> {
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

impl SnellAdapter {
    pub(super) fn from_config(
        name: String,
        server: String,
        port: u16,
        fields: &StructureDecoder<'_>,
        home: &Path,
    ) -> Result<Self, String> {
        let requested_version = fields
            .get_i64_opt("version")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let mode = fields
            .get_string_opt("mode")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let version = match requested_version {
            0 | 1 => SnellVersion::V1,
            2 => SnellVersion::V2,
            3 => SnellVersion::V3,
            4 | 5 => SnellVersion::V4,
            6 => SnellVersion::V6(V6Mode::parse(&mode)?),
            _ => return Err(format!("unsupported Snell version: {requested_version}")),
        };
        if requested_version != 6 && !mode.is_empty() {
            return Err("Snell mode is only supported on version 6".to_owned());
        }
        let udp = fields
            .get_bool_opt("udp")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        if udp && matches!(version, SnellVersion::V1 | SnellVersion::V2) {
            let version = requested_version.max(1);
            return Err(format!("snell version {version} not support UDP"));
        }
        let psk = fields
            .get_string_opt("psk")
            .map_err(|error| error.to_string())?
            .ok_or_else(|| format!("snell proxy `{name}` missing `psk`"))?
            .into_bytes();
        let obfs = SnellObfs::parse(fields, home)?;
        if requested_version == 6 {
            validate_v6_psk(&psk)?;
            if let Some(SnellObfs::Simple(options)) = &obfs {
                let mode = match options.mode {
                    super::SimpleObfsMode::Http => "http",
                    super::SimpleObfsMode::Tls => "tls",
                };
                return Err(format!("snell version 6 does not support obfs mode {mode}"));
            }
        }
        let reuse = fields
            .get_bool_opt("reuse")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let pool = (matches!(version, SnellVersion::V2)
            || matches!(version, SnellVersion::V4 | SnellVersion::V6(_)) && reuse)
            .then(|| Arc::new(SnellPool::new(version)));
        Ok(Self {
            name,
            server,
            port,
            version,
            udp,
            psk,
            obfs,
            pool,
            delays: DelayStore::new(),
        })
    }

    async fn connect_transport(
        &self,
        ctx: &DialContext,
    ) -> io::Result<(BoxedStream, Option<IpAddr>)> {
        if let Some(SnellObfs::ShadowTls(shadow)) = &self.obfs {
            let options =
                ClientKeyFiles::tls_options(&shadow.options, shadow.key_files.as_ref()).await?;
            let tls = StreamTls {
                options: &options,
                shadow_tls: Some(&shadow.client),
            };
            return dial_server_transport(&self.server, self.port, Some(tls), false, ctx).await;
        }
        let (stream, peer) =
            dial_server_transport(&self.server, self.port, None, false, ctx).await?;
        let stream = match &self.obfs {
            Some(SnellObfs::Simple(obfs)) => obfs.wrap(stream, self.port)?,
            Some(SnellObfs::Jls(jls)) => Box::new(jls.connect(stream).await?),
            Some(SnellObfs::Restls(restls)) => {
                Box::new(restls.connect(stream, &self.server).await?)
            }
            _ => stream,
        };
        Ok((stream, peer))
    }
}

impl ProxyAdapter for SnellAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::Snell
    }

    fn support_udp(&self) -> bool {
        self.udp
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let host = metadata.host_or_ip();
            if let Some(pool) = &self.pool {
                let (stream, peer) = pool
                    .connect(
                        &self.psk,
                        &host,
                        metadata.dst_port,
                        self.connect_transport(ctx),
                    )
                    .await?;
                return Ok(with_remote_ip(Box::new(stream), peer));
            }
            let (stream, peer) = self.connect_transport(ctx).await?;
            let stream = SnellClient::connect(
                stream,
                self.version,
                self.psk.clone(),
                &host,
                metadata.dst_port,
            )
            .await?;
            Ok(with_remote_ip(Box::new(stream), peer))
        })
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
                    "Snell UDP is disabled",
                ));
            }
            let destination = resolve_udp_target(&ctx.resolver, metadata).await?;
            let (stream, _) = self.connect_transport(ctx).await?;
            let socket = SnellDatagrams::open(stream, self.version, self.psk.clone()).await?;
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

impl DatagramSocket for SnellDatagrams<BoxedStream> {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(SnellDatagrams::send_to(self, payload, target))
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(SnellDatagrams::recv_from(self, buffer))
    }
}
