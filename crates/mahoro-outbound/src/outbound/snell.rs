use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_transport::snell::{
    MAX_CLIENT_ID_LENGTH, SnellClient, SnellDatagrams, SnellPool, SnellVersion, V6Mode,
    validate_v6_psk,
};

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext, ProxyAdapter,
    ProxyType, TrackedDatagram, resolve_udp_target, with_remote_ip,
};

use super::{
    JlsTransport, SimpleObfsOptions, TlsPlugin, dial_server_transport, parse_jls_plugin,
    parse_restls_plugin, parse_shadow_tls_plugin,
};

pub(super) struct SnellAdapter {
    name: String,
    server: String,
    port: u16,
    version: SnellVersion,
    udp: bool,
    psk: Vec<u8>,
    user_key: Vec<u8>,
    obfs: Option<SnellObfs>,
    pool: Option<Arc<SnellPool<BoxedStream>>>,
    delays: DelayStore,
}

enum SnellObfs {
    Simple(SimpleObfsOptions),
    Tls(Box<TlsPlugin>),
    Jls(JlsTransport),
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
                    return parse_shadow_tls_plugin(&options, fields, home)
                        .map(|tls| Some(Self::Tls(Box::new(tls))));
                }
                Some("jls") => {
                    return parse_jls_plugin(&options, fields)
                        .map(|client| Some(Self::Jls(client)));
                }
                Some("restls") => {
                    return parse_restls_plugin(&options, fields)
                        .map(|tls| Some(Self::Tls(Box::new(tls))));
                }
                _ => {}
            }
        }
        Ok(SimpleObfsOptions::parse_optional(value)?.map(Self::Simple))
    }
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
        let user_key = fields
            .get_string_opt("userkey")
            .map_err(|error| error.to_string())?
            .unwrap_or_default()
            .into_bytes();
        let addr = if server.contains(':') {
            format!("[{server}]:{port}")
        } else {
            format!("{server}:{port}")
        };
        if user_key.len() > MAX_CLIENT_ID_LENGTH {
            return Err(format!("snell {addr} userkey must be at most 255 bytes"));
        }
        if !user_key.is_empty() && requested_version != 6 {
            return Err(format!(
                "snell {addr} userkey is only supported on version 6"
            ));
        }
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
            user_key,
            obfs,
            pool,
            delays: DelayStore::new(),
        })
    }

    async fn connect_transport(
        &self,
        ctx: &DialContext,
    ) -> io::Result<(BoxedStream, Option<IpAddr>)> {
        if let Some(SnellObfs::Tls(tls)) = &self.obfs {
            return tls.dial(&self.server, self.port, ctx).await;
        }
        let (stream, peer) =
            dial_server_transport(&self.server, self.port, None, false, ctx).await?;
        let stream = match &self.obfs {
            Some(SnellObfs::Simple(obfs)) => obfs.wrap(stream, self.port)?,
            Some(SnellObfs::Jls(jls)) => jls.connect(stream, ctx).await?.0,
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
                        &self.user_key,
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
                &self.user_key,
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
            let socket =
                SnellDatagrams::open(stream, self.version, self.psk.clone(), &self.user_key)
                    .await?;
            Ok(TrackedDatagram {
                socket: Box::new(socket),
                destination,
                direct_ip_preference: None,
                chain: crate::adapter::display_chain(self.name()),
                provider_chain: crate::adapter::provider_chain(self.provider_name()),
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
