use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::StructureDecoder;
use mahoro_transport::snell::{LegacyClient, LegacyDatagrams, LegacyPool, LegacyVersion};

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext, ProxyAdapter,
    ProxyType, TrackedDatagram, resolve_udp_target, with_remote_ip,
};

use super::{SimpleObfsOptions, StreamNetwork, dial_server_stream};

pub(super) struct SnellAdapter {
    name: String,
    server: String,
    port: u16,
    version: LegacyVersion,
    udp: bool,
    psk: Vec<u8>,
    obfs: Option<SimpleObfsOptions>,
    pool: Option<Arc<LegacyPool<BoxedStream>>>,
    delays: DelayStore,
}

impl SnellAdapter {
    pub(super) fn from_config(
        name: String,
        server: String,
        port: u16,
        fields: &StructureDecoder<'_>,
    ) -> Result<Self, String> {
        let requested_version = fields
            .get_i64_opt("version")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let version = match requested_version {
            0 | 1 => LegacyVersion::V1,
            2 => LegacyVersion::V2,
            3 => LegacyVersion::V3,
            _ => return Err(format!("unsupported Snell version: {requested_version}")),
        };
        if fields
            .get_string_opt("mode")
            .map_err(|error| error.to_string())?
            .is_some_and(|mode| !mode.is_empty())
        {
            return Err("Snell mode is only supported on version 6".to_owned());
        }
        let udp = fields
            .get_bool_opt("udp")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        if udp && !matches!(version, LegacyVersion::V3) {
            let version = requested_version.max(1);
            return Err(format!("snell version {version} not support UDP"));
        }
        let psk = fields
            .get_string_opt("psk")
            .map_err(|error| error.to_string())?
            .ok_or_else(|| format!("snell proxy `{name}` missing `psk`"))?
            .into_bytes();
        Ok(Self {
            name,
            server,
            port,
            version,
            udp,
            psk,
            obfs: SimpleObfsOptions::parse_optional(fields.get("obfs-opts"))?,
            pool: matches!(version, LegacyVersion::V2).then(Arc::default),
            delays: DelayStore::new(),
        })
    }

    async fn connect_transport(
        &self,
        ctx: &DialContext,
    ) -> io::Result<(BoxedStream, Option<IpAddr>)> {
        let mut stream =
            dial_server_stream(&self.server, self.port, None, &StreamNetwork::Tcp, ctx).await?;
        let peer = stream.as_ref().remote_ip();
        if let Some(obfs) = &self.obfs {
            stream = obfs.wrap(stream, self.port)?;
        }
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
            let stream = LegacyClient::connect(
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
            let socket = LegacyDatagrams::open(stream, self.psk.clone()).await?;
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

impl DatagramSocket for LegacyDatagrams<BoxedStream> {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(LegacyDatagrams::send_to(self, payload, target))
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(LegacyDatagrams::recv_from(self, buffer))
    }
}
