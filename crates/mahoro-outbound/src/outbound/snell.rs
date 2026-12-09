use std::io;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::StructureDecoder;
use mahoro_transport::snell::{LegacyClient, LegacyVersion};

use crate::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, ProxyAdapter, ProxyType,
    with_remote_ip,
};

use super::{SimpleObfsOptions, StreamNetwork, dial_server_stream};

pub(super) struct SnellAdapter {
    name: String,
    server: String,
    port: u16,
    version: LegacyVersion,
    psk: Vec<u8>,
    obfs: Option<SimpleObfsOptions>,
    delays: DelayStore,
}

impl SnellAdapter {
    pub(super) fn from_config(
        name: String,
        server: String,
        port: u16,
        fields: &StructureDecoder<'_>,
    ) -> Result<Self, String> {
        let version = fields
            .get_i64_opt("version")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let version = match version {
            0 | 1 => LegacyVersion::V1,
            3 => LegacyVersion::V3,
            _ => return Err(format!("unsupported Snell version: {version}")),
        };
        if fields
            .get_string_opt("mode")
            .map_err(|error| error.to_string())?
            .is_some_and(|mode| !mode.is_empty())
        {
            return Err("Snell mode is only supported on version 6".to_owned());
        }
        if fields
            .get_bool_opt("udp")
            .map_err(|error| error.to_string())?
            .unwrap_or_default()
        {
            return Err("Snell UDP is unavailable".to_owned());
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
            psk,
            obfs: SimpleObfsOptions::parse_optional(fields.get("obfs-opts"))?,
            delays: DelayStore::new(),
        })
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
        false
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let mut stream =
                dial_server_stream(&self.server, self.port, None, &StreamNetwork::Tcp, ctx).await?;
            let peer = stream.as_ref().remote_ip();
            if let Some(obfs) = &self.obfs {
                stream = obfs.wrap(stream, self.port)?;
            }
            let stream = LegacyClient::connect(
                stream,
                self.version,
                self.psk.clone(),
                &metadata.host_or_ip(),
                metadata.dst_port,
            )
            .await?;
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
