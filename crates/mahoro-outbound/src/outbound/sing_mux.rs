use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use hickory_proto::op::Message;
use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_net::tcp_brutal;
use mahoro_transport::sing_mux::{
    BrutalRates, DESTINATION, DESTINATION_PORT, MuxCarrier, MuxClient, MuxDatagrams, MuxOptions,
    Protocol,
};

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext,
    DirectIpPreference, ProxyAdapter, ProxyInfo, ProxyType, RematchTarget, TrackedDatagram,
    resolve_direct_udp_target, with_remote_ip,
};

pub(super) struct SingMuxAdapter {
    adapter: Arc<dyn ProxyAdapter>,
    client: MuxClient,
    brutal: bool,
    only_tcp: bool,
    statistic: bool,
    ip_preference: DirectIpPreference,
    server: String,
    provider_name: String,
}

impl SingMuxAdapter {
    pub(super) fn wrap(
        adapter: Arc<dyn ProxyAdapter>,
        definition: &StructureDecoder<'_>,
        provider_name: &str,
    ) -> Result<Arc<dyn ProxyAdapter>, String> {
        // mihomo only inspects smux when it is a mapping.
        let Some(DynValue::Map(fields)) = definition.get("smux") else {
            return Ok(adapter);
        };
        let options = StructureDecoder::new_proxy_or_inbound(fields);
        let flag = |field| {
            options
                .get_bool_opt(field)
                .map(|value| value.unwrap_or_default())
                .map_err(|err| err.to_string())
        };
        let integer = |field| {
            options
                .get_i64_opt(field)
                .map(|value| value.unwrap_or_default())
                .map_err(|err| err.to_string())
        };
        let protocol = options
            .get_string_opt("protocol")
            .map_err(|err| err.to_string())?
            .unwrap_or_default();
        let only_tcp = flag("only-tcp")?;
        let statistic = flag("statistic")?;
        let padding = flag("padding")?;
        let max_connections = integer("max-connections")?;
        let min_streams = integer("min-streams")?;
        let max_streams = integer("max-streams")?;
        let brutal = match options.get("brutal-opts") {
            Some(DynValue::Map(fields)) => {
                let options = StructureDecoder::new_proxy_or_inbound(fields);
                let up = options
                    .get_string_opt("up")
                    .map_err(|err| err.to_string())?;
                let down = options
                    .get_string_opt("down")
                    .map_err(|err| err.to_string())?;
                options
                    .get_bool_opt("enabled")
                    .map_err(|err| err.to_string())?
                    .unwrap_or_default()
                    .then(|| {
                        BrutalRates::new(up.as_deref().unwrap_or(""), down.as_deref().unwrap_or(""))
                    })
            }
            Some(DynValue::Null) | None => None,
            Some(_) => return Err("'brutal-opts' is not a map".to_owned()),
        };
        if !flag("enabled")? {
            return Ok(adapter);
        }
        let protocol = match protocol.as_str() {
            "" | "h2mux" => Protocol::H2Mux,
            "smux" => Protocol::Smux,
            "yamux" => Protocol::Yamux,
            _ => return Err(format!("unknown protocol: {protocol}")),
        };
        let ip_version = definition
            .get_string_opt("ip-version")
            .map_err(|err| err.to_string())?
            .unwrap_or_default();
        let server = definition
            .get_string_opt("server")
            .map_err(|err| err.to_string())?
            .unwrap_or_default();
        Ok(Arc::new(Self {
            adapter,
            client: MuxClient::new(
                protocol,
                max_connections,
                min_streams,
                max_streams,
                MuxOptions { padding, brutal },
            ),
            brutal: brutal.is_some(),
            only_tcp,
            statistic,
            ip_preference: DirectIpPreference::from_config(&ip_version),
            server,
            provider_name: provider_name.to_owned(),
        }))
    }

    async fn dial_carrier(&self, ctx: &DialContext) -> io::Result<MuxCarrier<BoxedStream>> {
        let metadata = Metadata {
            inbound_type: InboundType::Inner,
            host: DESTINATION.to_owned(),
            dst_port: DESTINATION_PORT,
            ..Default::default()
        };
        let capture = (self.brutal && tcp_brutal::AVAILABLE).then(|| Arc::new(Mutex::new(None)));
        let context;
        let ctx = if capture.is_some() || ctx.brutal_socket.is_some() {
            context = {
                let mut context = ctx.clone();
                context.brutal_socket = capture.clone();
                context
            };
            &context
        } else {
            ctx
        };
        let io = if self.statistic {
            let mut dial = self.adapter.dial_tracked(&metadata, ctx).await?;
            if let Some(provider) = dial.provider_chain.first_mut() {
                self.provider_name().clone_into(provider);
            } else if !self.provider_name().is_empty() {
                dial.provider_chain.push(self.provider_name().to_owned());
            }
            ctx.track_tcp(dial, metadata)
        } else {
            self.adapter.dial_tcp(&metadata, ctx).await?
        };
        let peer = io.as_ref().remote_ip();
        let brutal_socket = capture.and_then(|socket| socket.lock().unwrap().take());
        Ok(MuxCarrier {
            io,
            peer,
            brutal_socket,
        })
    }
}

impl ProxyAdapter for SingMuxAdapter {
    fn name(&self) -> &str {
        self.adapter.name()
    }

    fn proxy_type(&self) -> ProxyType {
        self.adapter.proxy_type()
    }

    fn support_udp(&self) -> bool {
        !self.only_tcp || self.adapter.support_udp()
    }

    fn provider_name(&self) -> &str {
        &self.provider_name
    }

    fn is_l3_protocol(&self, metadata: &Metadata) -> bool {
        self.adapter.is_l3_protocol(metadata)
    }

    fn dialer_proxy(&self) -> Option<&str> {
        self.adapter.dialer_proxy()
    }

    fn rematch_target(&self) -> Option<&RematchTarget> {
        self.adapter.rematch_target()
    }

    #[cfg(feature = "embed")]
    fn watch_tailscale_login<'a>(
        &'a self,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<crate::adapter::TailscaleLoginStream>> {
        self.adapter.watch_tailscale_login(ctx)
    }

    fn exchange_dns<'a>(
        &'a self,
        request: &'a Message,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<Message>> {
        self.adapter.exchange_dns(request, ctx)
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let target = super::metadata_to_socks_addr(metadata)?;
            let (stream, peer) = self
                .client
                .connect_tcp(&target, || self.dial_carrier(ctx))
                .await?;
            let remote = target
                .to_socket_addr()
                .map(|addr| addr.ip().to_canonical())
                .or(peer);
            Ok(with_remote_ip(Box::new(stream), remote))
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        if self.only_tcp {
            return self.adapter.dial_datagram(metadata, ctx);
        }
        Box::pin(async move {
            let destination =
                resolve_direct_udp_target(&ctx.resolver, metadata, self.ip_preference).await?;
            let (socket, _) = self
                .client
                .connect_udp(destination, || self.dial_carrier(ctx))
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
        self.adapter.record_delay(delay_ms);
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.adapter.delay_history()
    }

    fn delay_store(&self) -> Option<&DelayStore> {
        self.adapter.delay_store()
    }

    fn info(&self) -> ProxyInfo {
        let mut info = self.adapter.info();
        info.smux = true;
        info.udp = self.support_udp();
        info.uot |= !self.only_tcp;
        info
    }
}

impl DatagramSocket for MuxDatagrams {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(self.send_to(payload, target))
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(self.recv_from(buffer))
    }
}
