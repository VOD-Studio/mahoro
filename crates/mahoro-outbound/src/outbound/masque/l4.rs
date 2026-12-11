use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::StructureDecoder;
use mahoro_dns::resolver::{DnsResolver, IpFamily};
use mahoro_dns::upstream::{DnsIo, DnsStream, UpstreamRouter};
use mahoro_tls::masque::h3_client_config;
use mahoro_transport::masque::{H3Client, quic_endpoint_config};
use mahoro_transport::shadowquic::CongestionOptions;
use quinn_jls::congestion::ControllerSwitch;
use quinn_jls::crypto::rustls::{QuicClientConfig, mihomo_quic_provider};
use quinn_jls::{ClientConfig, TransportConfig};
use tokio::sync::Mutex;

use super::{Route, addresses, configure_tls, flag, number, text};
use crate::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, PooledDialContext, ProxyAdapter,
    ProxyType, TrackedDatagram, with_remote_ip,
};
use crate::outbound::quic_socket;

const L4_SNI: &str = "consumer-masque-proxy.cloudflareclient.com";
const UDP_UNSUPPORTED: &str = "masque L4 proxy mode is not supported for UDP";

pub(super) struct MasqueL4 {
    name: String,
    route: Route,
    server_name: Arc<str>,
    config: ClientConfig,
    congestion: Option<CongestionOptions>,
    active: Mutex<Option<Arc<Link>>>,
    delays: DelayStore,
}

impl MasqueL4 {
    pub(super) fn from_config(
        name: String,
        server: String,
        port: u16,
        fields: &StructureDecoder<'_>,
    ) -> Result<Self, String> {
        let (crypto, server_name) = configure_tls(fields, L4_SNI, |private, public, sni, skip| {
            let tls = h3_client_config(private, public, skip, mihomo_quic_provider())?;
            let crypto = QuicClientConfig::try_from(tls).map_err(|error| error.to_string())?;
            Ok((crypto, Arc::from(sni)))
        })?;
        let congestion = CongestionOptions::from_config(
            &text(fields, "congestion-controller")?.unwrap_or_default(),
            number(fields, "cwnd")?,
            &text(fields, "bbr-profile")?.unwrap_or_default(),
        );
        if flag(fields, "udp")? {
            tracing::warn!(proxy = %name, "{UDP_UNSUPPORTED}");
        }
        Ok(Self {
            name,
            route: Route::new(server, port, fields)?,
            server_name,
            config: ClientConfig::new(Arc::new(crypto)),
            congestion,
            active: Mutex::default(),
            delays: DelayStore::default(),
        })
    }

    async fn ready(&self, context: &DialContext) -> io::Result<Arc<Link>> {
        let mut active = self.active.lock().await;
        if let Some(link) = active.as_ref()
            && link.context.matches(context)
            && link.client.is_open()
        {
            return Ok(link.clone());
        }
        let route = &self.route;
        let options = route.dial_options(context);
        let addresses = addresses(
            context.resolver.proxy_server(),
            &route.server,
            None,
            route.port,
            route.preference,
        )
        .await?;
        let prefer_v6 = route
            .preference
            .preferred()
            .map(|family| family == IpFamily::V6);
        let client = context
            .dialer
            .dial_tcp_with(&addresses, prefer_v6, |peer| {
                let context = context.clone();
                let options = options.clone();
                let sni = self.server_name.clone();
                let mut config = self.config.clone();
                let congestion = self.congestion;
                async move {
                    let mut transport = TransportConfig::default();
                    transport
                        .initial_mtu(1242)
                        .keep_alive_interval(Some(Duration::from_secs(30)))
                        .keep_alive_within_idle_timeout(true);
                    let control = congestion.map(|congestion| {
                        let control = ControllerSwitch::default();
                        transport.congestion_controller_switch(control.clone());
                        (control, congestion)
                    });
                    config.transport_config(Arc::new(transport));
                    let endpoint = quic_socket::open_endpoint_config(
                        &context,
                        peer,
                        &options,
                        None,
                        quic_endpoint_config(),
                    )
                    .await?;
                    let connection = endpoint
                        .connect_with(config, peer, &sni)
                        .map_err(io::Error::other)?
                        .await
                        .map_err(io::Error::other)?;
                    if let Some((control, congestion)) = control {
                        congestion.select(&control);
                    }
                    H3Client::new(endpoint, connection).await
                }
            })
            .await?;
        let dns = (!route.nameservers.is_empty()).then(|| {
            context.resolver.for_routed_nameservers(
                route.nameservers.clone(),
                Arc::new(L4Resolver {
                    client: client.clone(),
                    bootstrap: context.resolver.clone(),
                }),
                true,
            )
        });
        let link = Arc::new(Link {
            client,
            dns,
            context: PooledDialContext::new(context),
        });
        *active = Some(link.clone());
        Ok(link)
    }
}

struct Link {
    client: H3Client,
    dns: Option<DnsResolver>,
    context: PooledDialContext,
}

struct L4Resolver {
    client: H3Client,
    bootstrap: Arc<DnsResolver>,
}

impl fmt::Debug for L4Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("L4Resolver").finish_non_exhaustive()
    }
}

impl UpstreamRouter for L4Resolver {
    fn connect<'a>(
        &'a self,
        _: &'a str,
        host: &'a str,
        port: u16,
        ip: Option<IpAddr>,
    ) -> DnsIo<'a, Box<dyn DnsStream>> {
        Box::pin(async move {
            let target = match ip.or_else(|| host.parse().ok()) {
                Some(ip) => SocketAddr::new(ip, port),
                None => self
                    .bootstrap
                    .bootstrap_addr(host, port)
                    .await
                    .map_err(io::Error::other)?,
            };
            Ok(Box::new(self.client.connect(target).await?) as Box<dyn DnsStream>)
        })
    }
}

impl ProxyAdapter for MasqueL4 {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::Masque
    }

    fn support_udp(&self) -> bool {
        false
    }

    fn record_delay(&self, delay: u16) {
        self.delays.push(delay);
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }

    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let link = self.ready(context).await?;
            let preference = self.route.preference;
            let ip = metadata
                .dst_ip
                .filter(|_| link.dns.is_none() || metadata.host.is_empty());
            let addresses = addresses(
                link.dns.as_ref().unwrap_or(&context.resolver),
                &metadata.host,
                ip,
                metadata.dst_port,
                preference,
            )
            .await?;
            let prefer_v6 = preference.preferred().map(|family| family == IpFamily::V6);
            context
                .dialer
                .dial_tcp_with(&addresses, prefer_v6, |target| {
                    let client = link.client.clone();
                    async move {
                        let stream = client.connect(target).await?;
                        Ok(with_remote_ip(Box::new(stream), Some(target.ip())))
                    }
                })
                .await
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        _: &'a Metadata,
        _: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async { Err(io::Error::other(UDP_UNSUPPORTED)) })
    }
}
