use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::StructureDecoder;
use mahoro_dns::resolver::{DnsResolver, IpFamily};
use mahoro_dns::upstream::{DnsIo, DnsStream, UpstreamRouter};
use mahoro_transport::masque::H3Client;
use tokio::sync::Mutex;

use super::quic::MasqueQuic;
use super::{Route, addresses, flag};
use crate::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, PooledDialContext, ProxyAdapter,
    ProxyType, TrackedDatagram, with_remote_ip,
};

const L4_SNI: &str = "consumer-masque-proxy.cloudflareclient.com";
const UDP_UNSUPPORTED: &str = "masque L4 proxy mode is not supported for UDP";

pub(super) struct MasqueL4 {
    name: String,
    route: Route,
    quic: MasqueQuic,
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
        let quic = MasqueQuic::from_config(fields, L4_SNI)?;
        if flag(fields, "udp")? {
            tracing::warn!(proxy = %name, "{UDP_UNSUPPORTED}");
        }
        Ok(Self {
            name,
            route: Route::new(server, port, fields)?,
            quic,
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
        let (endpoint, connection) = self.quic.connect(route, context, false).await?;
        let client = H3Client::new(endpoint, connection).await?;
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
