//! ZeroTier's physical transport and the per-network IP stack are independent.
//! A dialer proxy carries only physical traffic. DNS for a joined network goes
//! through its validated managed routes.

pub(super) mod config;
mod device;
mod runtime;
mod underlay;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use mahoro_common::metadata::Metadata;
use mahoro_common::structure::StructureDecoder;
use mahoro_dns::resolver::{DnsResolver, IpFamily};

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext,
    DirectIpPreference, ProxyAdapter, ProxyType, TrackedDatagram, resolve_direct_udp_target,
};

use self::config::Profile;
use self::runtime::{Ready, Runtime};

pub(super) struct ZeroTier {
    profile: Arc<Profile>,
    runtime: Runtime,
    delays: DelayStore,
}

impl ZeroTier {
    pub(super) fn from_config(
        name: &str,
        fields: &StructureDecoder<'_>,
        home: &Path,
    ) -> Result<Self, String> {
        let mut errors = Vec::new();
        config::field_errors(fields, &mut errors);
        if !errors.is_empty() {
            return Err(errors.join(","));
        }
        Ok(Self {
            profile: Arc::new(Profile::parse(name, fields, Some(home))?),
            runtime: Runtime::default(),
            delays: DelayStore::default(),
        })
    }

    pub(super) fn validate(
        name: &str,
        fields: &StructureDecoder<'_>,
        home: Option<&Path>,
    ) -> Result<(), String> {
        Profile::parse(name, fields, home).map(drop)
    }
}

impl ProxyAdapter for ZeroTier {
    fn name(&self) -> &str {
        &self.profile.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::ZeroTier
    }

    fn support_udp(&self) -> bool {
        self.profile.udp
    }

    fn is_l3_protocol(&self, _: &Metadata) -> bool {
        true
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
            let stack = self.runtime.ready(&self.profile, context).await?;
            let dns = stack.resolver();
            let resolver = dns.as_deref().unwrap_or(&context.resolver);
            let ip = metadata
                .dst_ip
                .filter(|_| dns.is_none() || metadata.host.is_empty());
            let preference = self.profile.preference;
            let port = metadata.dst_port;
            let addresses = if ip.is_none()
                && metadata.host.parse::<IpAddr>().is_err()
                && let Some(family) = preference.only()
            {
                resolver
                    .resolve_real_ip_family(&metadata.host, family)
                    .await
                    .map_err(io::Error::other)?
                    .ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect()
            } else {
                super::resolve_target_addrs(&metadata.host, ip, port, resolver).await?
            };
            let prefer_v6 = preference.preferred().map(|family| family == IpFamily::V6);
            context
                .dialer
                .dial_tcp_with(&addresses, prefer_v6, |target| {
                    let device = stack.device.clone();
                    async move { device.connect_tcp(target).await }
                })
                .await
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let stack = self.runtime.ready(&self.profile, context).await?;
            let preference = self.profile.preference;
            let destination = resolve(&stack, &context.resolver, metadata, preference).await?;
            let socket = stack.device.bind_udp(destination).await?;
            Ok(TrackedDatagram {
                socket: Box::new(Datagram {
                    stack,
                    socket,
                    fallback: context.resolver.clone(),
                    preference,
                }),
                destination,
                direct_ip_preference: None,
                chain: crate::adapter::display_chain(self.name()),
                provider_chain: crate::adapter::provider_chain(self.provider_name()),
                remote_destination: self.profile.network.clone(),
            })
        })
    }
}

async fn resolve(
    stack: &Ready,
    fallback: &DnsResolver,
    metadata: &Metadata,
    preference: DirectIpPreference,
) -> io::Result<SocketAddr> {
    if let Some(dns) = stack.resolver() {
        let mut target = metadata.pure();
        if !target.host.is_empty() {
            target.dst_ip = None;
        }
        resolve_direct_udp_target(&dns, &target, preference).await
    } else {
        resolve_direct_udp_target(fallback, metadata, preference).await
    }
}

struct Datagram {
    stack: Arc<Ready>,
    socket: Arc<dyn DatagramSocket>,
    fallback: Arc<DnsResolver>,
    preference: DirectIpPreference,
}

impl DatagramSocket for Datagram {
    fn resolve_target<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> Option<BoxFuture<'a, io::Result<SocketAddr>>> {
        Some(Box::pin(resolve(
            &self.stack,
            &self.fallback,
            metadata,
            self.preference,
        )))
    }

    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        self.socket.send_to(data, target)
    }

    fn recv_from<'a>(
        &'a self,
        data: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        self.socket.recv_from(data)
    }
}
