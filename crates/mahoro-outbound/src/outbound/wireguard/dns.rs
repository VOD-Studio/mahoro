//! DNS for tunneled destinations, using the same WireGuard link as application traffic.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};

use mahoro_common::metadata::Metadata;
use mahoro_dns::resolver::{DnsResolver, NameServer, ResolveResult};
use mahoro_dns::upstream::{DnsDatagram, DnsIo, DnsStream, UpstreamRouter};
use mahoro_tun::ip_stack::IpDatagram;

use crate::adapter::{DirectIpPreference, resolve_udp_host, resolve_udp_target};

use super::Runtime;

pub(super) struct RemoteDns {
    resolver: DnsResolver,
    preference: DirectIpPreference,
}

impl RemoteDns {
    pub(super) fn new(
        primary: &DnsResolver,
        servers: Vec<NameServer>,
        runtime: Weak<Runtime>,
        udp: bool,
        ipv6: bool,
        preference: DirectIpPreference,
    ) -> Self {
        let router = Arc::new(TunnelRoute { runtime, udp });
        Self {
            resolver: primary.for_routed_nameservers(servers, router, ipv6),
            preference,
        }
    }

    async fn lookup(&self, host: &str) -> io::Result<ResolveResult> {
        match self.preference.only() {
            Some(family) => self.resolver.resolve_real_ip_family(host, family).await,
            None => self.resolver.resolve_real_ip(host).await,
        }
        .map_err(io::Error::other)
    }

    pub(super) async fn tcp_addresses(&self, metadata: &Metadata) -> io::Result<Vec<SocketAddr>> {
        Ok(self
            .lookup(&metadata.host)
            .await?
            .ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip.to_canonical(), metadata.dst_port))
            .collect())
    }

    pub(super) async fn udp_target(&self, metadata: &Metadata) -> io::Result<SocketAddr> {
        // An IP rule may already have made a lookup outside the tunnel.
        if !metadata.host.is_empty() && metadata.scoped_destination().is_none() {
            resolve_udp_host(&self.resolver, metadata, self.preference).await
        } else {
            resolve_udp_target(&self.resolver, metadata, self.preference).await
        }
    }
}

#[tokio::test]
async fn remote_udp_chooses_the_configured_family_from_either_answer_order() {
    use mahoro_dns::hosts::{HostValue, HostsTable};
    use mahoro_dns::resolver::ResolverConfig;

    let metadata = Metadata {
        host: "dual.wg.test".into(),
        dst_port: 5353,
        dst_ip: Some("192.0.2.1".parse().unwrap()),
        ..Default::default()
    };
    let v4: SocketAddr = "10.173.0.1:5353".parse().unwrap();
    let v6: SocketAddr = "[fd73::1]:5353".parse().unwrap();
    for ips in [[v4, v6], [v6, v4]] {
        let mut hosts = HostsTable::new(false);
        hosts
            .insert(
                &metadata.host,
                ips.map(|addr| HostValue::parse(&addr.ip().to_string()))
                    .into(),
            )
            .unwrap();
        let mut dns = RemoteDns {
            resolver: DnsResolver::new(ResolverConfig {
                hosts: Arc::new(hosts),
                ipv6: true,
                ..Default::default()
            }),
            preference: DirectIpPreference::DualStack,
        };
        let answers = dns.lookup(&metadata.host).await.unwrap().ips;
        assert!(answers.contains(&v4.ip()) && answers.contains(&v6.ip()));
        for (preference, target) in [
            (DirectIpPreference::DualStack, v4),
            (DirectIpPreference::PreferIpv4, v4),
            (DirectIpPreference::PreferIpv6, v6),
            (DirectIpPreference::Ipv4Only, v4),
            (DirectIpPreference::Ipv6Only, v6),
        ] {
            dns.preference = preference;
            assert_eq!(dns.udp_target(&metadata).await.unwrap(), target);
        }
    }
}

#[derive(Debug)]
struct TunnelRoute {
    // Resolver pools are owned by the runtime and must not keep that runtime alive.
    runtime: Weak<Runtime>,
    udp: bool,
}

impl TunnelRoute {
    fn runtime(&self) -> io::Result<Arc<Runtime>> {
        self.runtime
            .upgrade()
            .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }
}

impl UpstreamRouter for TunnelRoute {
    fn connect<'a>(
        &'a self,
        _route: &'a str,
        host: &'a str,
        port: u16,
        ip: Option<IpAddr>,
    ) -> DnsIo<'a, Box<dyn DnsStream>> {
        Box::pin(async move {
            let runtime = self.runtime()?;
            let address = match ip.or_else(|| host.parse().ok()) {
                Some(ip) => SocketAddr::new(ip, port),
                None => {
                    let dns = runtime.dns.as_ref().ok_or(io::ErrorKind::NotConnected)?;
                    dns.resolver
                        .bootstrap_addr(host, port)
                        .await
                        .map_err(io::Error::other)?
                }
            };
            Ok(Box::new(runtime.stack.connect_tcp(address).await?) as Box<dyn DnsStream>)
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        _route: &'a str,
        _host: &'a str,
        peer: SocketAddr,
    ) -> DnsIo<'a, Box<dyn DnsDatagram>> {
        Box::pin(async move {
            if !self.udp {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "WireGuard UDP is disabled",
                ));
            }
            let runtime = self.runtime()?;
            let socket = runtime.stack.bind_udp().await?;
            Ok(Box::new(TunnelDatagram { socket, peer }) as Box<dyn DnsDatagram>)
        })
    }
}

struct TunnelDatagram {
    socket: IpDatagram,
    peer: SocketAddr,
}

impl DnsDatagram for TunnelDatagram {
    fn peer(&self) -> SocketAddr {
        self.peer
    }

    fn send<'a>(&'a self, packet: &'a [u8]) -> DnsIo<'a, ()> {
        Box::pin(async move {
            self.socket.send_to(packet, self.peer).await?;
            Ok(())
        })
    }

    fn recv<'a>(&'a self, packet: &'a mut [u8]) -> DnsIo<'a, usize> {
        Box::pin(async move {
            loop {
                let (size, peer) = self.socket.recv_from(packet).await?;
                if peer == self.peer {
                    return Ok(size);
                }
            }
        })
    }
}
