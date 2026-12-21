//! Upstream DNS transport routing (`DnsRoute`) and daemon-owned UDP service dialing.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};

use hickory_proto::op::Message;
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_dns::resolver::DnsResolver;
use mahoro_dns::upstream::{DnsDatagram, DnsIo, DnsStream, RESPECT_RULES_TAG, UpstreamRouter};
use mahoro_net::dialer::Dialer;
use mahoro_outbound::adapter::{DatagramSocket, DialContext, ProxyAdapter, ProxyType};
use mahoro_outbound::outbound::DirectAdapter;

use super::Tunnel;

impl Tunnel {
    /// Dials a daemon-owned UDP service, optionally through a tracked named outbound.
    pub async fn dial_service_udp(
        &self,
        name: &str,
        mut metadata: Metadata,
    ) -> io::Result<(Box<dyn DatagramSocket>, SocketAddr)> {
        let context = self.dial_context();
        if name.is_empty() {
            DnsRoute::resolve_destination(&mut metadata, &context.resolver).await?;
            let dial = DirectAdapter::new()
                .dial_datagram(&metadata, &context)
                .await?;
            return Ok((dial.socket, dial.destination));
        }
        let proxy = self.get_proxy(name).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("proxyName[{name}] not found"),
            )
        })?;
        if !proxy.support_udp() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("proxy adapter [{name}] UDP is not supported"),
            ));
        }
        let dial = proxy.dial_datagram(&metadata, &context).await?;
        let target = dial.destination;
        Ok((self.stats().track_datagram(dial, metadata, None), target))
    }
}

#[derive(Debug)]
pub(super) struct DnsRoute(pub(super) Weak<Tunnel>);

impl DnsRoute {
    fn tunnel(&self) -> io::Result<Arc<Tunnel>> {
        self.0
            .upgrade()
            .ok_or_else(|| io::Error::other("DNS tunnel has retired"))
    }

    async fn outbound(
        tunnel: &Tunnel,
        route: &str,
        metadata: &mut Metadata,
    ) -> (Option<Arc<dyn ProxyAdapter>>, DialContext) {
        let mut context = tunnel.dial_context();
        if route == RESPECT_RULES_TAG {
            let matched = tunnel.match_proxy_for_destination(metadata, None).await;
            return (Some(matched.adapter), context);
        }
        if let Some(proxy) = tunnel.get_proxy(route) {
            return (Some(proxy), context);
        }

        let mut options = context.dialer.default_options().clone();
        options.interface_name = Some(route.to_owned());
        context.dialer = Arc::new(Dialer::new(options));
        (None, context)
    }

    fn metadata(host: &str, port: u16, ip: Option<IpAddr>, network: Network) -> Metadata {
        let literal = host.parse::<IpAddr>().ok();
        Metadata {
            inbound_type: InboundType::Inner,
            network,
            host: if literal.is_some() {
                String::new()
            } else {
                host.to_owned()
            },
            dst_ip: literal.map(|ip| ip.to_canonical()).or(ip),
            dst_port: port,
            ..Default::default()
        }
    }

    async fn resolve_destination(
        metadata: &mut Metadata,
        resolver: &DnsResolver,
    ) -> io::Result<()> {
        if metadata.dst_ip.is_none() {
            let addr = resolver
                .bootstrap_addr(&metadata.host, metadata.dst_port)
                .await
                .map_err(io::Error::other)?;
            metadata.dst_ip = Some(addr.ip());
        }
        Ok(())
    }

    async fn dial_proxy_datagram(
        tunnel: &Tunnel,
        proxy: &dyn ProxyAdapter,
        context: &DialContext,
        metadata: Metadata,
    ) -> io::Result<DnsRouteDatagram> {
        if !proxy.support_udp() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("proxy adapter [{}] UDP is not supported", proxy.name()),
            ));
        }
        let datagram = proxy.dial_datagram(&metadata, context).await?;
        let peer = datagram.destination;
        let socket = tunnel.stats().track_datagram(datagram, metadata, None);
        Ok(DnsRouteDatagram { socket, peer })
    }

    fn exchange_overlay<'a>(
        &'a self,
        name: &'a str,
        request: &'a Message,
        proxy_type: ProxyType,
    ) -> DnsIo<'a, Message> {
        Box::pin(async move {
            let tunnel = self.tunnel()?;
            let proxy = tunnel
                .proxy_providers()
                .values()
                .rev()
                .find_map(|provider| provider.find_proxy(name, proxy_type))
                .or_else(|| {
                    tunnel
                        .get_proxy(name)
                        .filter(|proxy| proxy.proxy_type() == proxy_type)
                })
                .ok_or_else(|| {
                    io::Error::other(format!(
                        "proxy {name:?} does not provide {} DNS",
                        proxy_type.as_str()
                    ))
                })?;
            proxy.exchange_dns(request, &tunnel.dial_context()).await
        })
    }
}

impl UpstreamRouter for DnsRoute {
    fn exchange_easytier<'a>(&'a self, name: &'a str, request: &'a Message) -> DnsIo<'a, Message> {
        self.exchange_overlay(name, request, ProxyType::EasyTier)
    }

    fn exchange_tailscale<'a>(&'a self, name: &'a str, request: &'a Message) -> DnsIo<'a, Message> {
        self.exchange_overlay(name, request, ProxyType::Tailscale)
    }

    fn connect<'a>(
        &'a self,
        route: &'a str,
        host: &'a str,
        port: u16,
        ip: Option<IpAddr>,
    ) -> DnsIo<'a, Box<dyn DnsStream>> {
        Box::pin(async move {
            let tunnel = self.tunnel()?;
            let mut metadata = Self::metadata(host, port, ip, Network::Tcp);
            if route == RESPECT_RULES_TAG {
                Self::resolve_destination(&mut metadata, &tunnel.resolver).await?;
            }
            let (proxy, context) = Self::outbound(&tunnel, route, &mut metadata).await;
            let Some(proxy) = proxy else {
                let addrs = match metadata.dst_ip {
                    Some(ip) => vec![SocketAddr::new(ip, port)],
                    None => context
                        .resolver
                        .bootstrap_addrs(host, port)
                        .await
                        .map_err(io::Error::other)?,
                };
                let stream = context.dialer.dial_tcp_dual_stack(&addrs, None).await?;
                return Ok(Box::new(stream) as Box<dyn DnsStream>);
            };
            if proxy.is_l3_protocol(&metadata) {
                Self::resolve_destination(&mut metadata, &context.resolver).await?;
                metadata.host.clear();
            }
            let stream = proxy.dial_tracked(&metadata, &context).await?;
            Ok(Box::new(tunnel.stats().track_stream(stream, metadata, None)) as Box<dyn DnsStream>)
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        route: &'a str,
        host: &'a str,
        addr: SocketAddr,
    ) -> DnsIo<'a, Box<dyn DnsDatagram>> {
        Box::pin(async move {
            let tunnel = self.tunnel()?;
            let mut metadata = Self::metadata(host, addr.port(), Some(addr.ip()), Network::Udp);
            let (proxy, context) = Self::outbound(&tunnel, route, &mut metadata).await;
            let proxy = proxy.unwrap_or_else(|| Arc::new(DirectAdapter::new()));
            let socket =
                Self::dial_proxy_datagram(&tunnel, proxy.as_ref(), &context, metadata).await?;
            Ok(Box::new(socket) as Box<dyn DnsDatagram>)
        })
    }

    fn exchange_datagram<'a>(
        &'a self,
        route: &'a str,
        host: &'a str,
        addr: SocketAddr,
        query: &'a [u8],
    ) -> DnsIo<'a, Vec<u8>> {
        Box::pin(async move {
            let tunnel = self.tunnel()?;
            let mut metadata = Self::metadata(host, addr.port(), Some(addr.ip()), Network::Udp);
            let (proxy, context) = Self::outbound(&tunnel, route, &mut metadata).await;
            let mut reply = vec![0; 4096];
            let size = if let Some(proxy) = proxy {
                let socket =
                    Self::dial_proxy_datagram(&tunnel, proxy.as_ref(), &context, metadata).await?;
                socket.send(query).await?;
                socket.recv(&mut reply).await?
            } else {
                // A plain DNS query bound to an interface uses the connected dial policy.
                let socket = context.dialer.connect_udp(addr, None).await?;
                socket.send(query).await?;
                socket.recv(&mut reply).await?
            };
            reply.truncate(size);
            Ok(reply)
        })
    }
}

struct DnsRouteDatagram {
    socket: Box<dyn DatagramSocket>,
    peer: SocketAddr,
}

impl DnsDatagram for DnsRouteDatagram {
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
