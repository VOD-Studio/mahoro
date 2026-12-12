use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};

use mahoro_dns::upstream::{DnsDatagram, DnsIo, DnsStream, UpstreamRouter};
use mahoro_tun::ip_stack::IpDatagram;
use tokio_util::sync::CancellationToken;

use super::{Link, StackStream, closed};

#[derive(Debug)]
pub(super) struct TunnelRoute(Weak<Link>);

impl TunnelRoute {
    pub(super) fn new(link: Weak<Link>) -> Self {
        Self(link)
    }

    fn link(&self) -> io::Result<Arc<Link>> {
        self.0.upgrade().ok_or_else(closed)
    }
}

impl UpstreamRouter for TunnelRoute {
    fn connect<'a>(
        &'a self,
        _: &'a str,
        host: &'a str,
        port: u16,
        ip: Option<IpAddr>,
    ) -> DnsIo<'a, Box<dyn DnsStream>> {
        Box::pin(async move {
            let link = self.link()?;
            let target = match ip.or_else(|| host.parse().ok()) {
                Some(ip) => SocketAddr::new(ip, port),
                None => link
                    .dns
                    .as_ref()
                    .ok_or_else(closed)?
                    .bootstrap_addr(host, port)
                    .await
                    .map_err(io::Error::other)?,
            };
            let io = link.connect_tcp(target).await?;
            // DNS pools are owned by the link and cannot hold a strong reference to it.
            Ok(Box::new(StackStream::new(io, &link.closed, None)) as Box<dyn DnsStream>)
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        peer: SocketAddr,
    ) -> DnsIo<'a, Box<dyn DnsDatagram>> {
        Box::pin(async move {
            let link = self.link()?;
            link.check_udp_target(peer)?;
            let socket = link.stack.bind_udp().await?;
            Ok(Box::new(TunnelDatagram {
                socket,
                peer,
                closed: link.closed.clone(),
            }) as Box<dyn DnsDatagram>)
        })
    }
}

struct TunnelDatagram {
    socket: IpDatagram,
    peer: SocketAddr,
    closed: CancellationToken,
}

impl DnsDatagram for TunnelDatagram {
    fn peer(&self) -> SocketAddr {
        self.peer
    }

    fn send<'a>(&'a self, packet: &'a [u8]) -> DnsIo<'a, ()> {
        Box::pin(async move {
            tokio::select! {
                biased;
                _ = self.closed.cancelled() => Err(closed()),
                result = self.socket.send_to(packet, self.peer) => result.map(|_| ()),
            }
        })
    }

    fn recv<'a>(&'a self, packet: &'a mut [u8]) -> DnsIo<'a, usize> {
        Box::pin(async move {
            tokio::select! {
                biased;
                _ = self.closed.cancelled() => Err(closed()),
                result = async {
                    loop {
                        let (size, address) = self.socket.recv_from(packet).await?;
                        if address == self.peer {
                            return Ok(size);
                        }
                    }
                } => result,
            }
        })
    }
}
