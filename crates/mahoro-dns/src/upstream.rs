//! Network routing for configured DNS upstream connections.

use std::fmt::Debug;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncWrite};

pub const RESPECT_RULES_TAG: &str = "RULES";

pub trait DnsStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> DnsStream for T {}

pub type DnsIo<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

/// A routed UDP socket bound to one upstream peer.
pub trait DnsDatagram: Send + Sync {
    fn peer(&self) -> SocketAddr;
    fn send<'a>(&'a self, packet: &'a [u8]) -> DnsIo<'a, ()>;
    fn recv<'a>(&'a self, packet: &'a mut [u8]) -> DnsIo<'a, usize>;
}

/// Routes a DNS query through the configured outbound rules, proxy, or interface.
pub trait UpstreamRouter: Debug + Send + Sync {
    fn connect<'a>(
        &'a self,
        route: &'a str,
        host: &'a str,
        port: u16,
        ip: Option<IpAddr>,
    ) -> DnsIo<'a, Box<dyn DnsStream>>;

    fn connect_datagram<'a>(
        &'a self,
        _route: &'a str,
        _host: &'a str,
        _addr: SocketAddr,
    ) -> DnsIo<'a, Box<dyn DnsDatagram>> {
        Box::pin(async {
            Err(io::Error::other(
                "UDP routes do not provide a reusable socket",
            ))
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
            let socket = self.connect_datagram(route, host, addr).await?;
            socket.send(query).await?;
            let mut reply = vec![0; 4096];
            let size = socket.recv(&mut reply).await?;
            reply.truncate(size);
            Ok(reply)
        })
    }
}
