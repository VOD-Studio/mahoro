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

/// Routes a DNS query through the configured outbound rules, proxy, or interface.
pub trait UpstreamRouter: Debug + Send + Sync {
    fn connect<'a>(
        &'a self,
        route: &'a str,
        host: &'a str,
        port: u16,
        ip: Option<IpAddr>,
    ) -> DnsIo<'a, Box<dyn DnsStream>>;

    fn exchange_datagram<'a>(
        &'a self,
        route: &'a str,
        host: &'a str,
        addr: SocketAddr,
        query: &'a [u8],
    ) -> DnsIo<'a, Vec<u8>>;
}
