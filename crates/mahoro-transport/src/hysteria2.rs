//! Wire transports and authenticated sessions for Hysteria 2.

mod client;
mod datagrams;
mod http3;
pub(crate) mod salamander;
mod server;
mod tcp;

pub use client::{Authentication, Session};
pub use datagrams::{Association, ServerAssociation};
pub use server::{
    Incoming, MasqueradeBody, MasqueradeHandler, Request, Server, ServerOptions, TcpRequest,
    UdpOptions, UdpRequest,
};
pub use tcp::{ServerStream, Stream};

fn parse_address(target: &str) -> Option<crate::socks5::SocksAddr> {
    let (host, port) = target.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    Some(crate::socks5::SocksAddr::parse_host_port(
        host,
        port.parse().ok()?,
    ))
}
