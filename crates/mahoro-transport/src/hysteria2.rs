//! Wire transports and authenticated sessions for Hysteria 2.

mod client;
mod datagrams;
pub(crate) mod gecko;
pub(crate) mod http3;
pub mod realm;
pub(crate) mod salamander;
mod server;
mod tcp;

pub use client::{Authentication, Session};
pub use datagrams::{Association, ServerAssociation};
pub use gecko::GeckoPacketSize;
pub use server::{
    Incoming, MasqueradeBody, MasqueradeHandler, Request, Server, ServerOptions, TcpRequest,
    UdpOptions, UdpRequest,
};
pub use tcp::{ServerStream, Stream};

#[derive(Clone, PartialEq, Eq)]
pub enum Obfuscation {
    Salamander(Vec<u8>),
    Gecko {
        password: Vec<u8>,
        min_packet_size: i64,
        max_packet_size: i64,
    },
}

impl Obfuscation {
    pub fn validate(&self) -> Result<(), String> {
        if let Self::Gecko {
            min_packet_size,
            max_packet_size,
            ..
        } = self
        {
            GeckoPacketSize::new(*min_packet_size, *max_packet_size)?;
        }
        Ok(())
    }

    pub fn codec(&self) -> Result<crate::hysteria::udp::PacketCodec, String> {
        use crate::hysteria::udp::PacketCodec;

        Ok(match self {
            Self::Salamander(password) => PacketCodec::salamander(password),
            Self::Gecko {
                password,
                min_packet_size,
                max_packet_size,
            } => PacketCodec::gecko(
                password,
                GeckoPacketSize::new(*min_packet_size, *max_packet_size)?,
            ),
        })
    }
}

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
