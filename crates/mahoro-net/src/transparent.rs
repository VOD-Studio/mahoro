//! Netfilter TPROXY socket configuration and original-destination datagrams.

use std::io;
use std::net::SocketAddr;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

#[derive(Debug)]
pub struct TransparentDatagram {
    pub peer: SocketAddr,
    pub target: SocketAddr,
    pub size: usize,
    pub dscp: u8,
}

/// Enables transparent acceptance on a bound TCP or UDP socket.
pub fn configure_listener(socket: &Socket, ipv6: bool) -> io::Result<()> {
    socket.set_reuse_address(true)?;
    enable_transparent(socket, ipv6)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use nix::sys::socket::{setsockopt, sockopt};
        setsockopt(socket, sockopt::Ipv4OrigDstAddr, &true)?;
        let _ = socket.set_recv_tos_v4(true);
        if ipv6 {
            setsockopt(socket, sockopt::Ipv6OrigDstAddr, &true)?;
            let _ = socket.set_recv_tclass_v6(true);
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn enable_transparent(socket: &Socket, ipv6: bool) -> io::Result<()> {
    socket.set_ip_transparent_v4(true)?;
    if ipv6 {
        socket.set_ip_transparent_v6(true)?;
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn enable_transparent(_: &Socket, _: bool) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Binds a UDP reply socket to the original remote address, including its port.
pub fn connect_reply(origin: SocketAddr, peer: SocketAddr) -> io::Result<UdpSocket> {
    let ipv6 = origin.is_ipv6() || peer.is_ipv6();
    let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    if ipv6 {
        socket.set_only_v6(false)?;
    }
    enable_transparent(&socket, ipv6)?;
    let map_address = |address: SocketAddr| match address {
        SocketAddr::V4(address) if ipv6 => {
            SocketAddr::new(address.ip().to_ipv6_mapped().into(), address.port())
        }
        address => address,
    };
    socket.bind(&map_address(origin).into())?;
    socket.connect(&map_address(peer).into())?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn recv_udp(
    socket: &UdpSocket,
    buffer: &mut [u8],
    control: &mut [u8],
) -> io::Result<Option<TransparentDatagram>> {
    use std::io::IoSliceMut;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};
    use std::os::fd::AsRawFd;

    use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg};
    use tokio::io::Interest;

    socket
        .async_io(Interest::READABLE, || {
            let mut slices = [IoSliceMut::new(buffer)];
            let message = recvmsg::<SockaddrStorage>(
                socket.as_raw_fd(),
                &mut slices,
                Some(control),
                MsgFlags::empty(),
            )?;
            let Some(address) = message.address else {
                return Ok(None);
            };
            let peer = address
                .as_sockaddr_in()
                .map(|address| (*address).into())
                .or_else(|| address.as_sockaddr_in6().map(|address| (*address).into()));
            let mut target = None;
            let mut dscp = 0;
            for (index, control) in message.cmsgs()?.enumerate() {
                match control {
                    ControlMessageOwned::Ipv4OrigDstAddr(address) if target.is_none() => {
                        target = Some(SocketAddr::new(
                            Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()).into(),
                            u16::from_be(address.sin_port),
                        ));
                    }
                    ControlMessageOwned::Ipv6OrigDstAddr(address) if target.is_none() => {
                        target = Some(
                            SocketAddrV6::new(
                                Ipv6Addr::from(address.sin6_addr.s6_addr),
                                u16::from_be(address.sin6_port),
                                0,
                                0,
                            )
                            .into(),
                        );
                    }
                    // The reference reads traffic class from the first ancillary message.
                    ControlMessageOwned::Ipv4Tos(tos) if index == 0 => dscp = tos >> 2,
                    ControlMessageOwned::Ipv6TClass(class) if index == 0 => {
                        dscp = class.to_ne_bytes()[0] >> 2
                    }
                    _ => {}
                }
            }
            Ok(peer.zip(target).map(|(peer, target)| TransparentDatagram {
                peer,
                target,
                dscp,
                size: message.bytes,
            }))
        })
        .await
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub async fn recv_udp(
    _: &UdpSocket,
    _: &mut [u8],
    _: &mut [u8],
) -> io::Result<Option<TransparentDatagram>> {
    Err(io::ErrorKind::Unsupported.into())
}
