//! Address-based Android interface discovery for `FORCE_ANET` and restricted applications.

use std::collections::HashMap;
use std::io;
use std::os::fd::AsRawFd;

use getifs::Flags;
use ipnet::IpNet;
use socket2::{Domain, Protocol, Socket, Type};

use super::Interface;

pub(super) fn force_requested() -> bool {
    std::env::var("FORCE_ANET")
        .is_ok_and(|value| matches!(value.as_str(), "1" | "t" | "T" | "true" | "TRUE" | "True"))
}

pub(super) fn interfaces() -> io::Result<Vec<Interface>> {
    let addresses = getifs::interface_addrs()?;
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    let mut positions = HashMap::new();
    let mut by_index = Vec::<(u32, Vec<IpNet>)>::new();
    for prefix in addresses {
        let index = prefix.index();
        let position = *positions.entry(index).or_insert_with(|| {
            let next = by_index.len();
            by_index.push((index, Vec::new()));
            next
        });
        by_index[position].1.push(prefix.net());
    }
    Ok(by_index
        .into_iter()
        .filter_map(|(index, addresses)| read_interface(&socket, index, addresses).ok())
        .collect())
}

#[expect(
    unsafe_code,
    reason = "Android interface metadata requires SIOCGIF* ioctls"
)]
fn read_interface(socket: &Socket, index: u32, addresses: Vec<IpNet>) -> io::Result<Interface> {
    let ifindex = i32::try_from(index).map_err(io::Error::other)?;
    // SAFETY: Zero is valid for the name bytes and each C union member of ifreq.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    request.ifr_ifru.ifru_ifindex = ifindex;
    ioctl(socket, libc::SIOCGIFNAME as libc::Ioctl, &mut request)?;
    let name = request
        .ifr_name
        .iter()
        .take_while(|&&byte| byte != 0)
        .map(|&byte| byte.to_ne_bytes()[0])
        .collect::<Vec<_>>();
    let name = String::from_utf8(name).map_err(io::Error::other)?;
    ioctl(socket, libc::SIOCGIFMTU as libc::Ioctl, &mut request)?;
    // SAFETY: SIOCGIFMTU initialized the MTU member of this ifreq union.
    let mtu = unsafe { request.ifr_ifru.ifru_mtu } as u32;
    ioctl(socket, libc::SIOCGIFFLAGS as libc::Ioctl, &mut request)?;
    // SAFETY: SIOCGIFFLAGS initialized the flags member of this ifreq union.
    let flags = Flags::from_bits_truncate(u32::from(unsafe { request.ifr_ifru.ifru_flags } as u16));
    ioctl(socket, libc::SIOCGIFINDEX as libc::Ioctl, &mut request)?;
    // SAFETY: SIOCGIFINDEX initialized the index member of this ifreq union.
    if unsafe { request.ifr_ifru.ifru_ifindex } != ifindex {
        return Err(io::Error::new(io::ErrorKind::NotFound, "interface changed"));
    }

    Ok(Interface {
        index,
        name,
        mtu,
        flags,
        hardware_addr: Vec::new(),
        addresses,
    })
}

#[expect(
    unsafe_code,
    reason = "libc exposes interface metadata through a variadic ioctl"
)]
fn ioctl(socket: &Socket, command: libc::Ioctl, request: &mut libc::ifreq) -> io::Result<()> {
    // SAFETY: The owned IPv4 socket is a valid descriptor and the SIOCGIF* commands
    // accept a mutable pointer to this platform's ifreq ABI for the duration of the call.
    let result = unsafe { libc::ioctl(socket.as_raw_fd(), command, std::ptr::from_mut(request)) };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
