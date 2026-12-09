use std::io;
use std::net::IpAddr;

use network_interface::{NetworkInterface, NetworkInterfaceConfig};

/// Reports whether an interface has global-unicast IPv6, including unique-local addresses.
pub fn has_global_ipv6_address() -> io::Result<bool> {
    let interfaces = NetworkInterface::show().map_err(io::Error::other)?;
    Ok(interfaces
        .into_iter()
        .flat_map(|interface| interface.addr)
        .any(|address| {
            let ip = address.ip().to_canonical();
            ip.is_ipv6() && is_global_unicast(ip)
        }))
}

pub(crate) fn is_global_unicast(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(ip) => ip.is_link_local() || ip.is_broadcast(),
            IpAddr::V6(ip) => ip.is_unicast_link_local(),
        })
}
