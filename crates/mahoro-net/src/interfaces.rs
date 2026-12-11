use std::io;
use std::net::IpAddr;

mod table;

pub use table::{Interface, InterfaceTable, flush_interface_cache, interfaces};

/// Reports whether an interface has global-unicast IPv6, including unique-local addresses.
pub fn has_global_ipv6_address() -> io::Result<bool> {
    Ok(interfaces()?
        .entries()
        .iter()
        .flat_map(|interface| interface.addresses.iter())
        .any(|prefix| {
            let ip = prefix.addr().to_canonical();
            ip.is_ipv6() && is_global_unicast(ip)
        }))
}

pub(crate) fn is_global_unicast(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || is_link_local_unicast(ip)
        || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast()))
}

fn is_link_local_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}
