#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
))]
pub mod auto_detect;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod auto_route;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
))]
mod route_prefixes;

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub use route_prefixes::apple_routes;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
))]
pub use route_prefixes::tun_dns_servers;
#[cfg(windows)]
pub use route_prefixes::windows_routes;

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};

mod table;

pub use table::{Interface, InterfaceTable, flush_interface_cache, interfaces};

/// Unmaps IPv4-mapped endpoints without changing scoped IPv6 addresses.
#[must_use]
pub fn canonical_socket_address(address: SocketAddr) -> SocketAddr {
    match address.ip().to_canonical() {
        IpAddr::V4(ip) => SocketAddr::new(ip.into(), address.port()),
        IpAddr::V6(_) => address,
    }
}

/// Resolves an IPv6 zone by interface name or numeric index.
#[must_use]
pub fn scoped_ipv6_socket(address: Ipv6Addr, zone: &str, port: u16) -> SocketAddr {
    if let Some(ipv4) = address.to_ipv4_mapped() {
        return SocketAddr::new(ipv4.into(), port);
    }
    let scope = interfaces()
        .and_then(|table| table.by_name(zone).map(|interface| interface.index))
        .unwrap_or_else(|_| {
            let digits = zone.bytes().take_while(u8::is_ascii_digit).count();
            zone[..digits].parse().unwrap_or(0)
        });
    SocketAddrV6::new(address, port, 0, scope).into()
}

/// Parses an IPv6 literal containing a zone and attaches the port.
#[must_use]
pub fn scoped_socket_address(host: &str, port: u16) -> Option<SocketAddr> {
    let (address, zone) = host.split_once('%')?;
    if zone.is_empty() {
        return None;
    }
    Some(scoped_ipv6_socket(address.parse().ok()?, zone, port))
}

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
