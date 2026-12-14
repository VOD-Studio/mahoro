//! The route destinations produced from static TUN prefixes.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, IpSubnets, Ipv4Subnets, Ipv6Subnets};

/// The next address on a link, used for DNS and for TUN gateways.
pub fn next_address_on_link(net: IpNet) -> Option<IpAddr> {
    let next = match net.addr() {
        IpAddr::V4(ip) => IpAddr::V4(Ipv4Addr::from_bits(ip.to_bits().checked_add(1)?)),
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits().checked_add(1)?)),
    };
    net.contains(&next).then_some(next)
}

/// Derive the TUN resolver for each configured family. A single usable
/// family suffices even when the other starts with a host-only prefix.
pub fn tun_dns_servers(inet4: &[IpNet], inet6: &[IpNet]) -> io::Result<Vec<IpAddr>> {
    let prefixes = [inet4.first(), inet6.first()];
    let servers: Vec<_> = prefixes
        .into_iter()
        .flatten()
        .copied()
        .filter_map(next_address_on_link)
        .collect();
    if servers.is_empty()
        && let Some(prefix) = prefixes.into_iter().flatten().next()
    {
        let family = if prefix.addr().is_ipv4() {
            "IPv4"
        } else {
            "IPv6"
        };
        return Err(io::Error::other(format!(
            "no {family} server configured and no usable next address in {prefix} for DNS"
        )));
    }
    Ok(servers)
}

/// Build the Wintun routes for both configured address families, using
/// the local endpoint as gateway only when there is no next address.
#[cfg(any(windows, test))]
pub fn windows_routes(
    inet4: &[IpNet],
    inet6: &[IpNet],
    include: &[IpNet],
    exclude: &[IpNet],
) -> Vec<(IpNet, IpAddr)> {
    let mut routes = Vec::new();
    for (v4, addresses) in [(true, inet4), (false, inet6)] {
        let Some(first) = addresses.first() else {
            continue;
        };
        let gateway = next_address_on_link(*first).unwrap_or_else(|| first.addr());
        routes.extend(
            route_destinations(v4, include, exclude)
                .into_iter()
                .map(|net| (net, gateway)),
        );
    }
    routes
}

/// Build the route and gateway pairs used by an automatically routed utun.
/// Explicit destinations also route the device subnet. Without a configured
/// destination the gateway used for the system default must remain reachable.
#[cfg(any(target_os = "macos", target_os = "ios", test))]
pub fn apple_routes(
    inet4: &[IpNet],
    inet6: &[IpNet],
    include: &[IpNet],
    exclude: &[IpNet],
) -> Vec<(IpNet, IpAddr)> {
    let mut routes = Vec::new();
    for (v4, addresses) in [(true, inet4), (false, inet6)] {
        let Some(first) = addresses.first() else {
            continue;
        };
        let mut selected: Vec<IpNet> = include
            .iter()
            .copied()
            .filter(|prefix| prefix.addr().is_ipv4() == v4)
            .collect();
        if selected.is_empty() {
            // Eight progressively broader prefixes leave 0/8 and 0000::/8
            // uncovered, matching sing-tun's Darwin default split.
            let (start, end) = if v4 {
                (1_u128 << 24, u128::from(u32::MAX))
            } else {
                (1_u128 << 120, u128::MAX)
            };
            selected.extend(subnets(v4, start, end));
        } else {
            // The pinned implementation uses <32 for both families.
            selected.extend(
                addresses
                    .iter()
                    .filter(|prefix| prefix.prefix_len() < 32)
                    .map(IpNet::trunc),
            );
        }
        routes.extend(
            route_destinations(v4, &selected, exclude)
                .into_iter()
                .map(|net| (net, first.addr())),
        );
    }
    routes
}

pub(super) fn route_destinations(ipv4: bool, include: &[IpNet], exclude: &[IpNet]) -> Vec<IpNet> {
    let mut included: Vec<_> = include
        .iter()
        .copied()
        .filter(|route| route.addr().is_ipv4() == ipv4)
        .collect();
    if included.is_empty() {
        let any = if ipv4 {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        included.push(IpNet::new(any, 0).expect("valid default route"));
    }

    let excluded: Vec<_> = exclude
        .iter()
        .copied()
        .filter(|route| route.addr().is_ipv4() == ipv4)
        .collect();
    if excluded.is_empty() {
        // sing-tun installs the raw list when no exclusions apply to this family.
        return included;
    }

    let mut destinations = Vec::new();
    let mut exclusions = ranges(&excluded).peekable();
    'included: for (mut first, last) in ranges(&included) {
        while let Some(&(exclude_first, exclude_last)) = exclusions.peek() {
            if exclude_first > last {
                break;
            }
            if exclude_last < first {
                exclusions.next();
                continue;
            }
            if first < exclude_first {
                destinations.extend(subnets(ipv4, first, exclude_first - 1));
            }
            if exclude_last >= last {
                continue 'included;
            }
            first = exclude_last + 1;
            exclusions.next();
        }
        destinations.extend(subnets(ipv4, first, last));
    }
    destinations
}

fn ranges(prefixes: &Vec<IpNet>) -> impl Iterator<Item = (u128, u128)> {
    IpNet::aggregate(prefixes)
        .into_iter()
        .map(|net| (bits(net.network()), bits(net.broadcast())))
}

fn bits(addr: IpAddr) -> u128 {
    match addr {
        IpAddr::V4(addr) => u32::from(addr).into(),
        IpAddr::V6(addr) => addr.into(),
    }
}

fn subnets(ipv4: bool, first: u128, last: u128) -> IpSubnets {
    if ipv4 {
        let first = u32::try_from(first).expect("IPv4 range start");
        let last = u32::try_from(last).expect("IPv4 range end");
        Ipv4Subnets::new(first.into(), last.into(), 0).into()
    } else {
        Ipv6Subnets::new(first.into(), last.into(), 0).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_routes_choose_per_family_gateways_and_subtract_excluded_networks() {
        let v4 = "198.19.253.1/30".parse().unwrap();
        let v6 = "fd00:4321::1/128".parse().unwrap();
        let gateway = "198.19.253.2".parse().unwrap();
        assert_eq!(
            windows_routes(&[v4], &[v6], &[], &[]),
            vec![
                ("0.0.0.0/0".parse().unwrap(), gateway),
                ("::/0".parse().unwrap(), v6.addr()),
            ]
        );
        let include = [
            "198.19.253.8/30".parse().unwrap(),
            "fd00:cafe::/64".parse().unwrap(),
        ];
        let exclude = ["198.19.253.10/31".parse().unwrap()];
        assert_eq!(
            windows_routes(&[v4], &[], &include, &exclude),
            vec![("198.19.253.8/31".parse().unwrap(), gateway)]
        );
    }

    #[test]
    fn tun_dns_uses_only_the_first_address_of_each_family_and_rejects_overflow() {
        let v4 = "198.19.253.1/30".parse().unwrap();
        let v6 = "fd00:4321::1/126".parse().unwrap();
        let host = "198.19.253.255/32".parse().unwrap();
        let last = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"
            .parse()
            .unwrap();
        let dns4: IpAddr = "198.19.253.2".parse().unwrap();
        let dns6: IpAddr = "fd00:4321::2".parse().unwrap();
        assert_eq!(tun_dns_servers(&[v4], &[v6]).unwrap(), [dns4, dns6]);
        assert_eq!(tun_dns_servers(&[host, v4], &[v6]).unwrap(), [dns6]);
        assert_eq!(tun_dns_servers(&[v4], &[last]).unwrap(), [dns4]);
        assert_eq!(
            tun_dns_servers(&[host], &[last]).unwrap_err().to_string(),
            "no IPv4 server configured and no usable next address in 198.19.253.255/32 for DNS",
        );
        assert!(
            tun_dns_servers(&[], &[last])
                .unwrap_err()
                .to_string()
                .contains("IPv6")
        );
        assert!(tun_dns_servers(&[], &[]).unwrap().is_empty());
    }

    #[test]
    fn apple_split_defaults_keep_the_original_gateway_and_use_local_tun_addresses() {
        let v4 = "198.19.253.1/30".parse().unwrap();
        let v6 = "fd00:4321::1/126".parse().unwrap();
        let routes = apple_routes(&[v4], &[v6], &[], &[]);
        assert_eq!(routes.len(), 16);
        assert_eq!(routes[0], ("1.0.0.0/8".parse().unwrap(), v4.addr()));
        assert_eq!(routes[7], ("128.0.0.0/1".parse().unwrap(), v4.addr()));
        assert_eq!(routes[8], ("100::/8".parse().unwrap(), v6.addr()));
        assert_eq!(routes[15], ("8000::/1".parse().unwrap(), v6.addr()));
    }

    #[test]
    fn apple_custom_routes_include_the_ipv4_subnet_and_subtract_exclusions() {
        let v4 = "198.19.253.1/30".parse().unwrap();
        let v6 = "fd00:4321::1/126".parse().unwrap();
        let include = [
            "198.19.253.8/30".parse().unwrap(),
            "fd00:cafe::/64".parse().unwrap(),
        ];
        let exclude = ["198.19.253.10/31".parse().unwrap()];
        assert_eq!(
            apple_routes(&[v4], &[v6], &include, &exclude),
            vec![
                (v4.trunc(), v4.addr()),
                ("198.19.253.8/31".parse().unwrap(), v4.addr()),
                (include[1], v6.addr()),
            ]
        );
    }

    #[test]
    fn subtraction_keeps_only_available_addresses_at_family_boundaries() {
        let include = [
            "255.255.255.248/29".parse().unwrap(),
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fff8/125"
                .parse()
                .unwrap(),
        ];
        let exclude = [
            "255.255.255.250/31".parse().unwrap(),
            "255.255.255.255/32".parse().unwrap(),
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"
                .parse()
                .unwrap(),
        ];
        assert_eq!(
            route_destinations(true, &include, &exclude),
            [
                "255.255.255.248/31".parse().unwrap(),
                "255.255.255.252/31".parse().unwrap(),
                "255.255.255.254/32".parse().unwrap(),
            ]
        );
        assert_eq!(
            route_destinations(false, &include, &exclude),
            [
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fff8/126"
                    .parse()
                    .unwrap(),
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffc/127"
                    .parse()
                    .unwrap(),
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/128"
                    .parse()
                    .unwrap(),
            ]
        );
        assert!(route_destinations(false, &[], &["::/0".parse().unwrap()]).is_empty());
        assert_eq!(
            route_destinations(true, &[], &[]),
            ["0.0.0.0/0".parse().unwrap()]
        );
    }
}
