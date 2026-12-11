//! The private-table destinations produced from static TUN prefixes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, IpSubnets, Ipv4Subnets, Ipv6Subnets};

pub(super) fn route_destinations(
    family_address: IpNet,
    include: &[IpNet],
    exclude: &[IpNet],
) -> Vec<IpNet> {
    let ipv4 = family_address.addr().is_ipv4();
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
    fn subtraction_keeps_only_available_addresses_at_family_boundaries() {
        let ipv4 = "192.0.2.1/30".parse().unwrap();
        let ipv6 = "2001:db8::1/126".parse().unwrap();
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
            route_destinations(ipv4, &include, &exclude),
            [
                "255.255.255.248/31".parse().unwrap(),
                "255.255.255.252/31".parse().unwrap(),
                "255.255.255.254/32".parse().unwrap(),
            ]
        );
        assert_eq!(
            route_destinations(ipv6, &include, &exclude),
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
        assert!(route_destinations(ipv6, &[], &["::/0".parse().unwrap()]).is_empty());
        assert_eq!(
            route_destinations(ipv4, &[], &[]),
            ["0.0.0.0/0".parse().unwrap()]
        );
    }
}
