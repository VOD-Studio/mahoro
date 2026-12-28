//! 出站路由和入站来源校验共享同一份前缀归属，随同一条消息原子生效。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use ts_bart::{RoutingTable, Table};
use ts_dataplane::overlay_router::outbound::RouteAction;
use ts_transport::PeerId;

// 数据面的来源表不能表达 Drop。分配节点 ID 时保留此值，阻止更宽的路由重新接管。
const NO_PEER: PeerId = PeerId(u32::MAX);

const LOOPBACK_V4: IpNet = IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8));
const TAILNET_V4: IpNet = IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10));
const TAILNET_V6: IpNet = IpNet::V6(Ipv6Net::new_assert(
    Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0),
    48,
));

#[derive(Default)]
pub(crate) struct AllowedIps {
    pub(crate) inbound: Table<PeerId>,
    pub(crate) outbound: Table<RouteAction>,
}

impl AllowedIps {
    fn set(&mut self, prefix: IpNet, owner: Option<PeerId>) {
        self.inbound.insert(prefix, owner.unwrap_or(NO_PEER));
        self.outbound.insert(
            prefix,
            owner.map_or(RouteAction::Drop, RouteAction::Wireguard),
        );
    }

    pub(crate) fn exit(&mut self, id: PeerId, routes: &[IpNet], lan: &[IpNet]) {
        for &prefix in routes {
            if prefix.prefix_len() == 0 {
                self.set(prefix, Some(id));
            }
        }
        for &prefix in lan {
            self.set(prefix, None);
        }
    }

    pub(crate) fn subnets(&mut self, id: PeerId, addresses: &[IpNet], routes: &[IpNet]) {
        for &route in routes {
            if route.prefix_len() == 0 || addresses.contains(&route) || LOOPBACK_V4.contains(&route)
            {
                continue;
            }
            // 相同子网的多个转发节点采用固定顺序，不能依赖哈希表的迭代顺序。
            let prefix = route.trunc();
            if self
                .inbound
                .lookup_prefix_exact(prefix)
                .is_none_or(|old| id.0 < old.0)
            {
                self.set(prefix, Some(id));
            }
        }
    }

    pub(crate) fn protect_local(&mut self) {
        // 未知或已经撤销的尾网地址不能落入出口默认路由。
        self.set(TAILNET_V4, None);
        self.set(TAILNET_V6, None);
        self.set(LOOPBACK_V4, None);
        for address in [
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)),
            IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53)),
        ] {
            self.set(address.into(), None);
        }
    }

    pub(crate) fn hosts(
        &mut self,
        id: PeerId,
        addresses: &[IpNet],
        routes: &[IpNet],
        expired: bool,
    ) {
        for &address in addresses {
            // 只有控制面分配且明确授权的单主机地址拥有最高优先级。
            if address == IpNet::from(address.addr()) {
                let allowed = !expired && routes.contains(&address);
                self.set(address, allowed.then_some(id));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(table: &AllowedIps, ip: &str, owner: Option<PeerId>) {
        let ip = ip.parse().unwrap();
        let outbound = match table.outbound.lookup(ip) {
            Some(RouteAction::Wireguard(id)) => Some(*id),
            _ => None,
        };
        assert_eq!(outbound, owner);
        assert_eq!(
            table
                .inbound
                .lookup(ip)
                .copied()
                .filter(|id| *id != NO_PEER),
            owner
        );
    }

    #[test]
    fn hosts_only_never_trust_other_advertised_addresses() {
        let mut table = AllowedIps::default();
        let host = ["100.64.1.1/32".parse().unwrap()];
        let routes = [
            host[0],
            "100.64.1.2/32".parse().unwrap(),
            "10.0.0.0/8".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
        ];
        table.hosts(PeerId(1), &host, &routes, false);
        check(&table, "100.64.1.1", Some(PeerId(1)));
        check(&table, "100.64.1.2", None);
        check(&table, "10.1.2.3", None);
        check(&table, "203.0.113.4", None);
    }

    #[test]
    fn subnet_opt_in_never_grants_defaults_or_another_nodes_address() {
        let mut table = AllowedIps::default();
        let host = ["100.64.1.1/32".parse().unwrap()];
        let routes = [
            host[0],
            "10.1.0.0/16".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
            "::/0".parse().unwrap(),
        ];
        table.subnets(PeerId(1), &[], &routes);
        table.protect_local();
        table.hosts(PeerId(2), &host, &host, false);
        check(&table, "10.1.2.3", Some(PeerId(1)));
        check(&table, "100.64.1.1", Some(PeerId(2)));
        check(&table, "203.0.113.4", None);
        check(&table, "2001:db8::4", None);
    }

    #[test]
    fn defaults_respect_family_lan_and_expired_peers() {
        let mut table = AllowedIps::default();
        let exit = PeerId(1);
        let router = PeerId(2);
        let routes = ["0.0.0.0/0".parse().unwrap(), "10.0.0.0/8".parse().unwrap()];
        table.exit(exit, &routes, &["192.168.0.0/16".parse().unwrap()]);
        table.subnets(router, &[], &["10.1.0.0/16".parse().unwrap()]);
        table.protect_local();
        let expired = ["10.1.2.4/32".parse().unwrap()];
        table.hosts(PeerId(3), &expired, &expired, true);
        check(&table, "203.0.113.4", Some(exit));
        check(&table, "10.1.2.3", Some(router));
        check(&table, "10.1.2.4", None);
        check(&table, "192.168.0.1", None);
        check(&table, "100.64.1.2", None);
        check(&table, "127.0.0.1", None);
        check(&table, "2001:db8::4", None);
    }
}
