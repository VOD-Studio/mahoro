//! 设备独立的路由偏好与已安装的转发表。

use std::{net::IpAddr, sync::Arc, time::Duration};

use tokio::sync::watch;
use ts_bart::RoutingTable;
use ts_control::{Node, NodeStatus};
use ts_dataplane::overlay_router::outbound::RouteAction;
use ts_derp::RegionId;
use ts_transport::PeerId;

use crate::route_updater::PeerRoutesInner;

/// 只有明确选择出口时才允许安装默认路由。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitNodeSelector {
    /// 节点在尾网内的地址，不匹配它转发的子网。
    Ip(IpAddr),
    /// 节点短名或完整 MagicDNS 名称。
    Name(String),
    /// 从控制面允许推荐的在线出口中选择。
    Auto,
}

/// 克隆后仍指向同一台设备，与其他设备的路由状态无关。
#[derive(Clone)]
pub struct Routing(Arc<Policy>);

struct Policy {
    accept_routes: bool,
    exit_node: Option<ExitNodeSelector>,
    exit_node_allow_lan_access: bool,
    installed: watch::Sender<Option<Arc<PeerRoutesInner>>>,
}

impl Routing {
    /// 创建尚未安装任何路由的设备策略。
    pub fn new(
        accept_routes: bool,
        mut exit_node: Option<ExitNodeSelector>,
        exit_node_allow_lan_access: bool,
    ) -> Self {
        if let Some(ExitNodeSelector::Name(name)) = &mut exit_node {
            name.make_ascii_lowercase();
        }
        Self(Arc::new(Policy {
            accept_routes,
            exit_node,
            exit_node_allow_lan_access,
            installed: watch::Sender::new(None),
        }))
    }

    pub(crate) fn accept_routes(&self) -> bool {
        self.0.accept_routes
    }

    pub(crate) fn allow_lan(&self) -> bool {
        self.0.exit_node.is_some() && self.0.exit_node_allow_lan_access
    }

    pub(crate) fn select_exit<'a>(
        &self,
        peers: impl Iterator<Item = (&'a PeerId, &'a Node)>,
        latency: impl Fn(RegionId) -> Option<f64>,
    ) -> Option<(&'a PeerId, &'a Node)> {
        let selector = self.0.exit_node.as_ref()?;
        let eligible = |node: &Node| {
            !node.expired && node.accepted_routes.iter().any(|net| net.prefix_len() == 0)
        };
        if *selector == ExitNodeSelector::Auto {
            let installed = self.0.installed.borrow();
            let current = installed
                .as_ref()
                .and_then(|routes| routes.exit_peer.as_ref());
            // 只在原出口失去资格时重选，避免普通网络状态更新把已有会话切到其他节点。
            return peers
                .filter(|(_, node)| {
                    node.status == NodeStatus::Online
                        && node.node_capabilities.contains_key("suggest-exit-node")
                        && eligible(node)
                })
                .min_by_key(|(_, node)| {
                    let region = node.derp_region;
                    let delay = region.and_then(&latency).map(Duration::from_secs_f64);
                    (
                        current.is_none_or(|old| old.stable_id != node.stable_id),
                        region.is_none(),
                        delay.unwrap_or(Duration::MAX),
                        region,
                        node.id,
                    )
                });
        }
        // 先确定唯一身份，再检查是否有出口权限；不能因为指定节点不可用而改选其他出口。
        let mut matches = peers.filter(|(_, node)| match selector {
            ExitNodeSelector::Ip(ip) => node.addresses.contains(&ip.to_canonical().into()),
            ExitNodeSelector::Name(name) => !name.is_empty() && node.matches_name(name),
            ExitNodeSelector::Auto => unreachable!(),
        });
        let selected = matches.next()?;
        (matches.next().is_none() && eligible(selected.1)).then_some(selected)
    }

    pub(crate) fn installed(&self, routes: Arc<PeerRoutesInner>) {
        self.0.installed.send_replace(Some(routes));
    }

    /// 等待数据面首次安装节点路由与初始传输映射，不代表对端已应答。
    pub async fn wait_for_routes(&self) {
        let ready = |state: &Option<Arc<PeerRoutesInner>>| {
            state
                .as_ref()
                .is_some_and(|routes| !routes.pending_transport)
        };
        if !ready(&self.0.installed.borrow()) {
            let mut rx = self.0.installed.subscribe();
            drop(rx.wait_for(ready).await.expect("设备仍持有路由发布端"));
        }
    }

    /// 返回数据面实际使用的出口，而非任意声明了默认路由的节点。
    pub fn active_exit_peer(&self) -> Option<Node> {
        self.0.installed.borrow().as_ref()?.exit_peer.clone()
    }

    /// 使用与数据面完全相同的最长前缀匹配，包括本地网络例外。
    pub fn installed_route_covers(&self, ip: IpAddr) -> bool {
        self.0.installed.borrow().as_ref().is_some_and(|routes| {
            matches!(
                routes.overlay_out_routes.lookup(ip.to_canonical()),
                Some(RouteAction::Wireguard(_))
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ts_control::{StableNodeId, TailnetAddress};

    fn exit(id: u8, hostname: &str) -> Node {
        let address = TailnetAddress {
            ipv4: format!("100.64.0.{id}/32").parse().unwrap(),
            ipv6: format!("fd7a:115c:a1e0::{id}/128").parse().unwrap(),
        };
        Node {
            id: id.into(),
            stable_id: StableNodeId(hostname.into()),
            hostname: hostname.into(),
            tailnet: Some("example.test".into()),
            capability_version: Default::default(),
            capability_version_reported: true,
            status: NodeStatus::Online,
            machine_authorized: true,
            expired: false,
            node_capabilities: Default::default(),
            tags: vec![],
            addresses: vec![address.ipv4.into(), address.ipv6.into()],
            accepted_routes: vec![
                address.ipv4.into(),
                address.ipv6.into(),
                "0.0.0.0/0".parse().unwrap(),
            ],
            tailnet_address: address,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            peerapi_port: None,
            peerapi_dns_proxy: false,
            node_key: ts_keys::NodePublicKey::from_bytes([id; 32]),
            node_key_expiry: None,
            machine_key: None,
            disco_key: None,
            tailnet_lock_key_signature: None,
            underlay_addresses: vec![],
            derp_region: None,
        }
    }

    fn selected(policy: &Routing, peers: &[(PeerId, Node)]) -> Option<PeerId> {
        policy
            .select_exit(peers.iter().map(|(id, peer)| (id, peer)), |_| None)
            .map(|(id, _)| *id)
    }

    #[test]
    fn explicit_peer_must_own_the_selected_address_and_still_offer_exit() {
        let mut peers = [(PeerId(1), exit(1, "alpha")), (PeerId(2), exit(2, "beta"))];
        let name = Routing::new(
            true,
            Some(ExitNodeSelector::Name("BETA.EXAMPLE.TEST.".into())),
            false,
        );
        let ip = Routing::new(
            false,
            Some(ExitNodeSelector::Ip(peers[1].1.addresses[1].addr())),
            false,
        );
        assert_eq!(selected(&name, &peers), Some(PeerId(2)));
        assert_eq!(selected(&ip, &peers), Some(PeerId(2)));
        peers[1].1.expired = true;
        assert_eq!(selected(&name, &peers), None);
        peers[1].1.expired = false;
        peers[1]
            .1
            .accepted_routes
            .retain(|route| route.prefix_len() != 0);
        assert_eq!(selected(&ip, &peers), None);
        assert_eq!(selected(&Routing::new(true, None, false), &peers), None);
    }

    #[test]
    fn auto_excludes_unmarked_and_unconfirmed_peers() {
        let policy = Routing::new(false, Some(ExitNodeSelector::Auto), false);
        let mut peers = [(PeerId(1), exit(1, "alpha")), (PeerId(2), exit(2, "beta"))];
        assert_eq!(selected(&policy, &peers), None);
        peers[1]
            .1
            .node_capabilities
            .insert("suggest-exit-node".into(), vec![]);
        assert_eq!(selected(&policy, &peers), Some(PeerId(2)));
        peers[1].1.status = NodeStatus::Unknown;
        assert_eq!(selected(&policy, &peers), None);
    }
}
