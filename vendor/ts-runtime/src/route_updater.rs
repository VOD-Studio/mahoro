use std::{collections::HashMap, sync::Arc};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use ts_bart::RoutingTable;
use ts_control::Node;
use ts_dataplane::overlay_router::{
    inbound::RouteAction as InboundRouteAction, outbound::RouteAction as OutboundRouteAction,
};
use ts_transport::{DynEndpoint, OverlayTransportId, PeerId, UnderlayTransportId};

use crate::{
    Error,
    direct::DirectTransport,
    env::Env,
    multiderp::DerpTransportMap,
    netmon,
    path_discoverer::{BestPathMap, BestPaths},
    peer_tracker::PeerState,
    src_filter::AllowedIps,
};

pub struct RouteUpdater {
    default_overlay_transport: OverlayTransportId,
    /// Map of all available DERP regions to the ID of the underlay transport that handles that
    /// region.
    derp_transport_map: DerpTransportMap,
    best_paths: Arc<BestPathMap>,
    direct: Option<DirectTransport>,
    lan: Vec<ipnet::IpNet>,
    seen_peers: bool,
    env: Env,
}

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("route updater");

impl RouteUpdater {
    fn underlay(&self, id: &PeerId, peer: &Node) -> Option<(UnderlayTransportId, DynEndpoint)> {
        if peer.is_wireguard_only {
            // 仅支持 WireGuard 的节点不参与 DISCO，也不能走 DERP。
            let direct = self.direct.as_ref()?;
            let endpoint = peer.underlay_addresses.iter().find(|ep| {
                ep.port() != 0
                    && !ep.ip().is_unspecified()
                    && !ep.ip().is_multicast()
                    && if ep.is_ipv4() {
                        direct.ipv4
                    } else {
                        direct.ipv6
                    }
            })?;
            return Some((direct.id, DynEndpoint::udp(*endpoint)));
        }

        self.best_paths.get(id).cloned().or_else(|| {
            let transport = self.derp_transport_map.0.get(&peer.derp_region?)?;
            Some((*transport, DynEndpoint::derp(peer.node_key)))
        })
    }

    fn build_peer_routes(&self) -> PeerRoutesInner {
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);
        let peers = &txn.Peers;
        let policy = &self.env.routes;
        let mut allowed = AllowedIps::default();
        let exit = policy.select_exit(peers.iter(), |region| txn.DerpLatency.get(&region));
        if let Some((id, peer)) = exit {
            allowed.exit(*id, &peer.accepted_routes, &self.lan);
        }

        let mut underlay_routes = HashMap::with_capacity(peers.len());
        let mut pending_transport = false;
        for (id, peer) in peers {
            if peer.expired {
                continue;
            }

            // 先固定前缀归属，即使暂时没有底层传输路径也不能改走更宽的路由。
            if policy.accept_routes() {
                allowed.subnets(*id, &peer.addresses, &peer.accepted_routes);
            }
            if let Some(path) = self.underlay(id, peer) {
                underlay_routes.insert(*id, path);
            } else if peer.is_wireguard_only {
                pending_transport |= self.direct.is_none();
            } else {
                pending_transport |=
                    peer.derp_region.is_some() && self.derp_transport_map.0.is_empty();
            }
        }

        if exit.is_some() || policy.accept_routes() {
            allowed.protect_local();
        }
        for (id, peer) in peers {
            allowed.hosts(*id, &peer.addresses, &peer.accepted_routes, peer.expired);
        }
        PeerRoutesInner {
            underlay_routes,
            overlay_out_routes: allowed.outbound,
            source_filter: Arc::new(allowed.inbound),
            exit_peer: exit.map(|(_, peer)| peer.clone()),
            pending_transport,
        }
    }

    async fn publish_peer_routes(&mut self) {
        if !self.seen_peers {
            return;
        }
        let new_routes = self.build_peer_routes();

        if let Err(e) = self
            .env
            .publish(PeerRouteUpdate {
                inner: Arc::new(new_routes),
            })
            .await
        {
            tracing::error!(error = %e, "publishing peer route update");
        }
    }
}

impl kameo::Actor for RouteUpdater {
    type Args = (Env, OverlayTransportId);
    type Error = Error;

    async fn on_start(
        (env, default_transport): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        env.subscribe::<DerpTransportMap>(&slf).await?;
        env.subscribe::<BestPaths>(&slf).await?;
        env.subscribe::<DirectTransport>(&slf).await?;
        if env.routes.allow_lan() {
            env.subscribe::<Arc<netmon::State>>(&slf).await?;
        }

        env.register(None, &slf).await?;

        Ok(Self {
            default_overlay_transport: default_transport,
            derp_transport_map: Default::default(),
            best_paths: Default::default(),
            direct: None,
            lan: Vec::new(),
            seen_peers: false,
            env,
        })
    }
}

#[derive(Clone)]
pub struct SelfRouteUpdate {
    pub overlay_in_routes: Arc<ts_bart::Table<InboundRouteAction>>,
}

#[derive(Clone)]
pub struct PeerRouteUpdate {
    pub inner: Arc<PeerRoutesInner>,
}

pub struct PeerRoutesInner {
    pub underlay_routes: HashMap<PeerId, (UnderlayTransportId, DynEndpoint)>,
    pub overlay_out_routes: ts_bart::Table<OutboundRouteAction>,
    pub source_filter: Arc<ts_bart::Table<PeerId>>,
    pub exit_peer: Option<Node>,
    pub pending_transport: bool,
}

impl Message<Arc<PeerState>> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, _msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        self.seen_peers = true;
        self.publish_peer_routes().await;
    }
}

impl Message<DirectTransport> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, msg: DirectTransport, _ctx: &mut Context<Self, Self::Reply>) {
        if self.direct != Some(msg) {
            self.direct = Some(msg);
            self.publish_peer_routes().await;
        }
    }
}

impl Message<Arc<netmon::State>> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<netmon::State>, _ctx: &mut Context<Self, Self::Reply>) {
        // 仅排除已连接的本地网络，不把所有私有地址都视为本地，也不创建直连回退。
        let mut lan: Vec<_> = msg
            .up_addrs()
            .map(|(_, net)| net.trunc())
            .filter(|net| net.prefix_len() != 0)
            .collect();
        lan.sort_unstable();
        lan.dedup();
        if self.lan != lan {
            self.lan = lan;
            self.publish_peer_routes().await;
        }
    }
}

impl Message<DerpTransportMap> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, msg: DerpTransportMap, _ctx: &mut Context<Self, Self::Reply>) {
        if self.derp_transport_map.0 == msg.0 {
            return;
        }

        tracing::debug!("derp transport map changed, building new routes");

        self.derp_transport_map = msg;
        self.publish_peer_routes().await;
    }
}

impl Message<Arc<ts_control::StateUpdate>> for RouteUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(node) = msg.node.as_ref() else {
            return;
        };

        let mut out = ts_bart::Table::default();

        tracing::debug!(accepted_routes = ?node.accepted_routes, "populating accepted routes");

        // 此设备是用户态终端，不为其他节点提供子网或出口转发。
        for &address in &node.addresses {
            if !node.expired
                && address == ipnet::IpNet::from(address.addr())
                && node.accepted_routes.contains(&address)
            {
                out.insert(
                    address,
                    InboundRouteAction::ToOverlay(self.default_overlay_transport),
                );
            }
        }

        if let Err(e) = self
            .env
            .publish(SelfRouteUpdate {
                overlay_in_routes: Arc::new(out),
            })
            .await
        {
            tracing::error!(error = %e, "publishing self route update");
        }
    }
}

impl Message<BestPaths> for RouteUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        BestPaths(new_bps): BestPaths,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        if self.best_paths == new_bps {
            tracing::trace!("no change to best paths, skip");
            return;
        }

        self.best_paths = new_bps;

        self.publish_peer_routes().await;
    }
}
