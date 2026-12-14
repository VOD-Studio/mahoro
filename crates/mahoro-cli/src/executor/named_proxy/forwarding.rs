//! Fixed-target and transparent listeners participate in the same named
//! replacement cycle as the proxy protocols, before top-level ports bind.
use super::super::{
    ListenerTransport, Live, NamedTransparentConfig, NamedTransparentKind, NamedTunnelConfig,
    SocksUdpSessions, TcpListenOptions, TunnelBinding, TunnelDestination, TunnelListeners,
    TunnelRoute, named_endpoint,
};
use std::sync::Arc;
use tokio::sync::watch;

#[derive(PartialEq, Eq)]
pub(super) enum Config {
    Tunnel(NamedTunnelConfig),
    Transparent(NamedTransparentConfig),
}

impl Config {
    pub(super) fn name(&self) -> &str {
        match self {
            Self::Tunnel(config) => &config.name,
            Self::Transparent(config) => &config.listener.name,
        }
    }
}

pub(super) struct ForwardListener {
    pub(super) config: Config,
    // A failed replacement leaves the previous configuration closed. An
    // identical update must not rebind it until that name has been removed.
    active: Option<TunnelListeners>,
}

impl ForwardListener {
    pub(super) fn new(config: Config) -> Self {
        Self {
            config,
            active: Some(TunnelListeners::default()),
        }
    }

    pub(super) async fn close(&mut self) {
        if let Some(mut active) = self.active.take() {
            active.retire(&Default::default()).await;
        }
    }

    pub(super) async fn start(
        &mut self,
        options: TcpListenOptions,
        live: watch::Receiver<Arc<Live>>,
        udp_sessions: &SocksUdpSessions,
    ) -> bool {
        let Some(active) = self.active.as_mut() else {
            return false;
        };
        let bindings = match &self.config {
            Config::Tunnel(config) => named_tunnel_bindings(config).collect(),
            Config::Transparent(config) => named_transparent_bindings(config).collect(),
        };
        active.apply(bindings, options, live, udp_sessions).await || !active.tasks.is_empty()
    }
}

fn named_tunnel_bindings(listener: &NamedTunnelConfig) -> impl Iterator<Item = TunnelBinding> {
    let types: Vec<_> = listener
        .network
        .iter()
        .filter_map(|network| match network.as_str() {
            "tcp" => Some(ListenerTransport::Tcp),
            "udp" => Some(ListenerTransport::Udp),
            network => {
                eprintln!("unknown network type: {network}, passed");
                None
            }
        })
        .collect();
    let route = TunnelRoute {
        name: Some(listener.name.clone()),
        proxy: listener.proxy.clone(),
        rule: listener.rule.clone(),
    };
    listener
        .ports
        .iter()
        .cloned()
        .flatten()
        .flat_map(move |port| {
            let address = named_endpoint(&listener.listen, port);
            types
                .iter()
                .map(|&transport| TunnelBinding {
                    transport,
                    address: address.clone(),
                    destination: TunnelDestination::Fixed(listener.target.clone()),
                    route: route.clone(),
                    routing_mark: listener.routing_mark as i32,
                })
                .collect::<Vec<_>>()
        })
}

fn named_transparent_bindings(
    config: &NamedTransparentConfig,
) -> impl Iterator<Item = TunnelBinding> {
    let listener = &config.listener;
    let route = TunnelRoute {
        name: Some(listener.name.clone()),
        proxy: listener.proxy.clone(),
        rule: listener.rule.clone(),
    };
    let (destination, udp) = match config.kind {
        NamedTransparentKind::Redir => (TunnelDestination::Redir, false),
        NamedTransparentKind::TProxy { udp } => (TunnelDestination::TProxy, udp),
    };
    listener
        .ports
        .iter()
        .cloned()
        .flatten()
        .flat_map(move |port| {
            let route = route.clone();
            let host = named_endpoint(&listener.listen, port);
            let destination = destination.clone();
            std::iter::once(ListenerTransport::Tcp)
                .chain(udp.then_some(ListenerTransport::Udp))
                .map(move |transport| TunnelBinding {
                    transport,
                    address: host.clone(),
                    destination: destination.clone(),
                    route: route.clone(),
                    routing_mark: 0,
                })
        })
}
