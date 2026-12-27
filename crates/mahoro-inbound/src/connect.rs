//! Authenticated HTTP CONNECT routing shared by NaiveProxy and TrustTunnel.

use std::io;
use std::sync::Arc;

use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_core::tunnel::Tunnel;
use mahoro_net::auth::AuthStore;
use mahoro_transport::sing_mux::MuxStream;
use mahoro_transport::socks5::SocksAddr;

use crate::trojan::relay_sing_tcp_with_routes;
use crate::{CurrentTunnel, ProxyConnection, ProxyRoute};

pub(super) struct Router<C> {
    users: Arc<AuthStore>,
    pub connection: C,
    name: String,
    rule: String,
    proxy: String,
    pub current_tunnel: CurrentTunnel,
}

impl<C> Router<C> {
    pub fn new(
        users: Arc<AuthStore>,
        connection: C,
        route: ProxyRoute<'_>,
        current_tunnel: impl Fn() -> Arc<Tunnel> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            users,
            connection,
            name: route.name.to_owned(),
            rule: route.rule.to_owned(),
            proxy: route.proxy.to_owned(),
            current_tunnel: Arc::new(current_tunnel),
        })
    }

    pub fn verify(&self, username: &[u8], password: &[u8]) -> Option<String> {
        let username = std::str::from_utf8(username).ok()?;
        let password = std::str::from_utf8(password).ok()?;
        self.users
            .verify(username, password)
            .then(|| username.to_owned())
    }

    pub fn metadata(
        &self,
        inbound: InboundType,
        target: &SocksAddr,
        connection: &ProxyConnection,
        user: String,
    ) -> Metadata {
        ProxyRoute {
            name: &self.name,
            rule: &self.rule,
            proxy: &self.proxy,
        }
        .metadata(target, inbound, connection.peer, connection.local, user)
    }

    pub fn relay_tcp<'a>(
        &'a self,
        stream: &'a mut dyn MuxStream,
        metadata: Metadata,
        connection: ProxyConnection,
    ) -> impl Future<Output = io::Result<()>> + 'a {
        relay_sing_tcp_with_routes(
            stream,
            metadata,
            Default::default(),
            connection,
            (self.current_tunnel)(),
            Some(self.current_tunnel.clone()),
        )
    }
}
