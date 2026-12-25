//! Named NaiveProxy listeners and their routed TCP and UoT streams.

use std::io;
use std::sync::Arc;

use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_core::tunnel::Tunnel;
use mahoro_net::auth::AuthStore;
use mahoro_transport::naive::server::{self, Handler, Relay};
use mahoro_transport::sing_mux::MuxStream;
use mahoro_transport::socks5::SocksAddr;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::socks::socks_addr_to_metadata;
use crate::trojan::relay_sing_tcp_with_routes;
use crate::{CurrentTunnel, ProxyConnection, ProxyRoute};

pub async fn serve(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    users: Arc<AuthStore>,
    connection: ProxyConnection,
    route: ProxyRoute<'_>,
    current_tunnel: impl Fn() -> Arc<Tunnel> + Send + Sync + 'static,
) -> io::Result<()> {
    let handler = handler(users, move || connection.clone(), route, current_tunnel);
    server::serve(stream, handler).await
}

pub fn handler(
    users: Arc<AuthStore>,
    connection: impl Fn() -> ProxyConnection + Send + Sync + 'static,
    route: ProxyRoute<'_>,
    current_tunnel: impl Fn() -> Arc<Tunnel> + Send + Sync + 'static,
) -> Arc<impl Handler> {
    Arc::new(Router {
        users,
        connection,
        name: route.name.to_owned(),
        rule: route.rule.to_owned(),
        proxy: route.proxy.to_owned(),
        current_tunnel: Arc::new(current_tunnel),
    })
}

struct Router<C> {
    users: Arc<AuthStore>,
    connection: C,
    name: String,
    rule: String,
    proxy: String,
    current_tunnel: CurrentTunnel,
}

impl<C> Handler for Router<C>
where
    C: Fn() -> ProxyConnection + Send + Sync + 'static,
{
    fn verify_user(&self, username: &[u8], password: &[u8]) -> Option<String> {
        let username = std::str::from_utf8(username).ok()?;
        let password = std::str::from_utf8(password).ok()?;
        self.users
            .verify(username, password)
            .then(|| username.to_owned())
    }

    fn relay<'a>(
        &'a self,
        target: SocksAddr,
        user: String,
        stream: &'a mut dyn MuxStream,
    ) -> Relay<'a> {
        Box::pin(async move {
            let connection = (self.connection)();
            let metadata = self.metadata(&target, user, &connection);
            relay_sing_tcp_with_routes(
                stream,
                metadata,
                Default::default(),
                connection,
                (self.current_tunnel)(),
                Some(self.current_tunnel.clone()),
            )
            .await
        })
    }
}

impl<C> Router<C> {
    fn metadata(
        &self,
        destination: &SocksAddr,
        user: String,
        connection: &ProxyConnection,
    ) -> Metadata {
        let mut metadata = socks_addr_to_metadata(
            destination,
            InboundType::Naive,
            connection.peer,
            connection.local,
            &self.name,
            user,
        );
        metadata.special_rules.clone_from(&self.rule);
        metadata.special_proxy.clone_from(&self.proxy);
        metadata
    }
}
