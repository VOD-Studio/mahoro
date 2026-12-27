//! Named NaiveProxy listeners and their routed TCP and UoT streams.

use std::io;
use std::sync::Arc;

use mahoro_common::metadata::InboundType;
use mahoro_core::tunnel::Tunnel;
use mahoro_net::auth::AuthStore;
use mahoro_transport::naive::server::{self, Handler, Relay};
use mahoro_transport::sing_mux::MuxStream;
use mahoro_transport::socks5::SocksAddr;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::connect::Router;
use crate::{ProxyConnection, ProxyRoute};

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
    Router::new(users, connection, route, current_tunnel)
}

impl<C> Handler for Router<C>
where
    C: Fn() -> ProxyConnection + Send + Sync + 'static,
{
    fn verify_user(&self, username: &[u8], password: &[u8]) -> Option<String> {
        self.verify(username, password)
    }

    fn relay<'a>(
        &'a self,
        target: SocksAddr,
        user: String,
        stream: &'a mut dyn MuxStream,
    ) -> Relay<'a> {
        Box::pin(async move {
            let connection = (self.connection)();
            let metadata = self.metadata(InboundType::Naive, &target, &connection, user);
            self.relay_tcp(stream, metadata, connection).await
        })
    }
}
