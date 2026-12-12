//! Named TrustTunnel listeners and their routed streams and datagrams.

use std::borrow::Cow;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use http::uri::Authority;
use mahoro_common::buffer_pool::{PooledBuffer, UDP_RECEIVE_BUFFER_SIZE};
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::UDP_QUEUE_CAPACITY;
use mahoro_net::auth::AuthStore;
use mahoro_transport::sing_mux::MuxStream;
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::trusttunnel::server::{self, Handler, Relay, Target};
use mahoro_transport::trusttunnel::{InboundPackets, write_packet_reply};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

use crate::socks::socks_addr_to_metadata;
use crate::trojan::{DatagramInput, relay_sing_tcp_with_routes, route_datagrams_current};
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
        target: Target,
        user: String,
        stream: &'a mut dyn MuxStream,
    ) -> Relay<'a> {
        Box::pin(async move {
            let connection = (self.connection)();
            match target {
                Target::Tcp(authority) => {
                    let authority = authority.parse::<Authority>().map_err(io::Error::other)?;
                    let host = authority.host();
                    let host = host
                        .strip_prefix('[')
                        .and_then(|ip| ip.strip_suffix(']'))
                        .unwrap_or(host);
                    let destination =
                        SocksAddr::parse_host_port(host, authority.port_u16().unwrap_or(0));
                    let metadata = self.metadata(&destination, user, &connection);
                    relay_sing_tcp_with_routes(
                        stream,
                        metadata,
                        Default::default(),
                        connection,
                        (self.current_tunnel)(),
                        Some(self.current_tunnel.clone()),
                    )
                    .await
                }
                Target::Udp => {
                    let placeholder = SocksAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0);
                    let mut metadata = self.metadata(&placeholder, user, &connection);
                    metadata.network = Network::Udp;
                    relay_udp(stream, metadata, &self.current_tunnel).await
                }
            }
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
            InboundType::TrustTunnel,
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

async fn relay_udp(
    stream: &mut dyn MuxStream,
    metadata: Metadata,
    current_tunnel: &CurrentTunnel,
) -> io::Result<()> {
    let (reader, mut writer) = tokio::io::split(stream);
    let input = UdpInput {
        reader: InboundPackets::new(reader),
        buffer: PooledBuffer::new(UDP_RECEIVE_BUFFER_SIZE),
    };
    let (replies, mut received) = mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_QUEUE_CAPACITY);
    let send = async {
        while let Some((source, payload)) = received.recv().await {
            write_packet_reply(&mut writer, source, &payload).await?;
        }
        Ok(())
    };
    tokio::select! {
        result = send => result,
        result = route_datagrams_current(input, metadata, || Cow::Owned(current_tunnel()), replies) => result,
    }
}

struct UdpInput<R> {
    reader: InboundPackets<R>,
    buffer: PooledBuffer,
}

impl<R: AsyncRead + Unpin + Send> DatagramInput for UdpInput<R> {
    fn can_reply(&self) -> bool {
        true
    }

    async fn receive(&mut self) -> io::Result<(SocksAddr, Vec<u8>)> {
        let (size, target) = self.reader.receive(&mut self.buffer).await?;
        Ok((
            SocksAddr::from_socket_addr(target),
            self.buffer[..size].to_vec(),
        ))
    }
}
