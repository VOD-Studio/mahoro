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
use crate::trojan::{DatagramInput, relay_sing_tcp, route_datagrams_current};
use crate::{ProxyConnection, ProxyRoute};

pub async fn serve(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    users: Arc<AuthStore>,
    connection: ProxyConnection,
    route: ProxyRoute<'_>,
    current_tunnel: impl Fn() -> Arc<Tunnel> + Send + Sync + 'static,
) -> io::Result<()> {
    let handler = Router {
        users,
        connection,
        name: route.name.to_owned(),
        rule: route.rule.to_owned(),
        proxy: route.proxy.to_owned(),
        current_tunnel,
    };
    server::serve(stream, Arc::new(handler)).await
}

struct Router<F> {
    users: Arc<AuthStore>,
    connection: ProxyConnection,
    name: String,
    rule: String,
    proxy: String,
    current_tunnel: F,
}

impl<F: Fn() -> Arc<Tunnel> + Send + Sync + 'static> Handler for Router<F> {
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
                    let metadata = self.metadata(&destination, user);
                    relay_sing_tcp(
                        stream,
                        metadata,
                        Default::default(),
                        self.connection.clone(),
                        (self.current_tunnel)(),
                    )
                    .await
                }
                Target::Udp => {
                    let placeholder = SocksAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0);
                    let mut metadata = self.metadata(&placeholder, user);
                    metadata.network = Network::Udp;
                    relay_udp(stream, metadata, &self.current_tunnel).await
                }
            }
        })
    }
}

impl<F> Router<F> {
    fn metadata(&self, destination: &SocksAddr, user: String) -> Metadata {
        let mut metadata = socks_addr_to_metadata(
            destination,
            InboundType::TrustTunnel,
            self.connection.peer,
            self.connection.local,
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
    current_tunnel: &(impl Fn() -> Arc<Tunnel> + Send + Sync),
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
