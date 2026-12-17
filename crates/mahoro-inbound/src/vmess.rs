//! Authenticated streams and datagrams on a named VMess listener.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::config::NamedVmessUser;
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::UDP_QUEUE_CAPACITY;
use mahoro_transport::packetaddr::MAGIC_ADDRESS;
use mahoro_transport::sing_mux::{MuxOptions, MuxStream};
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::vmess::{
    CMD_MUX, CMD_TCP, CMD_UDP, VmessDatagramMode, VmessDatagrams, VmessServer, VmessStream,
};
use tokio::sync::mpsc;

use crate::socks::socks_addr_to_metadata;
use crate::trojan::{
    DatagramInput, relay_sing_tcp_with_routes, relay_vmess_mux_with_routes, route_datagrams,
};
use crate::web_upgrade;
use crate::{CurrentTunnel, ProxyConnection, ProxyHttpOptions, ProxyRoute};

pub struct VmessService {
    users: Vec<String>,
    auth: VmessServer,
    mux: MuxOptions,
}

impl web_upgrade::HttpListener for VmessService {
    async fn handle_stream(
        &self,
        mut stream: impl MuxStream,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        current_tunnel: CurrentTunnel,
    ) -> io::Result<()> {
        self.handle_tcp_current(&mut stream, connection, route, None, Some(current_tunnel))
            .await
    }
}

impl VmessService {
    pub fn new(users: &[([u8; 16], String)], mux: MuxOptions) -> Self {
        Self::build(
            users.iter().map(|(uuid, name)| (name.clone(), (*uuid, 0))),
            mux,
        )
    }

    pub fn with_alter_ids(users: &[NamedVmessUser], mux: MuxOptions) -> Self {
        Self::build(
            users
                .iter()
                .map(|user| (user.username.clone(), (user.uuid, user.alter_id))),
            mux,
        )
    }

    fn build(users: impl Iterator<Item = (String, ([u8; 16], usize))>, mux: MuxOptions) -> Self {
        let entries: HashMap<_, _> = users.collect();
        let (users, uuids): (Vec<_>, Vec<_>) = entries.into_iter().unzip();
        Self {
            users,
            auth: VmessServer::with_alter_ids(uuids),
            mux,
        }
    }

    pub async fn handle_grpc(
        self: &Arc<Self>,
        stream: impl MuxStream,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        tunnel: Arc<Tunnel>,
        service: &str,
    ) -> io::Result<()> {
        let options = ProxyHttpOptions {
            websocket_path: "",
            grpc_service: service,
        };
        web_upgrade::serve_grpc(
            self,
            stream,
            connection,
            route,
            Arc::new(move || tunnel.clone()),
            options,
        )
        .await
    }

    pub async fn handle_http(
        self: &Arc<Self>,
        stream: impl MuxStream + 'static,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        current_tunnel: CurrentTunnel,
        options: ProxyHttpOptions<'_>,
    ) -> io::Result<()> {
        web_upgrade::serve(self, stream, connection, route, current_tunnel, options).await
    }

    pub async fn handle_tcp(
        &self,
        mut stream: impl MuxStream,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        tunnel: Arc<Tunnel>,
    ) -> io::Result<()> {
        self.handle_tcp_current(&mut stream, connection, route, Some(tunnel), None)
            .await
    }

    pub async fn handle_tcp_with_routes(
        &self,
        mut stream: impl MuxStream,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        tunnel: Arc<Tunnel>,
        mux_tunnel: CurrentTunnel,
    ) -> io::Result<()> {
        self.handle_tcp_current(
            &mut stream,
            connection,
            route,
            Some(tunnel),
            Some(mux_tunnel),
        )
        .await
    }

    async fn handle_tcp_current(
        &self,
        stream: &mut dyn MuxStream,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        tunnel: Option<Arc<Tunnel>>,
        mux_tunnel: Option<CurrentTunnel>,
    ) -> io::Result<()> {
        let (user, request, mut stream) = self.auth.accept(stream).await?;
        let mut metadata = socks_addr_to_metadata(
            &request.target,
            InboundType::Vmess,
            connection.peer,
            connection.local,
            route.name,
            self.users[user].clone(),
        );
        metadata.special_rules = route.rule.to_owned();
        metadata.special_proxy = route.proxy.to_owned();

        let tunnel = tunnel.unwrap_or_else(|| {
            mux_tunnel
                .as_ref()
                .expect("VMess listener requires a tunnel")()
        });
        match request.command {
            CMD_TCP => {
                relay_sing_tcp_with_routes(
                    &mut stream,
                    metadata,
                    self.mux,
                    connection,
                    tunnel,
                    mux_tunnel,
                )
                .await
            }
            CMD_UDP => relay_udp(stream, metadata, request.target, tunnel).await,
            CMD_MUX => {
                relay_vmess_mux_with_routes(&mut stream, metadata, self.mux, tunnel, mux_tunnel)
                    .await
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown VMess command",
            )),
        }
    }
}

async fn relay_udp<IO: MuxStream>(
    stream: VmessStream<IO>,
    mut metadata: Metadata,
    target: SocksAddr,
    tunnel: Arc<Tunnel>,
) -> io::Result<()> {
    metadata.network = Network::Udp;
    let datagrams = if matches!(&target, SocksAddr::Domain(host, _) if host == MAGIC_ADDRESS) {
        VmessDatagrams::new(stream, VmessDatagramMode::PacketAddr)
    } else {
        VmessDatagrams::fixed(stream, target)
    };
    let (replies, mut received) = mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_QUEUE_CAPACITY);
    let send = async {
        while let Some((source, payload)) = received.recv().await {
            datagrams.send_to(&payload, source).await?;
        }
        Ok(())
    };
    tokio::select! {
        result = send => result,
        result = route_datagrams(VmessUdpInput(&datagrams), metadata, tunnel, replies) => result,
    }
}

struct VmessUdpInput<'a, IO>(&'a VmessDatagrams<IO>);

impl<IO: MuxStream> DatagramInput for VmessUdpInput<'_, IO> {
    fn can_reply(&self) -> bool {
        true
    }

    async fn receive(&mut self) -> io::Result<(SocksAddr, Vec<u8>)> {
        self.0.recv_packet().await
    }
}
