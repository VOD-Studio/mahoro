//! Authenticated AEAD streams and datagrams on a named VMess listener.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::UDP_QUEUE_CAPACITY;
use mahoro_transport::packetaddr::MAGIC_ADDRESS;
use mahoro_transport::sing_mux::{MuxOptions, MuxStream};
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::vmess::{
    CMD_MUX, CMD_TCP, CMD_UDP, VmessAeadServer, VmessDatagramMode, VmessDatagrams, VmessStream,
};
use tokio::sync::mpsc;

use crate::socks::socks_addr_to_metadata;
use crate::trojan::{DatagramInput, relay_sing_tcp, relay_vmess_mux, route_datagrams};
use crate::{ProxyConnection, ProxyRoute};

pub struct VmessService {
    users: Vec<String>,
    auth: VmessAeadServer,
    mux: MuxOptions,
}

impl VmessService {
    pub fn new(users: &[([u8; 16], String)], mux: MuxOptions) -> Self {
        let entries: HashMap<_, _> = users
            .iter()
            .map(|(uuid, name)| (name.clone(), *uuid))
            .collect();
        let (users, uuids): (Vec<_>, Vec<_>) = entries.into_iter().unzip();
        Self {
            users,
            auth: VmessAeadServer::new(uuids),
            mux,
        }
    }

    pub async fn handle_tcp(
        &self,
        stream: impl MuxStream,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        tunnel: Arc<Tunnel>,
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

        match request.command {
            CMD_TCP => relay_sing_tcp(&mut stream, metadata, self.mux, connection, tunnel).await,
            CMD_UDP => relay_udp(stream, metadata, request.target, tunnel).await,
            CMD_MUX => relay_vmess_mux(stream, metadata, self.mux, tunnel).await,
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
