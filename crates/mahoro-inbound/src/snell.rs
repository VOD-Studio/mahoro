//! Snell TCP and UDP routing for named listeners.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use mahoro_common::metadata::{InboundType, Network};
use mahoro_core::config::NamedSnell;
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::UDP_QUEUE_CAPACITY;
use mahoro_transport::simple_obfs::{self, SimpleObfsMode};
use mahoro_transport::sing_mux::MuxStream;
use mahoro_transport::snell::{SnellRequest, SnellServer, SnellUdpReader, SnellVersion};
use mahoro_transport::socks5::SocksAddr;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use crate::ProxyRoute;
use crate::socks::socks_addr_to_metadata;
use crate::trojan::{DatagramInput, route_datagrams};

pub struct SnellService {
    psk: Vec<u8>,
    version: SnellVersion,
    udp: bool,
    obfs: Option<SimpleObfsMode>,
}

impl SnellService {
    pub fn new(options: &NamedSnell) -> Result<Self, String> {
        let (version, obfs) = options.listener_transport()?;
        Ok(Self {
            psk: options.psk.clone(),
            version,
            udp: options.udp,
            obfs,
        })
    }

    pub async fn handle_tcp(
        &self,
        mut stream: impl MuxStream,
        peer: SocketAddr,
        local: SocketAddr,
        route: ProxyRoute<'_>,
        tunnel: Arc<Tunnel>,
        transport_user: &str,
    ) -> io::Result<()> {
        self.handle_tcp_inner(&mut stream, peer, local, route, tunnel, transport_user)
            .await
    }

    async fn handle_tcp_inner(
        &self,
        stream: &mut dyn MuxStream,
        peer: SocketAddr,
        local: SocketAddr,
        route: ProxyRoute<'_>,
        tunnel: Arc<Tunnel>,
        transport_user: &str,
    ) -> io::Result<()> {
        let mut http;
        let mut tls;
        let stream: &mut dyn MuxStream = match self.obfs {
            Some(SimpleObfsMode::Http) => {
                http = simple_obfs::http::server(stream).await?;
                &mut http
            }
            Some(SimpleObfsMode::Tls) => {
                tls = simple_obfs::tls::TlsObfs::server(stream);
                &mut tls
            }
            None => stream,
        };
        let metadata = |target: &SocksAddr, client_id: String| {
            let user = if client_id.is_empty() {
                transport_user.to_owned()
            } else {
                client_id
            };
            let mut metadata =
                socks_addr_to_metadata(target, InboundType::Snell, peer, local, route.name, user);
            metadata.special_proxy = route.proxy.to_owned();
            metadata.special_rules = route.rule.to_owned();
            metadata
        };
        let mut server = SnellServer::new(stream, self.version, self.psk.clone());
        while let Some(request) = server.read_request().await? {
            match request {
                SnellRequest::Ping => return server.pong().await,
                SnellRequest::Tcp {
                    target,
                    client_id,
                    reuse,
                } => {
                    let mut reply = server.tcp_reply(reuse);
                    let result = tunnel
                        .handle_tcp(&mut reply, metadata(&target, client_id))
                        .await;
                    reply.shutdown().await?;
                    if !reuse {
                        return result;
                    }
                }
                SnellRequest::Udp { client_id } => {
                    if !self.udp {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "snell UDP is disabled",
                        ));
                    }
                    let mut metadata =
                        metadata(&SocksAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0), client_id);
                    metadata.network = Network::Udp;
                    let (reader, mut writer) = server.start_udp().await?;
                    let (replies, mut received) =
                        mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_QUEUE_CAPACITY);
                    let send = async {
                        while let Some((source, payload)) = received.recv().await {
                            writer.send(source, &payload).await?;
                        }
                        Ok(())
                    };
                    return tokio::select! {
                        result = send => result,
                        result = route_datagrams(reader, metadata, tunnel, replies) => result,
                    };
                }
            }
        }
        Ok(())
    }
}

impl<IO: MuxStream> DatagramInput for SnellUdpReader<IO> {
    fn can_reply(&self) -> bool {
        true
    }

    async fn receive(&mut self) -> io::Result<(SocksAddr, Vec<u8>)> {
        SnellUdpReader::receive(self).await
    }
}
