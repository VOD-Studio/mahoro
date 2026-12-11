//! Named Sudoku listeners and routed TCP, multiplexed and UDP-over-TCP sessions.

use std::borrow::Cow;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::config::{NamedSudoku, SudokuServerTransport};
use mahoro_core::inner::connect_tcp_address;
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::UDP_QUEUE_CAPACITY;
use mahoro_transport::sing_mux::{MuxOptions, MuxStream};
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::sudoku::session::{SessionRequest, decode_address};
use mahoro_transport::sudoku::{httpmask, multiplex, raw, uot};
use tokio::io::AsyncRead;
use tokio::sync::mpsc;

use crate::socks::socks_addr_to_metadata;
use crate::trojan::{DatagramInput, relay_sing_tcp, route_datagrams_current};
use crate::tunnel::relay_fallback;
use crate::{ProxyConnection, ProxyRoute};

pub struct SudokuService {
    transport: SudokuServerTransport,
    legacy_mask: bool,
    websocket_path_root: Option<String>,
    fallback: String,
    mux: MuxOptions,
}

impl SudokuService {
    pub fn new(options: &NamedSudoku, mux: MuxOptions) -> Result<Self, String> {
        if !options.transport_is_available() {
            return Err("requested Sudoku inbound HTTPMask mode is unavailable".to_owned());
        }
        Ok(Self {
            transport: options.server_transport()?,
            legacy_mask: options.uses_legacy_mask(),
            websocket_path_root: options.websocket_path_root().map(str::to_owned),
            fallback: options.fallback.clone(),
            mux,
        })
    }

    pub async fn handle_tcp(
        &self,
        stream: impl MuxStream + 'static,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        current_tunnel: impl Fn() -> Arc<Tunnel> + Send + Sync,
    ) -> io::Result<()> {
        let transport = match &self.transport {
            SudokuServerTransport::Ready(transport) => transport,
            SudokuServerTransport::Reject(error) => {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, error.clone()));
            }
        };
        if let Some(path_root) = &self.websocket_path_root {
            let upgraded = httpmask::accept_websocket(
                stream,
                path_root,
                transport.seed(),
                !self.fallback.is_empty(),
                |request| async move {
                    let prepared = transport.prepare_early_server(&request).await?;
                    Ok((prepared.response_payload().to_vec(), prepared))
                },
            )
            .await?;
            return match upgraded {
                httpmask::WebSocketAccept::Upgraded {
                    stream,
                    early: Some(early),
                } => {
                    self.handle_session(early.wrap(stream)?, connection, route, current_tunnel)
                        .await
                }
                httpmask::WebSocketAccept::Upgraded {
                    stream,
                    early: None,
                } => {
                    self.handle_accepted(
                        transport.accept_tunneled(stream).await,
                        connection,
                        route,
                        current_tunnel,
                    )
                    .await
                }
                httpmask::WebSocketAccept::PassThrough {
                    stream,
                    rejected: false,
                } => {
                    self.handle_accepted(
                        transport.accept(stream).await,
                        connection,
                        route,
                        current_tunnel,
                    )
                    .await
                }
                httpmask::WebSocketAccept::PassThrough {
                    stream,
                    rejected: true,
                } => {
                    let upstream = connect_tcp_address(&current_tunnel(), &self.fallback, "")?;
                    relay_fallback(stream, upstream, 0).await
                }
                httpmask::WebSocketAccept::Done => Ok(()),
            };
        }
        let accepted = if self.legacy_mask {
            transport.accept_legacy(stream).await
        } else {
            transport.accept(stream).await
        };
        self.handle_accepted(accepted, connection, route, current_tunnel)
            .await
    }

    async fn handle_accepted<IO: MuxStream + 'static>(
        &self,
        accepted: Result<(raw::ServerStream<IO>, [u8; 8]), raw::Rejected<IO>>,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        current_tunnel: impl Fn() -> Arc<Tunnel> + Send + Sync,
    ) -> io::Result<()> {
        let (stream, _user_hash) = match accepted {
            Ok(session) => session,
            Err(raw::Rejected { error, fallback }) => {
                if let Some(inbound) = fallback.filter(|_| !self.fallback.is_empty()) {
                    let upstream = connect_tcp_address(&current_tunnel(), &self.fallback, "")?;
                    return relay_fallback(inbound, upstream, 0).await;
                }
                return Err(error);
            }
        };
        self.handle_session(stream, connection, route, current_tunnel)
            .await
    }

    async fn handle_session(
        &self,
        mut stream: impl MuxStream + 'static,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        current_tunnel: impl Fn() -> Arc<Tunnel> + Send + Sync,
    ) -> io::Result<()> {
        match SessionRequest::read(&mut stream).await? {
            SessionRequest::Tcp(target) => {
                let metadata = metadata(&target, &connection, route);
                relay_sing_tcp(
                    &mut stream,
                    metadata,
                    self.mux,
                    connection,
                    current_tunnel(),
                )
                .await
            }
            SessionRequest::Multiplex => {
                self.handle_mux(
                    multiplex::Session::server(stream),
                    connection,
                    route,
                    current_tunnel,
                )
                .await
            }
            SessionRequest::UdpOverTcp => {
                let mut metadata = metadata(
                    &SocksAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
                    &connection,
                    route,
                );
                metadata.network = Network::Udp;
                metadata.in_ip = None;
                metadata.in_port = 0;
                handle_udp(stream, metadata, current_tunnel).await
            }
        }
    }

    async fn handle_mux(
        &self,
        session: multiplex::Session,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        current_tunnel: impl Fn() -> Arc<Tunnel> + Send + Sync,
    ) -> io::Result<()> {
        let error = loop {
            let (mut stream, payload) = match session.accept().await {
                Ok(opened) => opened,
                Err(error) => break error,
            };
            let target = match decode_address(&payload) {
                Ok(target) => target,
                Err(error) => break error,
            };
            let mut metadata = metadata(&target, &connection, route);
            // A logical Sudoku stream has no local or remote TCP socket address.
            metadata.src_ip = None;
            metadata.src_port = 0;
            metadata.in_ip = None;
            metadata.in_port = 0;
            let tunnel = current_tunnel();
            let mux = self.mux;
            let child_connection = ProxyConnection::new(connection.peer, connection.local, None);
            tokio::spawn(async move {
                let _ = relay_sing_tcp(&mut stream, metadata, mux, child_connection, tunnel).await;
            });
        };
        session.close();
        Err(error)
    }
}

fn metadata(target: &SocksAddr, connection: &ProxyConnection, route: ProxyRoute<'_>) -> Metadata {
    let mut metadata = socks_addr_to_metadata(
        target,
        InboundType::Sudoku,
        connection.peer,
        connection.local,
        route.name,
        String::new(),
    );
    metadata.special_proxy = route.proxy.to_owned();
    metadata.special_rules = route.rule.to_owned();
    metadata
}

async fn handle_udp(
    stream: impl MuxStream,
    metadata: Metadata,
    current_tunnel: impl Fn() -> Arc<Tunnel> + Send + Sync,
) -> io::Result<()> {
    let (reader, mut writer) = tokio::io::split(stream);
    let input = UdpInput {
        reader: uot::Reader::new(reader),
        buffer: vec![0; usize::from(u16::MAX)],
    };
    let (replies, mut receive) = mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_QUEUE_CAPACITY);
    let send = async {
        while let Some((source, payload)) = receive.recv().await {
            uot::write_datagram(&mut writer, &SocksAddr::from_socket_addr(source), &payload)
                .await?;
        }
        Ok(())
    };
    tokio::select! {
        result = send => result,
        result = route_datagrams_current(input, metadata, || Cow::Owned(current_tunnel()), replies) => result,
    }
}

struct UdpInput<IO> {
    reader: uot::Reader<IO>,
    buffer: Vec<u8>,
}

impl<IO: AsyncRead + Unpin + Send> DatagramInput for UdpInput<IO> {
    fn can_reply(&self) -> bool {
        true
    }

    async fn receive(&mut self) -> io::Result<(SocksAddr, Vec<u8>)> {
        let (length, mut target) = self.reader.recv(&mut self.buffer).await?;
        if let SocksAddr::Domain(host, _) = &mut target {
            host.truncate(host.trim_end_matches('.').len());
        }
        Ok((target, self.buffer[..length].to_vec()))
    }
}
