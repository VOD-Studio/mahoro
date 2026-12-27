//! Named Sudoku listeners (v1 and v2) and routed TCP, multiplexed, native UDP,
//! and UDP-over-TCP sessions.

use std::borrow::Cow;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};

use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::config::{NamedSudoku, SudokuServerTransport, SudokuV2Config};
use mahoro_core::inner::connect_tcp_address;
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::UDP_QUEUE_CAPACITY;
use mahoro_tls::ca::system_trust_roots;
use mahoro_tls::client::TlsClient;
use mahoro_transport::sing_mux::{MuxOptions, MuxStream};
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::sudoku::raw::PrefixedIo;
use mahoro_transport::sudoku::session::{SessionRequest, decode_address};
use mahoro_transport::sudoku::tsudoku::{
    self, AcceptedConn, Datagrams as V2Datagrams, KIND_DATAGRAM, KIND_STREAM, QuicAccepted,
    decode_datagram, encode_datagram,
};
use mahoro_transport::sudoku::{httpmask, multiplex, raw, uot};
use tokio::io::{AsyncRead, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

use crate::socks::socks_addr_to_metadata;
use crate::trojan::{DatagramInput, relay_sing_tcp, route_datagrams_current};
use crate::tunnel::relay_fallback;
use crate::{ProxyConnection, ProxyRoute};

pub type CurrentTunnelFn = Arc<dyn Fn() -> Arc<Tunnel> + Send + Sync>;

/// Owned copy of [`ProxyRoute`] for spawned background tasks (v2 `httpht` & native UDP).
#[derive(Clone)]
pub struct OwnedProxyRoute {
    pub name: String,
    pub proxy: String,
    pub rule: String,
}

impl OwnedProxyRoute {
    pub fn as_route(&self) -> ProxyRoute<'_> {
        ProxyRoute {
            name: &self.name,
            proxy: &self.proxy,
            rule: &self.rule,
        }
    }
}

pub struct SudokuService {
    transport: SudokuServerTransport,
    legacy_mask: bool,
    httpmask_tunnel: Option<httpmask::TunnelServer>,
    v2_httpht: Option<Arc<tsudoku::httpht::Server>>,
    v2_httpht_started: OnceLock<()>,
    fallback: String,
    mux: MuxOptions,
}

impl SudokuService {
    pub fn new(
        options: &NamedSudoku,
        mux: MuxOptions,
        current_tunnel: CurrentTunnelFn,
    ) -> Result<Self, String> {
        let transport = options.server_transport()?;
        let httpmask_tunnel = if matches!(&transport, SudokuServerTransport::Ready(_)) {
            options
                .httpmask_tunnel()
                .map(|(mode, root)| {
                    httpmask::TunnelServer::new(mode, root, !options.fallback.is_empty())
                })
                .transpose()
                .map_err(|error| error.to_string())?
        } else {
            None
        };
        let v2_httpht = match &transport {
            SudokuServerTransport::V2(v2) if v2.httpht_enabled => {
                let fallback_handler = v2.fallback.clone().map(|target| {
                    let dial_target = target.clone();
                    let tunnel_fn = current_tunnel.clone();
                    tsudoku::fallback_http_handler(target, move || {
                        let dial_target = dial_target.clone();
                        let tunnel_fn = tunnel_fn.clone();
                        async move {
                            let stream =
                                connect_tcp_address(&tunnel_fn(), &dial_target.dial_addr, "")?;
                            if dial_target.scheme == "https" {
                                let tls = TlsClient::new_httpmask(system_trust_roots(), false)
                                    .map_err(io::Error::other)?;
                                let tls_stream = tls
                                    .connect(stream, &dial_target.tls_server_name)
                                    .await
                                    .map_err(io::Error::other)?;
                                let h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
                                Ok((Box::new(tls_stream) as Box<dyn MuxStream>, h2))
                            } else {
                                Ok((Box::new(stream) as Box<dyn MuxStream>, false))
                            }
                        }
                    })
                });
                Some(Arc::new(tsudoku::httpht::Server::new(
                    v2.server.server_public_key(),
                    fallback_handler,
                )))
            }
            _ => None,
        };
        Ok(Self {
            transport,
            legacy_mask: options.uses_legacy_mask(),
            httpmask_tunnel,
            v2_httpht,
            v2_httpht_started: OnceLock::new(),
            fallback: options.fallback.clone(),
            mux,
        })
    }

    /// Starts the background accept loop for Sudoku v2 `httpht` virtual streams once.
    pub fn ensure_httpht_started(
        self: &Arc<Self>,
        route: OwnedProxyRoute,
        current_tunnel: CurrentTunnelFn,
        local: SocketAddr,
    ) {
        let Some(httpht) = self.v2_httpht.clone() else {
            return;
        };
        if self.v2_httpht_started.set(()).is_err() {
            return;
        }
        let service = self.clone();
        tokio::spawn(async move {
            while let Ok((stream, remote)) = httpht.accept().await {
                let service = service.clone();
                let route = route.clone();
                let current_tunnel = current_tunnel.clone();
                let peer = remote.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
                let tunnel = current_tunnel();
                crate::listener::accept(&tunnel, InboundType::Sudoku, async move {
                    let connection = ProxyConnection::new(peer, local, None);
                    let _ = service
                        .handle_v2_stream(stream, connection, route, current_tunnel, false)
                        .await;
                });
            }
        });
    }

    pub fn close(&self) {
        if let Some(httpht) = &self.v2_httpht {
            httpht.close();
        }
    }

    /// Serves Sudoku v2 native UDP (obfuscated QUIC) until `closing` fires or the socket ends.
    pub async fn serve_udp(
        self: Arc<Self>,
        socket: UdpSocket,
        route: OwnedProxyRoute,
        current_tunnel: CurrentTunnelFn,
        mut closing: oneshot::Receiver<()>,
    ) -> io::Result<()> {
        let SudokuServerTransport::V2(v2) = &self.transport else {
            return Ok(());
        };
        let local = socket
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
        let service = self.clone();
        let serve = v2.server.serve_udp(socket, move |accepted| {
            let service = service.clone();
            let route = route.clone();
            let current_tunnel = current_tunnel.clone();
            async move {
                match accepted {
                    QuicAccepted::Tcp {
                        mut stream,
                        target,
                        user,
                    } => {
                        let peer = stream.remote_addr();
                        let connection = ProxyConnection::new(peer, local, None);
                        let meta = metadata(&target, &connection, route.as_route(), user);
                        let tunnel = current_tunnel();
                        if let Some(permit) = tunnel.admit_forwarding(meta.inbound_type) {
                            let mux = service.mux;
                            crate::listener::spawn(permit, async move {
                                let _ = relay_sing_tcp(&mut stream, meta, mux, connection, tunnel)
                                    .await;
                            });
                        }
                    }
                    QuicAccepted::Udp { datagrams, user } => {
                        let peer = datagrams.remote_addr();
                        let connection = ProxyConnection::new(peer, local, None);
                        let mut meta = metadata(
                            &SocksAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
                            &connection,
                            route.as_route(),
                            user,
                        );
                        meta.network = Network::Udp;
                        meta.in_ip = None;
                        meta.in_port = 0;
                        let tunnel = current_tunnel();
                        if let Some(permit) = tunnel.admit_forwarding(meta.inbound_type) {
                            crate::listener::spawn(permit, async move {
                                let _ =
                                    handle_v2_udp(V2Datagrams::Quic(datagrams), meta, move || {
                                        current_tunnel()
                                    })
                                    .await;
                            });
                        }
                    }
                }
            }
        });
        tokio::select! {
            result = serve => result,
            _ = &mut closing => Ok(()),
        }
    }

    pub async fn handle_tcp(
        self: &Arc<Self>,
        stream: impl MuxStream + 'static,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        current_tunnel: impl Fn() -> Arc<Tunnel> + Send + Sync + 'static,
    ) -> io::Result<()> {
        let transport = match &self.transport {
            SudokuServerTransport::Ready(transport) => transport,
            SudokuServerTransport::Reject(error) => {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, error.clone()));
            }
            SudokuServerTransport::V2(_) => {
                let owned_route = OwnedProxyRoute {
                    name: route.name.to_owned(),
                    proxy: route.proxy.to_owned(),
                    rule: route.rule.to_owned(),
                };
                let tunnel_fn: CurrentTunnelFn = Arc::new(current_tunnel);
                self.ensure_httpht_started(
                    owned_route.clone(),
                    tunnel_fn.clone(),
                    connection.local,
                );
                return self
                    .handle_v2_stream(stream, connection, owned_route, tunnel_fn, true)
                    .await;
            }
        };
        if let Some(server) = &self.httpmask_tunnel {
            let upgraded = server
                .accept(stream, transport.seed(), |request| async move {
                    let prepared = transport.prepare_early_server(&request).await?;
                    Ok((prepared.response_payload().to_vec(), prepared))
                })
                .await?;
            return match upgraded {
                httpmask::TunnelAccept::Upgraded {
                    stream,
                    early: Some(early),
                } => {
                    self.handle_session(early.wrap(stream)?, connection, route, current_tunnel)
                        .await
                }
                httpmask::TunnelAccept::Upgraded {
                    stream,
                    early: None,
                } => {
                    let mut accepted = transport.accept_tunneled(stream).await;
                    if self.fallback.is_empty()
                        && let Err(rejected) = &mut accepted
                        && let Some(carrier) = &mut rejected.fallback
                    {
                        let _ = carrier.shutdown().await;
                    }
                    self.handle_accepted(accepted, connection, route, current_tunnel)
                        .await
                }
                httpmask::TunnelAccept::PassThrough {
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
                httpmask::TunnelAccept::PassThrough {
                    stream,
                    rejected: true,
                } => {
                    let upstream = connect_tcp_address(&current_tunnel(), &self.fallback, "")?;
                    relay_fallback(stream, upstream, 0).await
                }
                httpmask::TunnelAccept::Done => Ok(()),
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

    async fn handle_v2_stream(
        &self,
        stream: impl MuxStream + 'static,
        connection: ProxyConnection,
        route: OwnedProxyRoute,
        current_tunnel: CurrentTunnelFn,
        allow_web_and_fallback: bool,
    ) -> io::Result<()> {
        let SudokuServerTransport::V2(v2) = &self.transport else {
            return Ok(());
        };
        match v2.server.accept_stream(stream).await {
            AcceptedConn::Session { mut acceptor, user } => {
                while let Ok(mut st) = acceptor.accept().await {
                    let kind = st.kind();
                    let route = route.clone();
                    let user = user.clone();
                    let tunnel = current_tunnel();
                    let current_tunnel = current_tunnel.clone();
                    let mux = self.mux;
                    let child_connection =
                        ProxyConnection::new(connection.peer, connection.local, None);
                    match kind {
                        KIND_STREAM => {
                            let Ok((target, consumed)) = SocksAddr::decode_slice(st.addr()) else {
                                st.close();
                                continue;
                            };
                            if consumed != st.addr().len() {
                                st.close();
                                continue;
                            }
                            let meta = metadata(&target, &child_connection, route.as_route(), user);
                            if let Some(permit) = tunnel.admit_forwarding(meta.inbound_type) {
                                crate::listener::spawn(permit, async move {
                                    let _ = relay_sing_tcp(
                                        &mut st,
                                        meta,
                                        mux,
                                        child_connection,
                                        tunnel,
                                    )
                                    .await;
                                });
                            }
                        }
                        KIND_DATAGRAM => {
                            let mut meta = metadata(
                                &SocksAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
                                &child_connection,
                                route.as_route(),
                                user,
                            );
                            meta.network = Network::Udp;
                            meta.in_ip = None;
                            meta.in_port = 0;
                            if let Some(permit) = tunnel.admit_forwarding(meta.inbound_type) {
                                crate::listener::spawn(permit, async move {
                                    let _ = handle_v2_udp(V2Datagrams::Mux(st), meta, move || {
                                        current_tunnel()
                                    })
                                    .await;
                                });
                            }
                        }
                        _ => {
                            st.close();
                        }
                    }
                }
                Ok(())
            }
            AcceptedConn::Rejected { error, io, sent } => {
                if allow_web_and_fallback {
                    if let Some(httpht) = &self.v2_httpht
                        && tsudoku::is_http(&sent)
                    {
                        httpht
                            .handle()
                            .serve_io(PrefixedIo::new(io, sent), Some(connection.peer))
                            .await;
                        return Ok(());
                    }
                    if let Some(fallback) = v2_fallback_addr(v2) {
                        let upstream = connect_tcp_address(&current_tunnel(), fallback, "")?;
                        return relay_fallback(PrefixedIo::new(io, sent), upstream, 0).await;
                    }
                }
                Err(error)
            }
        }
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
        let session = match SessionRequest::read(&mut stream).await {
            Ok(session) => session,
            Err(error) => {
                let _ = stream.shutdown().await;
                return Err(error);
            }
        };
        match session {
            SessionRequest::Tcp(target) => {
                let metadata = metadata(&target, &connection, route, String::new());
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
                    String::new(),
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
            let mut metadata = metadata(&target, &connection, route, String::new());
            // A logical Sudoku stream has no local or remote TCP socket address.
            metadata.src_ip = None;
            metadata.src_port = 0;
            metadata.in_ip = None;
            metadata.in_port = 0;
            let tunnel = current_tunnel();
            let mux = self.mux;
            let child_connection = ProxyConnection::new(connection.peer, connection.local, None);
            if let Some(permit) = tunnel.admit_forwarding(metadata.inbound_type) {
                crate::listener::spawn(permit, async move {
                    let _ =
                        relay_sing_tcp(&mut stream, metadata, mux, child_connection, tunnel).await;
                });
            }
        };
        session.close();
        Err(error)
    }
}

fn v2_fallback_addr(v2: &SudokuV2Config) -> Option<&str> {
    v2.fallback.as_ref().map(|target| target.dial_addr.as_str())
}

fn metadata(
    target: &SocksAddr,
    connection: &ProxyConnection,
    route: ProxyRoute<'_>,
    user: String,
) -> Metadata {
    let mut metadata = socks_addr_to_metadata(
        target,
        InboundType::Sudoku,
        connection.peer,
        connection.local,
        route.name,
        user,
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

async fn handle_v2_udp(
    datagrams: V2Datagrams,
    metadata: Metadata,
    current_tunnel: impl Fn() -> Arc<Tunnel> + Send + Sync,
) -> io::Result<()> {
    let datagrams = Arc::new(datagrams);
    let input = V2UdpInput {
        datagrams: datagrams.clone(),
    };
    let (replies, mut receive) = mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_QUEUE_CAPACITY);
    let send_dgrams = datagrams.clone();
    let send = async {
        while let Some((source, payload)) = receive.recv().await {
            if let Some(wire) = encode_datagram(&SocksAddr::from_socket_addr(source), &payload) {
                send_dgrams.write_datagram(&wire)?;
            }
        }
        Ok(())
    };
    tokio::select! {
        result = send => result,
        result = route_datagrams_current(input, metadata, || Cow::Owned(current_tunnel()), replies) => result,
    }
}

struct V2UdpInput {
    datagrams: Arc<V2Datagrams>,
}

impl DatagramInput for V2UdpInput {
    fn can_reply(&self) -> bool {
        true
    }

    async fn receive(&mut self) -> io::Result<(SocksAddr, Vec<u8>)> {
        loop {
            let msg = self.datagrams.read_datagram().await?;
            let Some((mut target, payload)) = decode_datagram(&msg) else {
                continue;
            };
            if let SocksAddr::Domain(host, _) = &mut target {
                host.truncate(host.trim_end_matches('.').len());
            }
            return Ok((target, payload.to_vec()));
        }
    }
}
