//! Authenticated TCP and UDP streams for named VLESS listeners (including `xtls-rprx-vision`).

mod shared_http;

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use mahoro_common::metadata::InboundType;
use mahoro_core::config::NamedVlessUser;
use mahoro_core::tunnel::Tunnel;
use mahoro_transport::response_prefix::ResponsePrefix;
use mahoro_transport::sing_mux::{MuxOptions, MuxStream};
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::vless::encryption::ServerInstance as VlessDecryptionServer;
use mahoro_transport::vless::vision::{ERR_UNSUPPORTED_OUTER, VisionCarrier, VisionStream};
use mahoro_transport::vless::{self, CMD_MUX, CMD_TCP, CMD_UDP, FLOW_VISION};
use mahoro_transport::xhttp;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::brutal::Carrier;
use crate::socks::socks_addr_to_metadata;
use crate::trojan::{relay_fixed_udp, relay_sing_tcp_with_routes, relay_vmess_mux_with_routes};
use crate::web_upgrade::{self, ProxyHttp};
use crate::{ProxyConnection, ProxyHttpOptions, ProxyRoute};

pub use crate::CurrentTunnel;

pub struct VlessService {
    users: HashMap<[u8; 16], (String, String)>,
    decryption: Option<Arc<VlessDecryptionServer>>,
    mux: MuxOptions,
    xhttp: Option<xhttp::Server>,
}

impl VlessService {
    pub fn new(
        users: &[NamedVlessUser],
        decryption: &str,
        mux: MuxOptions,
    ) -> Result<Self, String> {
        let decryption = VlessDecryptionServer::parse(decryption)?.map(Arc::new);
        // Mihomo resolves the flow by username, with the final entry taking precedence.
        let flow_by_username: HashMap<&str, &str> = users
            .iter()
            .map(|user| (user.username.as_str(), user.flow.as_str()))
            .collect();
        let mut map = HashMap::with_capacity(users.len());
        for user in users {
            let flow = flow_by_username[user.username.as_str()].to_owned();
            map.insert(user.uuid, (user.username.clone(), flow));
        }
        Ok(Self {
            users: map,
            decryption,
            mux,
            xhttp: None,
        })
    }

    /// Serves the listener through XHTTP (`xhttp-config`).
    pub fn with_xhttp(mut self, config: Option<&xhttp::Config>) -> Result<Self, String> {
        let Some(config) = config else {
            return Ok(self);
        };
        if !matches!(
            config.mode.as_str(),
            "" | "auto" | "stream-up" | "stream-one" | "packet-up"
        ) {
            return Err("unsupported xhttp mode".to_owned());
        }
        self.xhttp = Some(xhttp::Server::new(config.clone())?);
        Ok(self)
    }

    pub fn uses_xhttp(&self) -> bool {
        self.xhttp.is_some()
    }

    /// Accepts XHTTP requests on one connection and handles each tunnel as a VLESS stream.
    pub async fn handle_xhttp(
        self: &Arc<Self>,
        stream: impl MuxStream + 'static,
        mut connection: ProxyConnection,
        route: ProxyRoute<'_>,
        current_tunnel: CurrentTunnel,
        options: ProxyHttpOptions<'_>,
    ) -> io::Result<()> {
        let Some(server) = &self.xhttp else {
            return self
                .handle_tcp_current(
                    stream,
                    connection,
                    route,
                    current_tunnel.as_ref(),
                    current_tunnel.clone(),
                )
                .await;
        };
        if !options.websocket_path.is_empty() || !options.grpc_service.is_empty() {
            return shared_http::serve(
                self.clone(),
                server,
                stream,
                connection,
                route,
                current_tunnel,
                options,
            )
            .await;
        }
        let name: Arc<str> = Arc::from(route.name);
        let rule: Arc<str> = Arc::from(route.rule);
        let proxy: Arc<str> = Arc::from(route.proxy);
        connection.brutal = Carrier::vless_xhttp();
        let listener = self.clone();
        server
            .serve_with_alpn(stream, connection.http2_alpn, move |stream| {
                let (name, rule, proxy) = (name.clone(), rule.clone(), proxy.clone());
                let (listener, current_tunnel, connection) =
                    (listener.clone(), current_tunnel.clone(), connection.clone());
                async move {
                    let route = ProxyRoute {
                        name: &name,
                        rule: &rule,
                        proxy: &proxy,
                    };
                    let _ = listener
                        .handle_tcp_current(
                            stream,
                            connection,
                            route,
                            current_tunnel.as_ref(),
                            current_tunnel.clone(),
                        )
                        .await;
                }
            })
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
        match web_upgrade::accept(stream, &options, connection.http2_alpn).await? {
            Some(ProxyHttp::Grpc(stream)) => {
                self.handle_grpc_with_http(stream, connection, route, current_tunnel, options)
                    .await
            }
            Some(ProxyHttp::Upgrade(mut stream)) => {
                let result = self
                    .handle_tcp_current(
                        &mut stream,
                        connection,
                        route,
                        current_tunnel.as_ref(),
                        current_tunnel.clone(),
                    )
                    .await;
                stream.finish().await;
                result
            }
            None => Ok(()),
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
        self.handle_grpc_with_http(
            stream,
            connection,
            route,
            Arc::new(move || tunnel.clone()),
            options,
        )
        .await
    }

    async fn handle_grpc_with_http(
        self: &Arc<Self>,
        stream: impl MuxStream,
        mut connection: ProxyConnection,
        route: ProxyRoute<'_>,
        current_tunnel: CurrentTunnel,
        options: ProxyHttpOptions<'_>,
    ) -> io::Result<()> {
        let name: Arc<str> = Arc::from(route.name);
        let rule: Arc<str> = Arc::from(route.rule);
        let proxy: Arc<str> = Arc::from(route.proxy);
        connection.brutal = Carrier::vless_grpc();
        web_upgrade::serve_grpc(stream, options, connection.http2_alpn, move |stream| {
            let (name, rule, proxy) = (name.clone(), rule.clone(), proxy.clone());
            let (listener, current_tunnel, connection) =
                (self.clone(), current_tunnel.clone(), connection.clone());
            async move {
                let route = ProxyRoute {
                    name: &name,
                    rule: &rule,
                    proxy: &proxy,
                };
                let _ = listener
                    .handle_tcp_current(
                        stream,
                        connection,
                        route,
                        current_tunnel.as_ref(),
                        current_tunnel.clone(),
                    )
                    .await;
            }
        })
        .await
    }

    pub async fn handle_tcp(
        &self,
        stream: impl MuxStream,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        tunnel: Arc<Tunnel>,
        mux_tunnel: CurrentTunnel,
    ) -> io::Result<()> {
        self.handle_tcp_current(stream, connection, route, move || tunnel, mux_tunnel)
            .await
    }

    async fn handle_tcp_current(
        &self,
        stream: impl MuxStream,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        current_tunnel: impl FnOnce() -> Arc<Tunnel> + Send,
        mux_tunnel: CurrentTunnel,
    ) -> io::Result<()> {
        if let Some(decryption) = &self.decryption {
            let stream = decryption.handshake(stream).await?;
            return self
                .handle_vless_stream(stream, connection, route, current_tunnel, mux_tunnel)
                .await;
        }
        self.handle_vless_stream(
            UnsupportedCarrier(stream),
            connection,
            route,
            current_tunnel,
            mux_tunnel,
        )
        .await
    }

    pub async fn handle_vision<C: VisionCarrier>(
        &self,
        mut stream: C,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        tunnel: Arc<Tunnel>,
        mux_tunnel: CurrentTunnel,
    ) -> io::Result<()> {
        if let Some(decryption) = &self.decryption {
            stream.enable_bulk_tls();
            let stream = decryption.handshake(stream).await?;
            return self
                .handle_vless_stream(stream, connection, route, move || tunnel, mux_tunnel)
                .await;
        }
        self.handle_vless_stream(stream, connection, route, move || tunnel, mux_tunnel)
            .await
    }

    async fn handle_vless_stream<C: VisionCarrier>(
        &self,
        mut stream: C,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        current_tunnel: impl FnOnce() -> Arc<Tunnel> + Send,
        mux_tunnel: CurrentTunnel,
    ) -> io::Result<()> {
        let request = vless::read_request_header(&mut stream).await?;
        let (username, user_flow) = self.users.get(request.uuid.as_bytes()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("unknown UUID: {}", request.uuid),
            )
        })?;
        let request_flow = request.addons.flow.as_str();
        if request_flow != user_flow && !request_flow.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "flow mismatch: expected {}, but got {}",
                    flow_name(user_flow),
                    flow_name(request_flow),
                ),
            ));
        }

        let target = request
            .target
            .unwrap_or(SocksAddr::Ipv4(std::net::Ipv4Addr::UNSPECIFIED, 0));
        let mut metadata = socks_addr_to_metadata(
            &target,
            InboundType::Vless,
            connection.peer,
            connection.local,
            route.name,
            username.clone(),
        );
        metadata.special_rules = route.rule.to_owned();
        metadata.special_proxy = route.proxy.to_owned();

        let tunnel = current_tunnel();
        match request_flow {
            FLOW_VISION => {
                let mut stream = VisionStream::server(stream, request.uuid).map_err(|err| {
                    io::Error::new(err.kind(), format!("initialize vision: {err}"))
                })?;
                match request.command {
                    CMD_TCP => {
                        relay_sing_tcp_with_routes(
                            &mut stream,
                            metadata,
                            self.mux,
                            connection,
                            tunnel,
                            Some(mux_tunnel),
                        )
                        .await
                    }
                    CMD_UDP => Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{FLOW_VISION} flow does not support UDP"),
                    )),
                    CMD_MUX => {
                        relay_vmess_mux_with_routes(
                            stream,
                            metadata,
                            self.mux,
                            tunnel,
                            Some(mux_tunnel),
                        )
                        .await
                    }
                    command => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unknown command: {command}"),
                    )),
                }
            }
            "" => {
                stream.enable_bulk_tls();
                let mut stream = ResponsePrefix::with_header(stream, [vless::VERSION, 0]);
                match request.command {
                    CMD_TCP => {
                        relay_sing_tcp_with_routes(
                            &mut stream,
                            metadata,
                            self.mux,
                            connection,
                            tunnel,
                            Some(mux_tunnel),
                        )
                        .await
                    }
                    CMD_UDP => relay_fixed_udp(stream, metadata, target, tunnel).await,
                    CMD_MUX => {
                        relay_vmess_mux_with_routes(
                            stream,
                            metadata,
                            self.mux,
                            tunnel,
                            Some(mux_tunnel),
                        )
                        .await
                    }
                    command => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unknown command: {command}"),
                    )),
                }
            }
            other => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("unknown flow: {other}"),
            )),
        }
    }
}

fn flow_name(value: &str) -> &str {
    if value.is_empty() { "none" } else { value }
}

/// Carrier wrapper for non-TLS or wrapped transports (ws/grpc/jls/restls/shadow-tls)
/// that cannot perform Vision direct copy.
struct UnsupportedCarrier<IO>(IO);

impl<IO: AsyncRead + Unpin> AsyncRead for UnsupportedCarrier<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for UnsupportedCarrier<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

impl<IO: MuxStream> VisionCarrier for UnsupportedCarrier<IO> {
    fn check_vision_supported(&self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            ERR_UNSUPPORTED_OUTER,
        ))
    }

    fn drain_tls_plaintext(&mut self, _dst: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }

    fn enable_direct_read(&mut self) {}

    fn poll_enable_direct_write(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
