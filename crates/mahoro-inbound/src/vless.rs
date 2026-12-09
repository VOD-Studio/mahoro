//! Authenticated TCP and UDP streams for named VLESS listeners.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use mahoro_common::metadata::InboundType;
use mahoro_core::tunnel::Tunnel;
use mahoro_transport::grpc::serve_grpc;
use mahoro_transport::response_prefix::ResponsePrefix;
use mahoro_transport::sing_mux::{MuxOptions, MuxStream};
use mahoro_transport::socks5::SocksAddr;
use mahoro_transport::vless::{self, CMD_MUX, CMD_TCP, CMD_UDP};

use crate::brutal::Carrier;
use crate::socks::socks_addr_to_metadata;
use crate::trojan::{relay_fixed_udp, relay_sing_tcp, relay_vmess_mux};
use crate::web_upgrade::{self, ProxyHttp};
use crate::{ProxyConnection, ProxyHttpOptions, ProxyRoute};

pub struct VlessService {
    users: HashMap<[u8; 16], String>,
    mux: MuxOptions,
}

impl VlessService {
    pub fn new(users: &[([u8; 16], String)], mux: MuxOptions) -> Self {
        Self {
            users: users.iter().cloned().collect(),
            mux,
        }
    }

    pub async fn handle_http(
        self: &Arc<Self>,
        stream: impl MuxStream + 'static,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        tunnel: Arc<Tunnel>,
        options: ProxyHttpOptions<'_>,
    ) -> io::Result<()> {
        match web_upgrade::accept(stream, &options).await? {
            Some(ProxyHttp::Grpc(stream)) => {
                self.handle_grpc(stream, connection, route, tunnel, options.grpc_service)
                    .await
            }
            Some(ProxyHttp::Upgrade(mut stream)) => {
                let result = self
                    .handle_tcp(&mut stream, connection, route, tunnel)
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
        mut connection: ProxyConnection,
        route: ProxyRoute<'_>,
        tunnel: Arc<Tunnel>,
        service: &str,
    ) -> io::Result<()> {
        let name: Arc<str> = Arc::from(route.name);
        let rule: Arc<str> = Arc::from(route.rule);
        let proxy: Arc<str> = Arc::from(route.proxy);
        connection.brutal = Carrier::grpc();
        serve_grpc(stream, service, move |stream| {
            let (name, rule, proxy) = (name.clone(), rule.clone(), proxy.clone());
            let (listener, tunnel, connection) = (self.clone(), tunnel.clone(), connection.clone());
            async move {
                let route = ProxyRoute {
                    name: &name,
                    rule: &rule,
                    proxy: &proxy,
                };
                let _ = listener.handle_tcp(stream, connection, route, tunnel).await;
            }
        })
        .await
    }

    pub async fn handle_tcp(
        &self,
        mut stream: impl MuxStream,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        tunnel: Arc<Tunnel>,
    ) -> io::Result<()> {
        let request = vless::read_request_header(&mut stream).await?;
        let username = self.users.get(request.uuid.as_bytes()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("unknown UUID: {}", request.uuid),
            )
        })?;
        if !request.addons.flow.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsupported VLESS flow",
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
        let mut stream = ResponsePrefix::with_header(stream, [vless::VERSION, 0]);
        match request.command {
            CMD_TCP => relay_sing_tcp(&mut stream, metadata, self.mux, connection, tunnel).await,
            CMD_UDP => relay_fixed_udp(stream, metadata, target, tunnel).await,
            CMD_MUX => relay_vmess_mux(stream, metadata, self.mux, tunnel).await,
            command => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown command: {command}"),
            )),
        }
    }
}
