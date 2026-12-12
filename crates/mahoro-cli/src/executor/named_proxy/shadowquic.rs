use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use mahoro_core::config::{NamedProxyConfig, split_tunnel_address};
use mahoro_inbound::{CurrentTunnel, ProxyConnection, shadowquic};
use mahoro_transport::shadowquic::{FallbackFlow, Server, ServerOptions};
use mahoro_transport::socks5::SocksAddr;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};

use super::{Live, route};

pub(super) fn spawn(
    socket: UdpSocket,
    options: &ServerOptions,
    config: Arc<NamedProxyConfig>,
    live: watch::Receiver<Arc<Live>>,
) -> io::Result<(JoinHandle<()>, oneshot::Sender<()>)> {
    let local = socket.local_addr()?;
    let (server, fallback) = Server::bind(
        socket.into_std()?,
        options,
        config.users.as_deref().unwrap_or_default(),
    )?;
    let (stop, closing) = oneshot::channel();
    let task = tokio::spawn(serve(server, fallback, local, config, live, closing));
    Ok((task, stop))
}

async fn serve(
    server: Server,
    mut fallback: mpsc::Receiver<FallbackFlow>,
    local: SocketAddr,
    config: Arc<NamedProxyConfig>,
    live: watch::Receiver<Arc<Live>>,
    mut closing: oneshot::Receiver<()>,
) {
    let options = config
        .shadowquic
        .as_ref()
        .expect("ShadowQUIC listener options");
    let target = split_tunnel_address(&options.upstream).and_then(|(host, port)| {
        port.parse()
            .ok()
            .map(|port| SocksAddr::parse_host_port(host, port))
    });
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut closing => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            incoming = server.accept() => {
                let Some(incoming) = incoming else { break };
                let config = config.clone();
                let live = live.clone();
                let current_tunnel: CurrentTunnel = Arc::new(move || live.borrow().running.tunnel.clone());
                tasks.spawn(async move {
                    let Some((session, user)) = incoming.authenticate().await else { return };
                    let mut streams = JoinSet::new();
                    loop {
                        tokio::select! {
                            _ = streams.join_next(), if !streams.is_empty() => {},
                            stream = session.accept_stream() => {
                                let Ok((send, receive)) = stream else { break };
                                let peer = session.peer_addr();
                                let local = SocketAddr::new(session.local_ip().unwrap_or(local.ip()), local.port());
                                let config = config.clone();
                                let current_tunnel = current_tunnel.clone();
                                let session = session.clone();
                                let user = user.clone();
                                streams.spawn(async move {
                                    let Some(request) = session.read_request(send, receive).await? else {
                                        return Ok(());
                                    };
                                    shadowquic::handle_request(
                                        request, ProxyConnection::new(peer, local, None), user,
                                        route(&config), config.mux, current_tunnel,
                                    ).await
                                });
                            }
                        }
                    }
                });
            },
            Some(flow) = fallback.recv() => {
                if let Some(target) = &target {
                    let config = config.clone();
                    let target = target.clone();
                    let tunnel = live.borrow().running.tunnel.clone();
                    tasks.spawn(async move {
                        let options = config.shadowquic.as_ref().expect("ShadowQUIC listener options");
                        let _ = shadowquic::forward_fallback(flow, target, &options.proxy, tunnel).await;
                    });
                }
            },
        }
    }
    tasks.shutdown().await;
    server.close().await;
}
