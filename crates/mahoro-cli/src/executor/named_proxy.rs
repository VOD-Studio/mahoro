mod tls;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "controller-ech")]
use axum_server::accept::Accept;
use mahoro_core::config::{NamedProxyConfig, NamedProxyProtocol};
use mahoro_core::tunnel::Tunnel;
use mahoro_inbound::ProxyRoute;
use mahoro_inbound::http::handle_http_route;
use mahoro_inbound::mixed::handle_mixed_route;
use mahoro_inbound::socks::{SocksUdpSessions, handle_socks_route};
use mahoro_net::auth::AuthStore;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::{BoundListener, ListenerTransport, Live, bind_endpoint, named_endpoint};

#[derive(Default)]
pub(super) struct ProxyListeners {
    entries: HashMap<String, ActiveProxyListener>,
}

struct ActiveProxyListener {
    config: Arc<NamedProxyConfig>,
    tasks: HashMap<(u16, ListenerTransport), JoinHandle<()>>,
    tls: Option<tls::ProxyTls>,
}

impl ProxyListeners {
    pub(super) async fn update(
        &mut self,
        listeners: Vec<NamedProxyConfig>,
        live: watch::Receiver<Arc<Live>>,
        home: &Path,
        udp_sessions: &SocksUdpSessions,
    ) {
        let desired: HashMap<_, _> = listeners
            .iter()
            .map(|config| (&config.listener.name, config))
            .collect();
        let retired: Vec<_> = self
            .entries
            .extract_if(|name, active| {
                desired
                    .get(name)
                    .is_none_or(|config| *config != active.config.as_ref())
            })
            .flat_map(|(_, active)| active.tasks.into_values())
            .collect();
        for task in &retired {
            task.abort();
        }
        for task in retired {
            let _ = task.await;
        }

        let options = live.borrow().running.raw.tcp_listen_options();
        for config in listeners {
            let active = match self.entries.entry(config.listener.name.clone()) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let tls = match tls::ProxyTls::load(home, &config.tls) {
                        Ok(tls) => tls,
                        Err(error) => {
                            eprintln!("Listener {} listen err: {error}", config.listener.name);
                            continue;
                        }
                    };
                    entry.insert(ActiveProxyListener {
                        config: Arc::new(config),
                        tasks: HashMap::new(),
                        tls,
                    })
                }
            };
            active.tasks.retain(|_, task| !task.is_finished());
            let base = &active.config.listener;
            let auth = active
                .config
                .users
                .as_ref()
                .map(|users| Arc::new(AuthStore::from_credentials(users.iter().cloned())));
            let transports: &'static [ListenerTransport] = match active.config.protocol {
                NamedProxyProtocol::Socks { udp: true }
                | NamedProxyProtocol::Mixed { udp: true } => {
                    &[ListenerTransport::Tcp, ListenerTransport::Udp]
                }
                _ => &[ListenerTransport::Tcp],
            };
            let bindings = base.ports.iter().cloned().flatten().flat_map(|port| {
                transports
                    .iter()
                    .copied()
                    .map(move |transport| (port, transport))
            });
            for (port, transport) in bindings {
                if active.tasks.contains_key(&(port, transport)) {
                    continue;
                }
                let address = named_endpoint(&base.listen, port);
                let listener =
                    match bind_endpoint(&address, transport, base.routing_mark, options).await {
                        Ok(listener) => listener,
                        Err(error) => {
                            eprintln!("Listener {} listen err: {error}", base.name);
                            break;
                        }
                    };
                let task = match listener {
                    BoundListener::Tcp(listener) => tokio::spawn(serve(
                        listener,
                        active.config.clone(),
                        auth.clone(),
                        live.clone(),
                        active.tls.as_ref().map(|tls| tls.acceptor.clone()),
                    )),
                    BoundListener::Udp(socket) => {
                        let config = active.config.clone();
                        let udp_sessions = udp_sessions.clone();
                        let live = live.clone();
                        tokio::spawn(async move {
                            let route = route(&config);
                            let result = udp_sessions
                                .serve_named(socket, route, || live.borrow().running.tunnel.clone())
                                .await;
                            if let Err(error) = result {
                                eprintln!("Listener {} receive err: {error}", route.name);
                            }
                        })
                    }
                };
                active.tasks.insert((port, transport), task);
            }
        }
    }
}

impl Drop for ProxyListeners {
    fn drop(&mut self) {
        for entry in self.entries.values() {
            for task in entry.tasks.values() {
                task.abort();
            }
        }
    }
}

async fn serve(
    listener: TcpListener,
    config: Arc<NamedProxyConfig>,
    users: Option<Arc<AuthStore>>,
    live: watch::Receiver<Arc<Live>>,
    tls: Option<tls::Acceptor>,
) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error) => {
                eprintln!("Listener {} accept err: {error}", config.listener.name);
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(local) = stream.local_addr() else {
            continue;
        };
        let current = live.borrow().clone();
        let ip = peer.ip().to_canonical();
        if users.is_none() && !current.accepts(ip) {
            continue;
        }
        let config = config.clone();
        let users = users.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let auth = users.as_deref().or_else(|| {
                current
                    .auth
                    .as_ref()
                    .filter(|_| !current.skip_auth.iter().any(|range| range.contains(ip)))
            });
            let route = route(&config);
            let protocol = config.protocol;
            let tunnel = current.running.tunnel.clone();
            match tls {
                Some(tls::Acceptor::Rustls(config)) => {
                    let acceptor = tokio_rustls::TlsAcceptor::from(config.get_inner());
                    if let Ok(stream) = acceptor.accept(stream).await {
                        let _ =
                            handle_proxy(stream, protocol, peer, local, route, auth, tunnel).await;
                    }
                }
                #[cfg(feature = "controller-ech")]
                Some(tls::Acceptor::Ech(acceptor)) => {
                    if let Ok((stream, ())) = acceptor.accept(stream, ()).await {
                        let _ =
                            handle_proxy(stream, protocol, peer, local, route, auth, tunnel).await;
                    }
                }
                None => {
                    let _ = handle_proxy(stream, protocol, peer, local, route, auth, tunnel).await;
                }
            }
        });
    }
}

fn route(config: &NamedProxyConfig) -> ProxyRoute<'_> {
    let base = &config.listener;
    ProxyRoute {
        name: &base.name,
        rule: &base.rule,
        proxy: &base.proxy,
    }
}

async fn handle_proxy<IO>(
    stream: IO,
    protocol: NamedProxyProtocol,
    peer: SocketAddr,
    local: SocketAddr,
    route: ProxyRoute<'_>,
    auth: Option<&AuthStore>,
    tunnel: Arc<Tunnel>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match protocol {
        NamedProxyProtocol::Http => {
            handle_http_route(stream, peer, local, route, auth, tunnel).await
        }
        NamedProxyProtocol::Socks { .. } => {
            handle_socks_route(stream, peer, local, route, auth, tunnel).await
        }
        NamedProxyProtocol::Mixed { .. } => {
            handle_mixed_route(stream, peer, local, route, auth, tunnel).await
        }
    }
}
