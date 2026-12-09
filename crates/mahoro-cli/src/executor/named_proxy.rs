mod tls;

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "controller-ech")]
use axum_server::accept::Accept;
use mahoro_core::config::{NamedProxyConfig, NamedProxyProtocol, ShadowTls};
use mahoro_inbound::ProxyRoute;
use mahoro_inbound::http::handle_http_route;
use mahoro_inbound::mixed::handle_mixed_route;
use mahoro_inbound::shadowsocks::ShadowsocksService;
use mahoro_inbound::socks::{SocksUdpSessions, handle_socks_route};
use mahoro_inbound::trojan::{
    TrojanConnection, TrojanHttpOptions, TrojanUsers, handle_trojan_http, handle_trojan_route,
    relay_shadow_tls_v1, relay_shadow_tls_v2, relay_shadow_tls_v3,
};
use mahoro_net::auth::AuthStore;
use mahoro_net::tcp_brutal::{self, BrutalSocket};
use mahoro_tls::ca::ClientAuthMode;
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
    auth: Authentication,
}

#[derive(Clone)]
enum Authentication {
    Global,
    Local(Arc<AuthStore>),
    Trojan(Arc<TrojanUsers>),
    Shadowsocks(Arc<ShadowsocksService>, SocksUdpSessions),
}

impl Authentication {
    fn from_config(
        config: &NamedProxyConfig,
        udp_sessions: &SocksUdpSessions,
    ) -> Result<Self, String> {
        if let Some(options) = &config.shadowsocks {
            let service = ShadowsocksService::new(options)?;
            let sessions = if service.uses_shared_udp_sessions() {
                udp_sessions.clone()
            } else {
                SocksUdpSessions::default()
            };
            Ok(Self::Shadowsocks(Arc::new(service), sessions))
        } else if matches!(config.protocol, NamedProxyProtocol::Trojan { .. }) {
            if config.mux.brutal.is_some() && !tcp_brutal::AVAILABLE {
                return Err("TCP Brutal is only supported on Linux".to_owned());
            }
            let mut users =
                TrojanUsers::new(config.users.as_deref().unwrap_or_default()).with_mux(config.mux);
            if let Some(ss) = &config.trojan_ss {
                users = users.with_shadowsocks(&ss.method, &ss.password)?;
            }
            Ok(Self::Trojan(Arc::new(users)))
        } else if let Some(users) = &config.users {
            Ok(Self::Local(Arc::new(AuthStore::from_credentials(
                users.iter().cloned(),
            ))))
        } else {
            Ok(Self::Global)
        }
    }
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
                    let auth = match Authentication::from_config(&config, udp_sessions) {
                        Ok(auth) => auth,
                        Err(error) => {
                            eprintln!("Listener {} listen err: {error}", config.listener.name);
                            continue;
                        }
                    };
                    let tls = match load_tls(home, &config) {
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
                        auth,
                    })
                }
            };
            active.tasks.retain(|_, task| !task.is_finished());
            let base = &active.config.listener;
            let auth = active.auth.clone();
            let transports: &'static [ListenerTransport] = match active.config.protocol {
                NamedProxyProtocol::Socks { udp: true }
                | NamedProxyProtocol::Mixed { udp: true }
                | NamedProxyProtocol::Shadowsocks { udp: true, .. } => {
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
                        let auth = auth.clone();
                        tokio::spawn(async move {
                            let route = route(&config);
                            let tunnel = || live.borrow().running.tunnel.clone();
                            let result = match auth {
                                Authentication::Shadowsocks(service, sessions) => {
                                    service.serve_udp(socket, route, sessions, tunnel).await
                                }
                                _ => udp_sessions.serve_named(socket, route, tunnel).await,
                            };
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

fn load_tls(home: &Path, config: &NamedProxyConfig) -> Result<Option<tls::ProxyTls>, String> {
    let options = &config.tls;
    if let NamedProxyProtocol::Trojan { allow_insecure, .. } = config.protocol
        && (options.certificate.is_empty() || options.private_key.is_empty())
    {
        if ClientAuthMode::from_config(
            &options.client_auth_type,
            !options.client_auth_cert.is_empty(),
        ) != ClientAuthMode::None
        {
            return Err("client-auth requires certificate".to_owned());
        }
        if !allow_insecure && config.trojan_ss.is_none() && config.shadow_tls.is_none() {
            return Err("disallow using Trojan without any certificates/shadow-tls/res-tls/jls/reality/ss/allow-insecure config".to_owned());
        }
    }
    let tls = tls::ProxyTls::load(
        home,
        options,
        tls::HttpProtocols {
            websocket: !config.websocket_path.is_empty(),
            grpc: !config.grpc_service_name.is_empty(),
        },
    )?;
    if let Some(shadow) = &config.shadow_tls {
        if tls.is_some() {
            return Err(
                "security modes are mutually exclusive: certificate, shadow-tls".to_owned(),
            );
        }
        shadow.validate()?;
    }
    Ok(tls)
}

async fn serve(
    listener: TcpListener,
    config: Arc<NamedProxyConfig>,
    auth: Authentication,
    live: watch::Receiver<Arc<Live>>,
    tls: Option<tls::Acceptor>,
) {
    loop {
        let (mut stream, peer) = match listener.accept().await {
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
        if matches!(auth, Authentication::Global) && !current.accepts(peer.ip()) {
            continue;
        }
        let config = config.clone();
        let auth = auth.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let socket = config
                .mux
                .brutal
                .map(|_| BrutalSocket::capture(&stream).map(Arc::new));
            let connection = TrojanConnection::new(peer, local, socket.as_ref());
            match tls {
                Some(tls::Acceptor::Rustls(tls_config)) => {
                    let acceptor = tokio_rustls::TlsAcceptor::from(tls_config.get_inner());
                    if let Ok(stream) = acceptor.accept(stream).await {
                        let _ = handle_proxy(stream, connection, &config, &auth, &current).await;
                    }
                }
                #[cfg(feature = "controller-ech")]
                Some(tls::Acceptor::Ech(acceptor)) => {
                    if let Ok((stream, ())) = acceptor.accept(stream, ()).await {
                        let _ = handle_proxy(stream, connection, &config, &auth, &current).await;
                    }
                }
                None => match &config.shadow_tls {
                    Some(ShadowTls::V1(handshake)) => {
                        if relay_shadow_tls_v1(
                            &mut stream,
                            handshake,
                            current.running.tunnel.clone(),
                        )
                        .await
                        .is_ok()
                        {
                            let _ =
                                handle_proxy(stream, connection, &config, &auth, &current).await;
                        }
                    }
                    Some(ShadowTls::V2(options)) => {
                        if let Ok(Some(stream)) =
                            relay_shadow_tls_v2(stream, options, current.running.tunnel.clone())
                                .await
                        {
                            let _ =
                                handle_proxy(stream, connection, &config, &auth, &current).await;
                        }
                    }
                    Some(ShadowTls::V3(options)) => {
                        if let Ok(Some(stream)) =
                            relay_shadow_tls_v3(stream, options, current.running.tunnel.clone())
                                .await
                        {
                            let _ =
                                handle_proxy(stream, connection, &config, &auth, &current).await;
                        }
                    }
                    None => {
                        let _ = handle_proxy(stream, connection, &config, &auth, &current).await;
                    }
                },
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
    connection: TrojanConnection,
    config: &NamedProxyConfig,
    auth: &Authentication,
    current: &Live,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (peer, local) = (connection.peer, connection.local);
    let route = route(config);
    let tunnel = current.running.tunnel.clone();
    let auth = match auth {
        Authentication::Shadowsocks(service, _) => {
            return service.handle_tcp(stream, peer, local, route, tunnel).await;
        }
        Authentication::Trojan(users) => {
            if !config.grpc_service_name.is_empty() || !config.websocket_path.is_empty() {
                return handle_trojan_http(
                    stream,
                    connection,
                    route,
                    users.clone(),
                    tunnel,
                    TrojanHttpOptions {
                        websocket_path: &config.websocket_path,
                        grpc_service: &config.grpc_service_name,
                    },
                )
                .await;
            }
            return handle_trojan_route(stream, connection, route, users, tunnel).await;
        }
        Authentication::Local(users) => Some(users.as_ref()),
        Authentication::Global => {
            let ip = peer.ip().to_canonical();
            current
                .auth
                .as_ref()
                .filter(|_| !current.skip_auth.iter().any(|range| range.contains(ip)))
        }
    };
    match config.protocol {
        NamedProxyProtocol::Http => {
            handle_http_route(stream, peer, local, route, auth, tunnel).await
        }
        NamedProxyProtocol::Socks { .. } => {
            handle_socks_route(stream, peer, local, route, auth, tunnel).await
        }
        NamedProxyProtocol::Mixed { .. } => {
            handle_mixed_route(stream, peer, local, route, auth, tunnel).await
        }
        NamedProxyProtocol::Trojan { .. } | NamedProxyProtocol::Shadowsocks { .. } => {
            unreachable!()
        }
    }
}
