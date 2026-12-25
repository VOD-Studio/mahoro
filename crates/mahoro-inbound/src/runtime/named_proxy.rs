pub(super) mod forwarding;
mod hysteria2;
mod kcptun;
mod naive_quic;
mod realm;
mod shadowquic;
mod tls;
mod trusttunnel_quic;
mod tuic;

pub use tuic::GlobalTuic;

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::anytls::AnyTlsService;
use crate::http::handle_http_route;
use crate::mieru::{MieruService, ServerReplay};
use crate::mixed::{handle_mixed_route, handle_mixed_tcp_route};
use crate::naive;
use crate::shadow_tls::{relay_shadow_tls_v1, relay_shadow_tls_v2, relay_shadow_tls_v3};
use crate::shadowsocks::ShadowsocksService;
use crate::snell::SnellService;
use crate::socks::{SocksUdpSessions, handle_socks_route, handle_socks_tcp_route};
use crate::sudoku::{OwnedProxyRoute as SudokuOwnedRoute, SudokuService};
use crate::trojan::{
    TrojanHttpOptions, TrojanUsers, handle_trojan_http, handle_trojan_route_current,
};
use crate::trusttunnel;
use crate::vless::VlessService;
use crate::vmess::VmessService;
use crate::{CurrentTunnel, PrefixedStream, ProxyConnection, ProxyHttpOptions, ProxyRoute};
use axum_server::accept::Accept;
use mahoro_common::constant::LogLevel;
use mahoro_common::metadata::InboundType;
use mahoro_core::config::{
    GlobalShadowsocksConfig, GlobalVmessConfig, NamedProxyConfig, NamedProxyProtocol,
    NamedShadowQuic, RawConfig, ShadowTls,
};
use mahoro_net::auth::AuthStore;
use mahoro_net::tcp_brutal::{self, BrutalSocket};
use mahoro_tls::ca::ClientAuthMode;
use mahoro_transport::shadowquic::ServerOptions as ShadowQuicOptions;
use mahoro_transport::sing_mux::MuxStream;
use mahoro_transport::{mekya, mkcp};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};

use super::{
    BoundListener, ListenerTransport, Live, bind_endpoint, named_endpoint, share_udp_port,
};

#[derive(Default)]
pub struct ProxyListeners {
    entries: HashMap<String, ActiveProxyListener>,
    forwards: HashMap<String, forwarding::ForwardListener>,
    // Mihomo retains a closed listener's config when its replacement cannot start.
    closed_configs: HashMap<String, Arc<NamedProxyConfig>>,
    mieru_replay: ServerReplay,
}

struct ActiveProxyListener {
    config: Arc<NamedProxyConfig>,
    tasks: HashMap<(u16, ListenerTransport), ListenerTask>,
    tls: Option<tls::ProxyTls>,
    auth: Authentication,
    realm: Option<realm::Service>,
    shadowquic: Option<ShadowQuicOptions>,
    trusttunnel_quic: Option<Arc<trusttunnel_quic::Security>>,
    naive_quic: Option<Arc<naive_quic::Security>>,
}

struct ListenerTask {
    task: JoinHandle<()>,
    stop: Option<oneshot::Sender<()>>,
}

async fn stop_listeners(mut listeners: Vec<ListenerTask>) {
    for listener in &mut listeners {
        if let Some(stop) = listener.stop.take() {
            let _ = stop.send(());
        } else {
            listener.task.abort();
        }
    }
    for listener in listeners {
        let _ = listener.task.await;
    }
}

#[cfg(feature = "embed")]
#[derive(Default)]
pub(super) struct Protocols {
    named: ProxyListeners,
    shadowsocks: GlobalShadowsocks,
    vmess: GlobalVmess,
    tuic: GlobalTuic,
}

#[cfg(feature = "embed")]
impl Protocols {
    pub(super) async fn bind(
        &mut self,
        raw: &RawConfig,
        proxies: Vec<NamedProxyConfig>,
        home: &Path,
        live: Live,
        sessions: &SocksUdpSessions,
    ) -> io::Result<()> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid proxy listener configuration",
            )
        };
        if !raw.ss_config.is_empty() {
            let config = GlobalShadowsocksConfig::parse(&raw.ss_config).ok_or_else(invalid)?;
            self.shadowsocks
                .start(&config, live.clone(), sessions)
                .await
                .map_err(|error| io::Error::new(error.kind(), "Shadowsocks listener failed"))?;
        }
        if !raw.vmess_config.is_empty() {
            let config = GlobalVmessConfig::parse(&raw.vmess_config).ok_or_else(invalid)?;
            self.vmess.start(&config, live.clone()).await?;
        }
        if raw.tuic_server.enable {
            self.tuic
                .start(&raw.tuic_server, live.clone(), home)
                .await
                .map_err(|error| io::Error::new(error.kind(), "TUIC listener failed"))?;
        }
        if !proxies.is_empty() {
            self.named
                .apply(
                    super::NamedInbounds {
                        proxies,
                        tunnels: Vec::new(),
                        redirects: Vec::new(),
                    },
                    raw,
                    live,
                    home,
                    sessions,
                    None,
                )
                .await?;
        }
        Ok(())
    }

    pub(super) fn is_open(&self) -> bool {
        !self.shadowsocks.listeners.is_empty()
            || !self.vmess.listeners.is_empty()
            || self.tuic.is_open()
            || self
                .named
                .entries
                .values()
                .any(|active| active.tasks.values().any(|task| !task.task.is_finished()))
    }

    pub(super) async fn close(&mut self) {
        self.shadowsocks.listeners.shutdown().await;
        self.vmess.listeners.shutdown().await;
        self.tuic.stop_all().await;
        for (_, active) in self.named.entries.drain() {
            active.close().await;
        }
    }
}

const GLOBAL_SS_NAME: &str = "DEFAULT-SHADOWSOCKS";
const GLOBAL_VMESS_NAME: &str = "DEFAULT-VMESS";

#[derive(Default)]
pub struct GlobalShadowsocks {
    config: Option<GlobalShadowsocksConfig>,
    listeners: JoinSet<()>,
}

impl GlobalShadowsocks {
    pub fn controller_config(&self) -> String {
        self.config
            .as_ref()
            .map_or_else(String::new, GlobalShadowsocksConfig::controller_config)
    }

    pub async fn update(&mut self, value: &str, live: Live, shared_sessions: &SocksUdpSessions) {
        let desired = GlobalShadowsocksConfig::parse(value);
        if desired == self.config {
            return;
        }
        self.listeners.shutdown().await;
        self.config = None;
        let Some(config) = desired else { return };
        match self.start(&config, live, shared_sessions).await {
            Ok(()) => self.config = Some(config),
            Err(error) => daemon_error!("Start ShadowSocks server error: {error}"),
        }
    }

    async fn start(
        &mut self,
        config: &GlobalShadowsocksConfig,
        live: Live,
        shared_sessions: &SocksUdpSessions,
    ) -> io::Result<()> {
        let service = Arc::new(
            ShadowsocksService::new(&config.options)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
        );
        let sessions = shadowsocks_sessions(&service, shared_sessions);
        let options = live().access.options;
        let mut listeners = Vec::new();
        for address in config.listen.split(',') {
            for transport in [ListenerTransport::Udp, ListenerTransport::Tcp] {
                let bound = bind_endpoint(address, transport, 0, options).await?;
                if let BoundListener::Udp(socket) = &bound {
                    share_udp_port(socket);
                }
                listeners.push(bound);
            }
        }
        for listener in listeners {
            let service = service.clone();
            let live = live.clone();
            match listener {
                BoundListener::Tcp(listener) => {
                    self.listeners
                        .spawn(crate::listener::owned(serve_global_shadowsocks_tcp(
                            listener, service, live,
                        )));
                }
                BoundListener::Udp(socket) => {
                    let sessions = sessions.clone();
                    self.listeners.spawn(crate::listener::owned(async move {
                        let route = GLOBAL_SS_NAME.into();
                        let result = service
                            .serve_udp(socket, route, sessions, || live().tunnel)
                            .await;
                        if let Err(error) = result {
                            daemon_error!("Listener {GLOBAL_SS_NAME} receive err: {error}");
                        }
                    }));
                }
            }
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct GlobalVmess {
    config: Option<GlobalVmessConfig>,
    listeners: JoinSet<()>,
}

impl GlobalVmess {
    pub fn controller_config(&self) -> String {
        self.config
            .as_ref()
            .map_or_else(String::new, GlobalVmessConfig::controller_config)
    }

    pub async fn update(&mut self, value: &str, live: Live) {
        let desired = GlobalVmessConfig::parse(value);
        if desired == self.config {
            return;
        }
        self.listeners.shutdown().await;
        self.config = None;
        let Some(config) = desired else { return };
        match self.start(&config, live).await {
            Ok(()) => self.config = Some(config),
            Err(error) => daemon_error!("Start Vmess server error: {error}"),
        }
    }

    async fn start(&mut self, config: &GlobalVmessConfig, live: Live) -> io::Result<()> {
        let options = live().access.options;
        let mut listeners = Vec::new();
        for address in config.listen.split(',') {
            let endpoint = if address.is_empty() { ":0" } else { address };
            let BoundListener::Tcp(listener) =
                bind_endpoint(endpoint, ListenerTransport::Tcp, 0, options).await?
            else {
                unreachable!("TCP bind returned UDP")
            };
            listeners.push(listener);
        }
        let service = Arc::new(VmessService::with_alter_ids(
            &[config.user()],
            Default::default(),
        ));
        for listener in listeners {
            self.listeners
                .spawn(crate::listener::owned(serve_global_vmess(
                    listener,
                    service.clone(),
                    live.clone(),
                )));
        }
        Ok(())
    }
}

fn shadowsocks_sessions(
    service: &ShadowsocksService,
    shared: &SocksUdpSessions,
) -> SocksUdpSessions {
    if service.uses_shared_udp_sessions() {
        shared.clone()
    } else {
        SocksUdpSessions::default()
    }
}

#[derive(Clone)]
enum Authentication {
    Global,
    Local(Arc<AuthStore>),
    Trojan {
        users: Arc<TrojanUsers>,
        current_tunnel: CurrentTunnel,
    },
    AnyTls {
        service: Arc<AnyTlsService>,
        current_tunnel: CurrentTunnel,
    },
    Vless {
        service: Arc<VlessService>,
        current_tunnel: CurrentTunnel,
    },
    Vmess {
        service: Arc<VmessService>,
        current_tunnel: CurrentTunnel,
    },
    Shadowsocks(Arc<ShadowsocksService>, SocksUdpSessions),
    Snell(Arc<SnellService>),
    Mieru(Arc<MieruService>),
    Sudoku(Arc<SudokuService>),
    TrustTunnel(Arc<AuthStore>),
    Naive(Arc<AuthStore>),
}

impl Authentication {
    fn from_config(
        config: &NamedProxyConfig,
        udp_sessions: &SocksUdpSessions,
        mieru_replay: &ServerReplay,
        live: &Live,
    ) -> Result<Self, String> {
        if config.mux.brutal.is_some() && !tcp_brutal::AVAILABLE {
            return Err("TCP Brutal is only supported on Linux".to_owned());
        }
        let current_tunnel = || -> CurrentTunnel {
            let live = live.clone();
            Arc::new(move || live().tunnel)
        };
        if let Some(options) = &config.shadowsocks {
            let service = ShadowsocksService::new(options)?
                .with_mux(config.mux)
                .with_current_tunnel(current_tunnel());
            let sessions = shadowsocks_sessions(&service, udp_sessions);
            Ok(Self::Shadowsocks(Arc::new(service), sessions))
        } else if let Some(options) = &config.snell {
            Ok(Self::Snell(Arc::new(SnellService::new(options)?)))
        } else if let Some(options) = &config.mieru {
            let service = MieruService::new(
                options,
                &config.listener,
                mieru_replay.clone(),
                udp_sessions.clone(),
            )
            .map_err(|error| error.to_string())?;
            Ok(Self::Mieru(Arc::new(service)))
        } else if let Some(options) = &config.sudoku {
            Ok(Self::Sudoku(Arc::new(SudokuService::new(
                options,
                config.mux,
                current_tunnel(),
            )?)))
        } else if config.protocol == NamedProxyProtocol::TrustTunnel {
            Ok(Self::TrustTunnel(Arc::new(AuthStore::from_credentials(
                config.users.iter().flatten().cloned(),
            ))))
        } else if config.protocol == NamedProxyProtocol::Naive {
            let users = config.users.as_deref().unwrap_or_default();
            if users.is_empty() {
                return Err("naive: at least one user is required".to_owned());
            }
            for (username, _) in users {
                if username.is_empty() || username.contains(':') {
                    return Err(
                        "naive: username must be nonempty and cannot contain a colon".to_owned(),
                    );
                }
            }
            Ok(Self::Naive(Arc::new(AuthStore::from_credentials(
                users.iter().cloned(),
            ))))
        } else if matches!(config.protocol, NamedProxyProtocol::AnyTls { .. }) {
            Ok(Self::AnyTls {
                service: Arc::new(AnyTlsService::new(
                    config.users.as_deref().unwrap_or_default(),
                    &config.padding_scheme,
                )?),
                current_tunnel: current_tunnel(),
            })
        } else if matches!(config.protocol, NamedProxyProtocol::Vless { .. }) {
            let service =
                VlessService::new(&config.vless_users, &config.vless_decryption, config.mux)?
                    .with_xhttp(config.xhttp.as_ref())?;
            Ok(Self::Vless {
                service: Arc::new(service),
                current_tunnel: current_tunnel(),
            })
        } else if matches!(config.protocol, NamedProxyProtocol::Vmess) {
            Ok(Self::Vmess {
                service: Arc::new(VmessService::with_alter_ids(
                    &config.vmess_users,
                    config.mux,
                )),
                current_tunnel: current_tunnel(),
            })
        } else if matches!(config.protocol, NamedProxyProtocol::Trojan { .. }) {
            let mut users =
                TrojanUsers::new(config.users.as_deref().unwrap_or_default()).with_mux(config.mux);
            if let Some(ss) = &config.trojan_ss {
                users = users.with_shadowsocks(&ss.method, &ss.password)?;
            }
            Ok(Self::Trojan {
                users: Arc::new(users),
                current_tunnel: current_tunnel(),
            })
        } else if let Some(users) = &config.users {
            Ok(Self::Local(Arc::new(AuthStore::from_credentials(
                users.iter().cloned(),
            ))))
        } else {
            Ok(Self::Global)
        }
    }
}

impl ActiveProxyListener {
    async fn close(mut self) {
        #[cfg(windows)]
        if let Ok(ip) = self.config.listener.listen.parse() {
            for (&(port, transport), task) in &self.tasks {
                if transport == ListenerTransport::Tcp && !task.task.is_finished() {
                    super::rebind::released(SocketAddr::new(ip, port));
                }
            }
        }
        // TrustTunnel and Naive close HTTP/3 after the TCP service has drained.
        if self
            .config
            .trusttunnel
            .as_ref()
            .is_some_and(|options| options.transports() == (true, true))
            || self
                .config
                .naive
                .as_ref()
                .is_some_and(|options| options.transports() == (true, true))
        {
            let tcp = self
                .tasks
                .extract_if(|(_, transport), _| *transport == ListenerTransport::Tcp)
                .map(|(_, task)| task)
                .collect();
            stop_listeners(tcp).await;
        }
        stop_listeners(self.tasks.into_values().collect()).await;
    }
}

impl ProxyListeners {
    async fn close_proxy(&mut self, name: &str) {
        if let Some(previous) = self.entries.remove(name) {
            // Keep the old configuration until the replacement has started.
            self.closed_configs
                .insert(name.to_owned(), previous.config.clone());
            previous.close().await;
        }
    }

    pub async fn update(
        &mut self,
        listeners: super::NamedInbounds,
        settings: &RawConfig,
        live: Live,
        home: &Path,
        udp_sessions: &SocksUdpSessions,
        logs: super::Logs<'_>,
    ) {
        self.apply(listeners, settings, live, home, udp_sessions, Some(logs))
            .await
            .expect("daemon listener errors are reported individually");
    }

    async fn apply(
        &mut self,
        listeners: super::NamedInbounds,
        settings: &RawConfig,
        live: Live,
        home: &Path,
        udp_sessions: &SocksUdpSessions,
        logs: Option<super::Logs<'_>>,
    ) -> io::Result<()> {
        let report = |name: &str, error: &dyn std::fmt::Display| -> io::Result<()> {
            if logs.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid listener configuration",
                ));
            }
            daemon_error!("Listener {name} listen err: {error}");
            Ok(())
        };
        let mut desired = HashSet::with_capacity(
            listeners.proxies.len() + listeners.tunnels.len() + listeners.redirects.len(),
        );
        let options = settings.tcp_listen_options();
        'listeners: for config in listeners.proxies {
            let name = &config.listener.name;
            desired.insert(name.clone());
            if self
                .closed_configs
                .get(name)
                .is_some_and(|old| old.as_ref() == &config)
            {
                continue;
            }
            let replacing = self
                .entries
                .get(name)
                .is_some_and(|old| old.config.as_ref() != &config);
            if replacing {
                self.close_proxy(name).await;
            }
            if let Some(forward) = self.forwards.get_mut(name) {
                forward.close().await;
            }
            let active = match self.entries.entry(name.clone()) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let shadowquic = match config
                        .shadowquic
                        .as_ref()
                        .map(NamedShadowQuic::server_options)
                        .transpose()
                    {
                        Ok(server) => server,
                        Err(error) => {
                            let Some(logs) = logs else {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "invalid ShadowQUIC configuration",
                                ));
                            };
                            let message = format!("Listener {name} listen err: {error}");
                            if let Err(error) = logs.sender.try_send((LogLevel::Error, message))
                                && settings.log_level != LogLevel::Silent
                            {
                                (logs.fallback)("error", &error.into_inner().1);
                            }
                            continue;
                        }
                    };
                    let auth = match Authentication::from_config(
                        &config,
                        udp_sessions,
                        &self.mieru_replay,
                        &live,
                    ) {
                        Ok(auth) => auth,
                        Err(error) => {
                            report(&config.listener.name, &error)?;
                            continue;
                        }
                    };
                    let tls = match load_tls(home, &config) {
                        Ok(tls) => tls,
                        Err(error) => {
                            report(&config.listener.name, &error)?;
                            continue;
                        }
                    };
                    let trusttunnel_quic = match config
                        .trusttunnel
                        .as_ref()
                        .filter(|options| options.transports().1)
                        .map(|_| trusttunnel_quic::Security::load(home, &config.tls))
                        .transpose()
                    {
                        Ok(security) => security,
                        Err(error) => {
                            report(&config.listener.name, &error)?;
                            continue;
                        }
                    };
                    let naive_quic = match config
                        .naive
                        .as_ref()
                        .filter(|options| options.transports().1)
                        .map(|_| naive_quic::Security::load(home, &config.tls))
                        .transpose()
                    {
                        Ok(security) => security,
                        Err(error) => {
                            report(&config.listener.name, &error)?;
                            continue;
                        }
                    };
                    let realm = match config.realm.clone().map(realm::Service::new).transpose() {
                        Ok(realm) => realm,
                        Err(error) => {
                            report(&config.listener.name, &error)?;
                            continue;
                        }
                    };
                    entry.insert(ActiveProxyListener {
                        config: Arc::new(config),
                        tasks: HashMap::new(),
                        tls,
                        auth,
                        realm,
                        shadowquic,
                        trusttunnel_quic,
                        naive_quic,
                    })
                }
            };
            active
                .tasks
                .retain(|_, listener| !listener.task.is_finished());
            let base = &active.config.listener;
            let auth = active.auth.clone();
            let kcp = active
                .config
                .shadowsocks
                .as_ref()
                .and_then(|options| options.kcptun.as_ref());
            let transports: &'static [ListenerTransport] = match active.config.protocol {
                NamedProxyProtocol::Shadowsocks { .. } if kcp.is_some() => {
                    &[ListenerTransport::Udp]
                }
                NamedProxyProtocol::Socks { udp: true }
                | NamedProxyProtocol::Mixed { udp: true }
                | NamedProxyProtocol::Shadowsocks { udp: true } => {
                    &[ListenerTransport::Tcp, ListenerTransport::Udp]
                }
                NamedProxyProtocol::Vmess if active.config.mkcp.is_some() => {
                    &[ListenerTransport::Udp]
                }
                NamedProxyProtocol::Mieru
                    if active
                        .config
                        .mieru
                        .as_ref()
                        .is_some_and(|options| options.packet_transport()) =>
                {
                    &[ListenerTransport::Udp]
                }
                NamedProxyProtocol::ShadowQuic
                | NamedProxyProtocol::Hysteria2
                | NamedProxyProtocol::Tuic => &[ListenerTransport::Udp],
                NamedProxyProtocol::Sudoku => match active
                    .config
                    .sudoku
                    .as_ref()
                    .expect("Sudoku options")
                    .transports()
                {
                    (true, true) => &[ListenerTransport::Tcp, ListenerTransport::Udp],
                    (true, false) => &[ListenerTransport::Tcp],
                    (false, true) => &[ListenerTransport::Udp],
                    (false, false) => &[],
                },
                NamedProxyProtocol::TrustTunnel => match active
                    .config
                    .trusttunnel
                    .as_ref()
                    .expect("TrustTunnel options")
                    .transports()
                {
                    (true, true) => &[ListenerTransport::Tcp, ListenerTransport::Udp],
                    (true, false) => &[ListenerTransport::Tcp],
                    (false, true) => &[ListenerTransport::Udp],
                    (false, false) => &[],
                },
                NamedProxyProtocol::Naive => match active
                    .config
                    .naive
                    .as_ref()
                    .expect("Naive options")
                    .transports()
                {
                    (true, true) => &[ListenerTransport::Tcp, ListenerTransport::Udp],
                    (true, false) => &[ListenerTransport::Tcp],
                    (false, true) => &[ListenerTransport::Udp],
                    (false, false) => &[],
                },
                _ => &[ListenerTransport::Tcp],
            };
            let bindings = base.ports.iter().cloned().flatten().flat_map(|port| {
                transports
                    .iter()
                    .copied()
                    .map(move |transport| (port, transport))
            });
            let mut bound = HashMap::new();
            for (port, transport) in bindings {
                if active.tasks.contains_key(&(port, transport))
                    || bound.contains_key(&(port, transport))
                {
                    continue;
                }
                let address = named_endpoint(&base.listen, port);
                let result =
                    bind_endpoint(&address, transport, base.routing_mark as i32, options).await;
                let listener = match result {
                    Ok(listener) => listener,
                    Err(error) => {
                        if logs.is_none() {
                            return Err(error);
                        }
                        daemon_error!("Listener {} listen err: {error}", base.name);
                        if active.config.mieru.is_some() {
                            let name = base.name.clone();
                            if let Some(active) = self.entries.remove(&name) {
                                active.close().await;
                            }
                            continue 'listeners;
                        }
                        if matches!(auth, Authentication::Snell(_))
                            || active.config.mkcp.is_some()
                            || active.config.mekya.is_some()
                            || active.config.shadowquic.is_some()
                            || active.config.hysteria2.is_some()
                            || active.config.tuic.is_some()
                            || active.config.trusttunnel.is_some()
                            || active.config.naive.is_some()
                            || active.realm.is_some()
                        {
                            bound.clear();
                        }
                        break;
                    }
                };
                if let BoundListener::Udp(socket) = &listener
                    && matches!(
                        active.config.protocol,
                        NamedProxyProtocol::Shadowsocks { .. }
                            | NamedProxyProtocol::Sudoku
                            | NamedProxyProtocol::TrustTunnel
                            | NamedProxyProtocol::Naive
                            | NamedProxyProtocol::Hysteria2
                            | NamedProxyProtocol::Tuic
                            | NamedProxyProtocol::ShadowQuic
                    )
                {
                    share_udp_port(socket);
                }
                bound.insert((port, transport), listener);
            }
            for ((port, transport), listener) in bound {
                let mut stop = None;
                let task = match (listener, &active.config.mkcp, &active.config.mekya) {
                    (BoundListener::Tcp(listener), _, Some(options)) => {
                        let server = listener
                            .local_addr()
                            .and_then(|addr| mekya::Server::new(addr, options.clone()));
                        let server = match server {
                            Ok(server) => server,
                            Err(error) => {
                                report(&base.name, &error)?;
                                continue;
                            }
                        };
                        let (close, closing) = oneshot::channel();
                        stop = Some(close);
                        crate::listener::start_service(serve_mekya(
                            listener,
                            server,
                            active.config.clone(),
                            auth.clone(),
                            live.clone(),
                            active.tls.as_ref().map(|tls| tls.acceptor.clone()),
                            closing,
                        ))
                    }
                    (BoundListener::Tcp(listener), _, None) if active.realm.is_some() => {
                        let (close, closing) = oneshot::channel();
                        stop = Some(close);
                        crate::listener::start_service(realm::serve(
                            listener,
                            live.clone(),
                            active.realm.as_ref().expect("Realm service").server.clone(),
                            base.name.clone(),
                            active.tls.as_ref().map(|tls| tls.acceptor.clone()),
                            closing,
                        ))
                    }
                    (BoundListener::Tcp(listener), _, None) => {
                        let managed = active.config.tlsmirror.is_some()
                            || active.config.mieru.is_some()
                            || active.config.trusttunnel.is_some()
                            || active.config.naive.is_some()
                            || active.config.sudoku.as_ref().is_some_and(|s| s.is_v2());
                        let closing = managed.then(|| {
                            let (close, closing) = oneshot::channel();
                            stop = Some(close);
                            closing
                        });
                        crate::listener::start_service(serve(
                            listener,
                            super::KeepAlive::new(settings),
                            active.config.clone(),
                            auth.clone(),
                            live.clone(),
                            active.tls.as_ref().map(|tls| tls.acceptor.clone()),
                            closing,
                        ))
                    }
                    (BoundListener::Udp(socket), Some(options), _) => {
                        let listener = match mkcp::Listener::bind(socket, options.clone()) {
                            Ok(listener) => listener,
                            Err(error) => {
                                report(&base.name, &error)?;
                                continue;
                            }
                        };
                        let (close, closing) = oneshot::channel();
                        stop = Some(close);
                        crate::listener::start_service(serve_mkcp(
                            listener,
                            active.config.clone(),
                            auth.clone(),
                            live.clone(),
                            active.tls.as_ref().map(|tls| tls.acceptor.clone()),
                            closing,
                        ))
                    }
                    (BoundListener::Udp(socket), None, _)
                        if let Authentication::Sudoku(service) = &auth =>
                    {
                        let (close, closing) = oneshot::channel();
                        stop = Some(close);
                        let service = service.clone();
                        let live = live.clone();
                        let name = base.name.clone();
                        let owned = SudokuOwnedRoute {
                            name: base.name.clone(),
                            proxy: base.proxy.clone(),
                            rule: base.rule.clone(),
                        };
                        crate::listener::start_service(async move {
                            let tunnel: CurrentTunnel = Arc::new(move || live().tunnel);
                            if let Err(error) =
                                service.serve_udp(socket, owned, tunnel, closing).await
                            {
                                daemon_error!("Listener {name} receive err: {error}");
                            }
                        })
                    }
                    (BoundListener::Udp(socket), None, _)
                        if let Authentication::Mieru(service) = &auth =>
                    {
                        let (close, closing) = oneshot::channel();
                        stop = Some(close);
                        let service = service.clone();
                        let live = live.clone();
                        let name = base.name.clone();
                        crate::listener::start_service(async move {
                            let tunnel = move || live().tunnel;
                            if let Err(error) = service.serve_udp(socket, tunnel, closing).await {
                                daemon_error!("Listener {name} receive err: {error}");
                            }
                        })
                    }
                    (BoundListener::Udp(socket), None, _) if active.shadowquic.is_some() => {
                        let server = active.shadowquic.as_ref().expect("ShadowQUIC options");
                        match shadowquic::spawn(socket, server, active.config.clone(), live.clone())
                        {
                            Ok((task, close)) => {
                                stop = Some(close);
                                task
                            }
                            Err(error) => {
                                report(&base.name, &error)?;
                                continue;
                            }
                        }
                    }
                    (BoundListener::Udp(socket), None, _) if active.config.hysteria2.is_some() => {
                        match hysteria2::spawn(
                            socket,
                            active.config.clone(),
                            live.clone(),
                            home,
                            &settings.tls.custom_certificates,
                        ) {
                            Ok((task, close)) => {
                                stop = Some(close);
                                task
                            }
                            Err(error) => {
                                report(&base.name, &error)?;
                                continue;
                            }
                        }
                    }
                    (BoundListener::Udp(socket), None, _) if active.config.tuic.is_some() => {
                        match tuic::spawn(socket, active.config.clone(), live.clone(), home) {
                            Ok((task, close)) => {
                                stop = Some(close);
                                task
                            }
                            Err(error) => {
                                report(&base.name, &error)?;
                                continue;
                            }
                        }
                    }
                    (BoundListener::Udp(socket), None, _)
                        if let (Some(security), Authentication::TrustTunnel(users)) =
                            (&active.trusttunnel_quic, &auth) =>
                    {
                        match trusttunnel_quic::spawn(
                            socket,
                            active.config.clone(),
                            users.clone(),
                            live.clone(),
                            security.clone(),
                        ) {
                            Ok((task, close)) => {
                                stop = Some(close);
                                task
                            }
                            Err(error) => {
                                report(&base.name, &error)?;
                                continue;
                            }
                        }
                    }
                    (BoundListener::Udp(socket), None, _)
                        if let (Some(security), Authentication::Naive(users)) =
                            (&active.naive_quic, &auth) =>
                    {
                        match naive_quic::spawn(
                            socket,
                            active.config.clone(),
                            users.clone(),
                            live.clone(),
                            security.clone(),
                        ) {
                            Ok((task, close)) => {
                                stop = Some(close);
                                task
                            }
                            Err(error) => {
                                report(&base.name, &error)?;
                                continue;
                            }
                        }
                    }
                    (BoundListener::Udp(socket), None, _)
                        if let (Some(kcp), Authentication::Shadowsocks(service, _)) =
                            (kcp, &auth) =>
                    {
                        let result = kcp.server_options().and_then(|options| {
                            kcptun::spawn(
                                socket,
                                options,
                                service.clone(),
                                active.config.clone(),
                                live.clone(),
                            )
                            .map_err(|error| error.to_string())
                        });
                        match result {
                            Ok((task, close)) => {
                                stop = Some(close);
                                task
                            }
                            Err(error) => {
                                report(&base.name, &error)?;
                                continue;
                            }
                        }
                    }
                    (BoundListener::Udp(socket), None, _) => {
                        let config = active.config.clone();
                        let udp_sessions = udp_sessions.clone();
                        let live = live.clone();
                        let auth = auth.clone();
                        crate::listener::start_service(async move {
                            let route = route(&config);
                            let tunnel = || live().tunnel;
                            let result = match auth {
                                Authentication::Shadowsocks(service, sessions) => {
                                    service.serve_udp(socket, route, sessions, tunnel).await
                                }
                                Authentication::Global if crate::listener::managed() => {
                                    udp_sessions
                                        .serve_routed(
                                            socket,
                                            |peer| {
                                                let current = live();
                                                current.access.accepts(peer.ip()).then(|| {
                                                    (route.name.to_owned(), current.tunnel)
                                                })
                                            },
                                            route.rule,
                                            route.proxy,
                                        )
                                        .await
                                }
                                _ => udp_sessions.serve_named(socket, route, tunnel).await,
                            };
                            if let Err(error) = result {
                                daemon_error!("Listener {} receive err: {error}", route.name);
                            }
                        })
                    }
                };
                active
                    .tasks
                    .insert((port, transport), ListenerTask { task, stop });
            }
            if active.tasks.is_empty() && logs.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "listener has no active transport",
                ));
            }
            if active.tasks.is_empty() && !transports.is_empty() {
                let name = base.name.clone();
                self.entries.remove(&name);
            } else {
                self.closed_configs.remove(&base.name);
                self.forwards.remove(&base.name);
            }
        }

        let forwards = listeners
            .tunnels
            .into_iter()
            .map(forwarding::Config::Tunnel)
            .chain(
                listeners
                    .redirects
                    .into_iter()
                    .map(forwarding::Config::Transparent),
            );
        for config in forwards {
            let name = config.name();
            desired.insert(name.to_owned());
            self.close_proxy(name).await;
            if let Some(previous) = self.forwards.get_mut(name) {
                if previous.config == config {
                    previous.start(options, live.clone(), udp_sessions).await;
                    continue;
                }
                previous.close().await;
            }
            let mut next = forwarding::ForwardListener::new(config);
            if next.start(options, live.clone(), udp_sessions).await {
                let name = next.config.name();
                self.closed_configs.remove(name);
                self.forwards.insert(name.to_owned(), next);
            }
        }

        // An omitted listener still owns its ports while new names start.
        // Renaming onto the same address can therefore require a second reload.
        self.closed_configs.retain(|name, _| desired.contains(name));
        for (_, previous) in self.entries.extract_if(|name, _| !desired.contains(name)) {
            previous.close().await;
        }
        for (_, mut previous) in self.forwards.extract_if(|name, _| !desired.contains(name)) {
            previous.close().await;
        }
        Ok(())
    }
}

impl Drop for ProxyListeners {
    fn drop(&mut self) {
        for entry in self.entries.values() {
            for task in entry.tasks.values() {
                task.task.abort();
            }
        }
    }
}

fn load_tls(home: &Path, config: &NamedProxyConfig) -> Result<Option<tls::ProxyTls>, String> {
    if config.hysteria2.is_some() || config.tuic.is_some() {
        return Ok(None);
    }
    if config.mekya.is_some() {
        if config.mkcp.is_some() {
            return Err("mkcp-config is unavailable in mekya".to_owned());
        }
        if !config.websocket_path.is_empty() || !config.grpc_service_name.is_empty() {
            return Err("ws and grpc are unavailable in mekya".to_owned());
        }
    }
    let options = &config.tls;
    let missing_cert = options.certificate.is_empty() || options.private_key.is_empty();
    if let Some(trusttunnel) = &config.trusttunnel {
        if missing_cert {
            return Err("disallow using TrustTunnel without certificates config".to_owned());
        }
        if !trusttunnel.transports().0 {
            return Ok(None);
        }
    }
    if let Some(naive) = &config.naive {
        let (listen_tcp, listen_udp) = naive.validate_transports()?;
        let has_cert = tls::validate_naive_tls(home, options, listen_udp)?;
        if !listen_tcp || !has_cert {
            return Ok(None);
        }
    }
    let client_auth_mode = ClientAuthMode::from_config(
        &options.client_auth_type,
        !options.client_auth_cert.is_empty(),
    );
    if matches!(
        config.protocol,
        NamedProxyProtocol::Http
            | NamedProxyProtocol::Socks { .. }
            | NamedProxyProtocol::Mixed { .. }
    ) && let Some(reality) = &config.reality
    {
        if !missing_cert {
            return Err("certificate is unavailable in reality".to_owned());
        }
        if client_auth_mode != ClientAuthMode::None {
            return Err("client-auth is unavailable in reality".to_owned());
        }
        return tls::ProxyTls::reality(reality).map(Some);
    }
    if missing_cert
        && matches!(
            config.protocol,
            NamedProxyProtocol::Trojan { .. }
                | NamedProxyProtocol::AnyTls { .. }
                | NamedProxyProtocol::Vless { .. }
                | NamedProxyProtocol::Vmess
        )
        && client_auth_mode != ClientAuthMode::None
    {
        return Err("client-auth requires certificate".to_owned());
    }
    if let NamedProxyProtocol::Trojan { allow_insecure } = config.protocol
        && missing_cert
        && !allow_insecure
        && config.trojan_ss.is_none()
        && config.shadow_tls.is_none()
        && config.restls.is_none()
        && config.jls.is_none()
        && config.reality.is_none()
    {
        return Err("disallow using Trojan without any certificates/shadow-tls/res-tls/jls/reality/ss/allow-insecure config".to_owned());
    }
    if let NamedProxyProtocol::Vless { allow_insecure } = config.protocol
        && missing_cert
        && !allow_insecure
        && !config.has_vless_decryption()
        && config.shadow_tls.is_none()
        && config.restls.is_none()
        && config.jls.is_none()
        && config.reality.is_none()
    {
        return Err("disallow using Vless without any certificates/shadow-tls/res-tls/jls/reality/decryption/allow-insecure config".to_owned());
    }
    if let NamedProxyProtocol::AnyTls { allow_insecure } = config.protocol
        && missing_cert
        && !allow_insecure
        && config.shadow_tls.is_none()
        && config.restls.is_none()
        && config.jls.is_none()
    {
        return Err("disallow using AnyTLS without certificates/shadow-tls/res-tls/jls/allow-insecure config".to_owned());
    }
    let tls = tls::ProxyTls::load(
        home,
        options,
        tls::HttpProtocols {
            websocket: !config.websocket_path.is_empty(),
            grpc: !config.grpc_service_name.is_empty(),
            mekya: config.mekya.is_some(),
            xhttp: config.xhttp.is_some(),
            naive: config.naive.is_some(),
        },
    )?;
    let security_modes = [
        tls.as_ref().map(|_| "certificate"),
        config.reality.as_ref().map(|_| "reality"),
        config.tlsmirror.as_ref().map(|_| "tlsmirror"),
        config.shadow_tls.as_ref().map(|_| "shadow-tls"),
        config.restls.as_ref().map(|_| "res-tls"),
        config.jls.as_ref().map(|_| "jls"),
    ];
    let configured: Vec<_> = security_modes.into_iter().flatten().collect();
    if configured.len() > 1 {
        return Err(format!(
            "security modes are mutually exclusive: {}",
            configured.join(", ")
        ));
    }
    if config.mkcp.is_some() {
        let tcp_only = config
            .shadow_tls
            .as_ref()
            .map(|_| "ShadowTLS")
            .or(config.restls.as_ref().map(|_| "Restls"))
            .or(config.jls.as_ref().map(|_| "JLS"));
        if let Some(name) = tcp_only {
            return Err(format!("{name} only supports TCP transports"));
        }
    }
    if let Some(reality) = &config.reality {
        return tls::ProxyTls::reality(reality).map(Some);
    }
    if let Some(restls) = &config.restls {
        return Ok(Some(tls::ProxyTls::restls(restls)));
    }
    if let Some(mirror) = &config.tlsmirror {
        return Ok(Some(tls::ProxyTls::tlsmirror(mirror)));
    }
    if let Some(jls) = &config.jls {
        return tls::ProxyTls::jls(jls).map(Some);
    }
    if let Some(shadow) = &config.shadow_tls {
        shadow.validate()?;
    }
    Ok(tls)
}

async fn next_connection(
    listener: &TcpListener,
    name: &str,
) -> (TcpStream, SocketAddr, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                if let Ok(local) = stream.local_addr() {
                    return (stream, peer, local);
                }
            }
            Err(error) => {
                daemon_error!("Listener {name} accept err: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn serve_global_shadowsocks_tcp(
    listener: TcpListener,
    service: Arc<ShadowsocksService>,
    live: Live,
) {
    loop {
        let (stream, peer, local) = next_connection(&listener, GLOBAL_SS_NAME).await;
        let service = service.clone();
        let tunnel = live().tunnel;
        crate::listener::accept(&tunnel.clone(), InboundType::Shadowsocks, async move {
            let connection = ProxyConnection::new(peer, local, None);
            let _ = service
                .handle_tcp(stream, connection, GLOBAL_SS_NAME.into(), tunnel, "")
                .await;
        });
    }
}

async fn serve_global_vmess(listener: TcpListener, service: Arc<VmessService>, live: Live) {
    loop {
        let (stream, peer, local) = next_connection(&listener, GLOBAL_VMESS_NAME).await;
        let service = service.clone();
        let tunnel = live().tunnel;
        crate::listener::accept(&tunnel.clone(), InboundType::Vmess, async move {
            let connection = ProxyConnection::new(peer, local, None);
            let _ = service
                .handle_tcp(stream, connection, GLOBAL_VMESS_NAME.into(), tunnel)
                .await;
        });
    }
}

async fn serve(
    listener: TcpListener,
    listener_config: super::KeepAlive,
    config: Arc<NamedProxyConfig>,
    auth: Authentication,
    live: Live,
    tls: Option<tls::Acceptor>,
    mut stop: Option<oneshot::Receiver<()>>,
) {
    let (listener_lifetime, listener_shutdown) =
        (matches!(
            &tls,
            Some(tls::Acceptor::Jls(_) | tls::Acceptor::Restls(_) | tls::Acceptor::Reality(_))
        ) || matches!(&config.shadow_tls, Some(ShadowTls::V3(_)))
            || matches!(
                &auth,
                Authentication::TrustTunnel(_) | Authentication::Naive(_)
            ))
        .then(|| watch::channel(()))
        .unzip();
    let managed = stop.is_some();
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = async {
                if let Some(stop) = &mut stop {
                    let _ = stop.await;
                }
            }, if managed => break,
            (stream, peer, local) = next_connection(&listener, &config.listener.name) => {
                let current = live();
                if matches!(auth, Authentication::Global) && !current.access.accepts(peer.ip()) {
                    continue;
                }
                if matches!(config.protocol, NamedProxyProtocol::Socks { .. } | NamedProxyProtocol::Mixed { .. } | NamedProxyProtocol::Mieru) {
                    listener_config.configure(&stream);
                }
                if let Authentication::Sudoku(service) = &auth {
                    let (config, service, live) = (config.clone(), service.clone(), live.clone());
                    crate::listener::accept(&current.tunnel, InboundType::Sudoku, async move {
                        let socket = config
                            .mux
                            .brutal
                            .map(|_| BrutalSocket::capture(&stream).map(Arc::new));
                        let connection = ProxyConnection::new(peer, local, socket.as_ref());
                        let current_tunnel = move || live().tunnel;
                        let _ = service
                            .handle_tcp(stream, connection, route(&config), current_tunnel)
                            .await;
                    });
                    continue;
                }
                let (config, auth, tls) = (config.clone(), auth.clone(), tls.clone());
                let live = live.clone();
                let listener_shutdown = listener_shutdown.clone();
                let admission = current.tunnel.clone();
                let connection = async move {
                    let socket = config
                        .mux
                        .brutal
                        .map(|_| BrutalSocket::capture(&stream).map(Arc::new));
                    let connection = ProxyConnection::new(peer, local, socket.as_ref());
                    match auth {
                        Authentication::Mieru(service) => {
                            let current_tunnel = move || live().tunnel;
                            let _ = service.serve(stream, connection, current_tunnel).await;
                        }
                        Authentication::TrustTunnel(users) => {
                            let closing = listener_shutdown.expect("TrustTunnel shutdown");
                            serve_trusttunnel(stream, connection, &config, users, live, tls, closing).await;
                        }
                        Authentication::Naive(users) => {
                            let closing = listener_shutdown.expect("Naive shutdown");
                            serve_naive(stream, connection, &config, users, live, tls, closing).await;
                        }
                        _ if tls.is_none()
                            && config.shadow_tls.is_none()
                            && matches!(
                                config.protocol,
                                NamedProxyProtocol::Http
                                    | NamedProxyProtocol::Socks { .. }
                                    | NamedProxyProtocol::Mixed { .. }
                            ) =>
                        {
                            let _ = handle_plain_tcp_proxy(
                                stream, connection, &config, &auth, &current,
                            )
                            .await;
                        }
                        _ => serve_connection(
                            Box::new(stream),
                            connection,
                            &config,
                            &auth,
                            &current,
                            tls,
                            None,
                            listener_shutdown,
                        )
                        .await,
                    }
                };
                if managed && !crate::listener::managed() {
                    connections.spawn(connection);
                } else {
                    crate::listener::accept(&admission, InboundType::Http, connection);
                }
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    if matches!(
        auth,
        Authentication::TrustTunnel(_) | Authentication::Naive(_)
    ) {
        drop(listener);
        drop(listener_lifetime);
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            while connections.join_next().await.is_some() {}
        })
        .await;
    }
    connections.shutdown().await;
}

async fn serve_trusttunnel(
    stream: TcpStream,
    connection: ProxyConnection,
    config: &NamedProxyConfig,
    users: Arc<AuthStore>,
    live: Live,
    tls: Option<tls::Acceptor>,
    mut closing: watch::Receiver<()>,
) {
    use mahoro_transport::trusttunnel::server::serve_until;

    let handler = trusttunnel::handler(
        users,
        move || connection.clone(),
        route(config),
        move || live().tunnel,
    );
    let shutdown = async move {
        let _ = closing.changed().await;
    };
    match tls {
        Some(tls::Acceptor::Rustls(tls_config)) => {
            let acceptor = tokio_rustls::TlsAcceptor::from(tls_config.get_inner());
            if let Ok(stream) = acceptor.accept(stream).await {
                let _ = serve_until(stream, handler, shutdown).await;
            }
        }
        Some(tls::Acceptor::Ech(acceptor)) => {
            if let Ok((stream, ())) = acceptor.accept(stream, ()).await {
                let _ = serve_until(stream, handler, shutdown).await;
            }
        }
        _ => unreachable!("the TrustTunnel listener requires TLS certificates"),
    }
}

async fn serve_naive(
    stream: TcpStream,
    connection: ProxyConnection,
    config: &NamedProxyConfig,
    users: Arc<AuthStore>,
    live: Live,
    tls: Option<tls::Acceptor>,
    mut closing: watch::Receiver<()>,
) {
    use mahoro_transport::naive::server::serve_until;

    let handler = naive::handler(
        users,
        move || connection.clone(),
        route(config),
        move || live().tunnel,
    );
    let shutdown = async move {
        let _ = closing.changed().await;
    };
    match tls {
        None => {
            let _ = serve_until(stream, handler, shutdown).await;
        }
        Some(tls::Acceptor::Rustls(tls_config)) => {
            let acceptor = tokio_rustls::TlsAcceptor::from(tls_config.get_inner());
            if let Ok(stream) = acceptor.accept(stream).await {
                let _ = serve_until(stream, handler, shutdown).await;
            }
        }
        Some(tls::Acceptor::Ech(acceptor)) => {
            if let Ok((stream, ())) = acceptor.accept(stream, ()).await {
                let _ = serve_until(stream, handler, shutdown).await;
            }
        }
        _ => unreachable!("unexpected TLS acceptor on Naive listener"),
    }
}

async fn serve_mkcp(
    mut listener: mkcp::Listener,
    config: Arc<NamedProxyConfig>,
    auth: Authentication,
    live: Live,
    tls: Option<tls::Acceptor>,
    mut stop: oneshot::Receiver<()>,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = &mut stop => break,
            incoming = listener.accept() => {
                let Ok(stream) = incoming else { break };
                let current = live();
                let connection = ProxyConnection::new(stream.peer_addr(), stream.local_addr(), None);
                let (config, auth, tls) = (config.clone(), auth.clone(), tls.clone());
                connections.spawn(async move {
                    serve_connection(
                        Box::new(stream),
                        connection,
                        &config,
                        &auth,
                        &current,
                        tls,
                        None,
                        None,
                    )
                    .await;
                });
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    listener.shutdown().await;
    connections.shutdown().await;
}

async fn serve_mekya(
    listener: TcpListener,
    mut server: mekya::Server,
    config: Arc<NamedProxyConfig>,
    auth: Authentication,
    live: Live,
    tls: Option<tls::Acceptor>,
    mut stop: oneshot::Receiver<()>,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = &mut stop => break,
            (stream, peer, local) = next_connection(&listener, &config.listener.name) => {
                let current = live();
                let connection = ProxyConnection::new(peer, local, None);
                let (config, auth, tls) = (config.clone(), auth.clone(), tls.clone());
                let sessions = server.sessions();
                connections.spawn(async move {
                    serve_connection(
                        Box::new(stream),
                        connection,
                        &config,
                        &auth,
                        &current,
                        tls,
                        Some(&sessions),
                        None,
                    )
                    .await;
                });
            }
            incoming = server.accept() => {
                let Ok(stream) = incoming else { break };
                let current = live();
                let connection = ProxyConnection::new(stream.peer_addr(), stream.local_addr(), None);
                let (config, auth) = (config.clone(), auth.clone());
                connections.spawn(async move {
                    let _ = handle_proxy(Box::new(stream), connection, &config, &auth, &current, "").await;
                });
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    drop(listener);
    server.shutdown().await;
    connections.shutdown().await;
}

// Go's HTTP server can answer a plaintext request after the TLS handshake
// rejects its first record. Read just that record header and replay it to TLS.
async fn tls_transport(
    mut stream: Box<dyn MuxStream>,
    https: bool,
) -> io::Result<Option<PrefixedStream<Box<dyn MuxStream>>>> {
    if !https {
        return Ok(Some(PrefixedStream::new(Vec::new(), stream)));
    }
    let mut prefix = vec![0; 5];
    stream.read_exact(&mut prefix).await?;
    match prefix.as_slice() {
        b"GET /" | b"HEAD " | b"POST " | b"PUT /" | b"OPTIO" => {
            stream
                .write_all(b"HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n")
                .await?;
            stream.shutdown().await?;
            Ok(None)
        }
        // The initial record must be an alert or a handshake. Leave SSLv2
        // rejection to the TLS backend and silently close other plaintext.
        [0x15 | 0x16, 0..=0x0f, ..] | [0x80, ..] => Ok(Some(PrefixedStream::new(prefix, stream))),
        _ => Ok(None),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "accepted connection and listener state"
)]
async fn serve_connection(
    mut stream: Box<dyn MuxStream>,
    connection: ProxyConnection,
    config: &NamedProxyConfig,
    auth: &Authentication,
    current: &super::Snapshot,
    tls: Option<tls::Acceptor>,
    sessions: Option<&mekya::Sessions>,
    listener_shutdown: Option<watch::Receiver<()>>,
) {
    let https = !config.websocket_path.is_empty()
        || !config.grpc_service_name.is_empty()
        || config.xhttp.is_some()
        || sessions.is_some();
    match tls {
        Some(tls::Acceptor::TlsMirror(options)) => {
            if let Ok(stream) =
                crate::tlsmirror::accept_routed(stream, &options, current.tunnel.clone()).await
            {
                let _ = handle_carrier(
                    Box::new(stream),
                    connection,
                    config,
                    auth,
                    current,
                    "",
                    sessions,
                )
                .await;
            }
        }
        Some(tls::Acceptor::Restls(acceptor)) => {
            if let Ok(Some(stream)) = acceptor
                .accept(stream, current.tunnel.clone(), listener_shutdown)
                .await
            {
                let _ = handle_carrier(
                    Box::new(stream),
                    connection,
                    config,
                    auth,
                    current,
                    "",
                    sessions,
                )
                .await;
            }
        }
        Some(tls::Acceptor::Jls(service)) => {
            if let Ok(Some((stream, user))) = service
                .accept(stream, current.tunnel.clone(), listener_shutdown)
                .await
            {
                let _ = handle_carrier(
                    Box::new(stream),
                    connection,
                    config,
                    auth,
                    current,
                    &user,
                    sessions,
                )
                .await;
            }
        }
        Some(tls::Acceptor::Reality(acceptor)) => {
            if let Ok(Some(stream)) = acceptor.accept(stream, current.tunnel.clone()).await {
                // Go finishes the in-flight TLS handshake, but its listener
                // can no longer accept a new authenticated connection. Existing
                // streams and ordinary TLS forwarding outlive the listener.
                if listener_shutdown
                    .as_ref()
                    .is_some_and(|closing| closing.has_changed().is_err())
                {
                    return;
                }
                if let Authentication::Vless {
                    service,
                    current_tunnel,
                } = auth
                    && !https
                {
                    let _ = service
                        .handle_vision(
                            stream,
                            connection,
                            route(config),
                            current.tunnel.clone(),
                            current_tunnel.clone(),
                        )
                        .await;
                    return;
                }
                let _ = handle_carrier(
                    Box::new(stream),
                    connection,
                    config,
                    auth,
                    current,
                    "",
                    sessions,
                )
                .await;
            }
        }
        Some(tls::Acceptor::Rustls(tls_config)) => {
            if let Authentication::Vless {
                service,
                current_tunnel,
            } = auth
                && !https
            {
                if let Ok(stream) = mahoro_tls::record_tls::RecordTlsStream::accept_server(
                    stream,
                    tls_config.get_inner(),
                )
                .await
                {
                    let _ = service
                        .handle_vision(
                            stream,
                            connection,
                            route(config),
                            current.tunnel.clone(),
                            current_tunnel.clone(),
                        )
                        .await;
                }
                return;
            }
            let Ok(Some(stream)) = tls_transport(stream, https).await else {
                return;
            };
            let acceptor = tokio_rustls::TlsAcceptor::from(tls_config.get_inner());
            if let Ok(stream) = acceptor.accept(stream).await {
                let connection = connection.with_alpn(stream.get_ref().1.alpn_protocol());
                let _ = handle_carrier(
                    Box::new(stream),
                    connection,
                    config,
                    auth,
                    current,
                    "",
                    sessions,
                )
                .await;
            }
        }
        Some(tls::Acceptor::Ech(acceptor)) => {
            if let Authentication::Vless {
                service,
                current_tunnel,
            } = auth
                && !https
            {
                if let Ok(stream) = acceptor.accept_vision(stream).await {
                    let _ = service
                        .handle_vision(
                            stream,
                            connection,
                            route(config),
                            current.tunnel.clone(),
                            current_tunnel.clone(),
                        )
                        .await;
                }
                return;
            }
            let Ok(Some(stream)) = tls_transport(stream, https).await else {
                return;
            };
            if let Ok((stream, ())) = acceptor.accept(stream, ()).await {
                let connection = connection.with_alpn(crate::tls_ech::selected_alpn(&stream));
                let _ = handle_carrier(
                    Box::new(stream),
                    connection,
                    config,
                    auth,
                    current,
                    "",
                    sessions,
                )
                .await;
            }
        }
        None => match &config.shadow_tls {
            // Invalid versions are rejected while preparing the listener.
            Some(ShadowTls::Unsupported(_)) => {}
            Some(ShadowTls::V1(handshake)) => {
                if relay_shadow_tls_v1(&mut stream, handshake, current.tunnel.clone())
                    .await
                    .is_ok()
                {
                    let _ = handle_carrier(stream, connection, config, auth, current, "", sessions)
                        .await;
                }
            }
            Some(ShadowTls::V2(options)) => {
                if let Ok(Some(stream)) =
                    relay_shadow_tls_v2(stream, options, current.tunnel.clone()).await
                {
                    let _ = handle_carrier(
                        Box::new(stream),
                        connection,
                        config,
                        auth,
                        current,
                        "",
                        sessions,
                    )
                    .await;
                }
            }
            Some(ShadowTls::V3(options)) => {
                if let Ok(Some((stream, user))) =
                    relay_shadow_tls_v3(stream, options, current.tunnel.clone(), listener_shutdown)
                        .await
                {
                    let _ = handle_carrier(
                        Box::new(stream),
                        connection,
                        config,
                        auth,
                        current,
                        user,
                        sessions,
                    )
                    .await;
                }
            }
            None => {
                let _ =
                    handle_carrier(stream, connection, config, auth, current, "", sessions).await;
            }
        },
    }
}

async fn handle_plain_tcp_proxy(
    stream: TcpStream,
    connection: ProxyConnection,
    config: &NamedProxyConfig,
    auth: &Authentication,
    current: &super::Snapshot,
) -> io::Result<()> {
    let (peer, local) = (connection.peer, connection.local);
    let route = route(config);
    let tunnel = current.tunnel.clone();
    let auth = match auth {
        Authentication::Local(users) => Some(users.as_ref()),
        Authentication::Global => current.access.auth(peer.ip()),
        _ => unreachable!(),
    };
    match config.protocol {
        NamedProxyProtocol::Http => {
            handle_http_route(stream, peer, local, route, auth, tunnel).await
        }
        NamedProxyProtocol::Socks { .. } => {
            handle_socks_tcp_route(stream, peer, local, route, auth, tunnel).await
        }
        NamedProxyProtocol::Mixed { .. } => {
            handle_mixed_tcp_route(stream, peer, local, route, auth, tunnel).await
        }
        _ => unreachable!(),
    }
}

async fn handle_carrier(
    stream: Box<dyn MuxStream>,
    connection: ProxyConnection,
    config: &NamedProxyConfig,
    auth: &Authentication,
    current: &super::Snapshot,
    transport_user: &str,
    sessions: Option<&mekya::Sessions>,
) -> io::Result<()> {
    if let Some(sessions) = sessions {
        sessions
            .clone()
            .serve_with_alpn(stream, connection.peer, connection.http2_alpn())
            .await;
        return Ok(());
    }
    handle_proxy(stream, connection, config, auth, current, transport_user).await
}

fn route(config: &NamedProxyConfig) -> ProxyRoute<'_> {
    let base = &config.listener;
    ProxyRoute {
        name: &base.name,
        rule: &base.rule,
        proxy: &base.proxy,
    }
}

async fn handle_proxy(
    stream: Box<dyn MuxStream>,
    connection: ProxyConnection,
    config: &NamedProxyConfig,
    auth: &Authentication,
    current: &super::Snapshot,
    transport_user: &str,
) -> io::Result<()> {
    let (peer, local) = (connection.peer, connection.local);
    let route = route(config);
    let tunnel = current.tunnel.clone();
    let auth = match auth {
        Authentication::Shadowsocks(service, _) => {
            return service
                .handle_tcp(stream, connection, route, tunnel, transport_user)
                .await;
        }
        Authentication::Snell(service) => {
            return service
                .handle_tcp(stream, peer, local, route, tunnel, transport_user)
                .await;
        }
        Authentication::Sudoku(_) => unreachable!("the named listener handles Sudoku directly"),
        Authentication::Mieru(_) => unreachable!("the named listener handles Mieru directly"),
        Authentication::TrustTunnel(_) => {
            unreachable!("the named listener handles TrustTunnel directly")
        }
        Authentication::Naive(_) => {
            unreachable!("the named listener handles Naive directly")
        }
        Authentication::Trojan {
            users,
            current_tunnel,
        } => {
            if !config.grpc_service_name.is_empty() || !config.websocket_path.is_empty() {
                return handle_trojan_http(
                    stream,
                    connection,
                    route,
                    users.clone(),
                    current_tunnel.clone(),
                    TrojanHttpOptions {
                        websocket_path: &config.websocket_path,
                        grpc_service: &config.grpc_service_name,
                    },
                )
                .await;
            }
            return handle_trojan_route_current(
                stream,
                connection,
                route,
                users,
                current_tunnel.clone(),
            )
            .await;
        }
        Authentication::AnyTls {
            service,
            current_tunnel,
        } => {
            return service
                .handle(stream, connection, route, current_tunnel.clone())
                .await;
        }
        Authentication::Vless {
            service,
            current_tunnel,
        } => {
            if service.uses_xhttp() {
                return service
                    .handle_xhttp(
                        stream,
                        connection,
                        route,
                        current_tunnel.clone(),
                        ProxyHttpOptions {
                            websocket_path: &config.websocket_path,
                            grpc_service: &config.grpc_service_name,
                        },
                    )
                    .await;
            }
            if !config.grpc_service_name.is_empty() || !config.websocket_path.is_empty() {
                return service
                    .handle_http(
                        stream,
                        connection,
                        route,
                        current_tunnel.clone(),
                        ProxyHttpOptions {
                            websocket_path: &config.websocket_path,
                            grpc_service: &config.grpc_service_name,
                        },
                    )
                    .await;
            }
            return service
                .handle_tcp(stream, connection, route, tunnel, current_tunnel.clone())
                .await;
        }
        Authentication::Vmess {
            service,
            current_tunnel,
        } => {
            if !config.grpc_service_name.is_empty() || !config.websocket_path.is_empty() {
                return service
                    .handle_http(
                        stream,
                        connection,
                        route,
                        current_tunnel.clone(),
                        ProxyHttpOptions {
                            websocket_path: &config.websocket_path,
                            grpc_service: &config.grpc_service_name,
                        },
                    )
                    .await;
            }
            return service
                .handle_tcp_with_routes(stream, connection, route, tunnel, current_tunnel.clone())
                .await;
        }
        Authentication::Local(users) => Some(users.as_ref()),
        Authentication::Global => current.access.auth(peer.ip()),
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
        NamedProxyProtocol::Trojan { .. }
        | NamedProxyProtocol::AnyTls { .. }
        | NamedProxyProtocol::Vless { .. }
        | NamedProxyProtocol::Vmess
        | NamedProxyProtocol::Shadowsocks { .. }
        | NamedProxyProtocol::Snell
        | NamedProxyProtocol::Mieru
        | NamedProxyProtocol::Sudoku
        | NamedProxyProtocol::TrustTunnel
        | NamedProxyProtocol::Naive
        | NamedProxyProtocol::ShadowQuic
        | NamedProxyProtocol::Hysteria2
        | NamedProxyProtocol::Tuic
        | NamedProxyProtocol::Realm => {
            unreachable!()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn named_https_replays_tls_and_answers_only_the_pinned_http_prefixes() {
        const BAD_REQUEST: &[u8] =
            b"HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n";
        for (input, https, expected) in [
            (b"GET /".as_slice(), true, Some(BAD_REQUEST)),
            (b"HEAD ", true, Some(BAD_REQUEST)),
            (b"POST ", true, Some(BAD_REQUEST)),
            (b"PUT /", true, Some(BAD_REQUEST)),
            (b"OPTIO", true, Some(BAD_REQUEST)),
            (b"GET *", true, Some(b"".as_slice())),
            (b"PATCH", true, Some(b"".as_slice())),
            (b"GET /", false, None),
            (b"\x16\x03\x01\x00\x05hello", true, None),
        ] {
            let (mut client, server) = tokio::io::duplex(128);
            client.write_all(&input[..3]).await.unwrap();
            let (accepted, _) = tokio::join!(biased;
                tls_transport(Box::new(server), https),
                async { client.write_all(&input[3..]).await.unwrap() },
            );
            let mut output = Vec::new();
            if let Some(mut stream) = accepted.unwrap() {
                assert!(expected.is_none());
                client.shutdown().await.unwrap();
                stream.read_to_end(&mut output).await.unwrap();
                assert_eq!(output, input);
            } else {
                client.read_to_end(&mut output).await.unwrap();
                assert_eq!(output, expected.unwrap());
            }
        }
    }

    #[test]
    fn naive_tls_and_network_validation_matches_reference_errors() {
        let home = Path::new(".");
        let make = |json: &str| {
            let yaml = format!("listeners: [{json}]\n");
            mahoro_core::config::unmarshal_raw_config(yaml.as_bytes())
                .unwrap()
                .parse_listeners()
                .unwrap()
                .named_proxy
                .pop()
                .unwrap()
        };

        for (json, expected) in [
            (
                r#"{"name":"n","type":"naive","users":[{"username":"a","password":"b"}],"network":["tcp","bad"]}"#,
                "naive: unsupported network \"bad\"",
            ),
            (
                r#"{"name":"n","type":"naive","users":[{"username":"a","password":"b"}],"network":["udp"]}"#,
                "naive: QUIC requires a certificate and private-key",
            ),
            (
                r#"{"name":"n","type":"naive","users":[{"username":"a","password":"b"}],"certificate":"cert.pem"}"#,
                "naive: certificate and private-key must be set together",
            ),
            (
                r#"{"name":"n","type":"naive","users":[{"username":"a","password":"b"}],"ech-key":"ech.pem"}"#,
                "naive: ECH and client authentication require TLS",
            ),
            (
                r#"{"name":"n","type":"naive","users":[{"username":"a","password":"b"}],"client-auth-cert":"ca.pem"}"#,
                "naive: ECH and client authentication require TLS",
            ),
            (
                r#"{"name":"n","type":"naive","users":[{"username":"a","password":"b"}],"certificate":"-----BEGIN CERTIFICATE-----\n","private-key":"-----BEGIN PRIVATE KEY-----\n","client-auth-type":"bogus"}"#,
                "naive: invalid client-auth-type \"bogus\"",
            ),
            (
                r#"{"name":"n","type":"naive","users":[{"username":"a","password":"b"}],"certificate":"-----BEGIN CERTIFICATE-----\n","private-key":"-----BEGIN PRIVATE KEY-----\n","client-auth-type":"require-and-verify"}"#,
                "naive: client-auth-cert is required for client certificate verification",
            ),
            (
                r#"{"name":"n","type":"naive","users":[{"username":"a","password":"b"}],"certificate":"-----BEGIN CERTIFICATE-----\n","private-key":"-----BEGIN PRIVATE KEY-----\n","client-auth-cert":"-----BEGIN NOT A CERT-----\n-----END NOT A CERT-----\n"}"#,
                "naive: client-auth-cert contains no certificates",
            ),
        ] {
            let config = make(json);
            let err = load_tls(home, &config).err().expect(expected);
            assert_eq!(err, expected);
        }
    }
}
