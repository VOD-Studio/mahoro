use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use mahoro_api::{ConfigChange, ConfigRuntime, Controller, RunningConfig};
use mahoro_common::constant::LogLevel;
use mahoro_common::structure::DynValue;
use mahoro_core::cache::CacheStore;
use mahoro_core::config::{
    GlobalShadowsocksConfig, NamedProxyProtocol, NamedTransparentConfig, NamedTransparentKind,
    NamedTunnelConfig, RawConfig, RawTuicServer, TunnelConfig, ValidatedConfig, parse_and_validate,
    split_tunnel_address,
};
use mahoro_core::core_update::CoreUpdate;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_dns::server;
use mahoro_inbound::http::handle_http_conn;
use mahoro_inbound::mixed::handle_mixed_conn;
use mahoro_inbound::socks::{SocksUdpSessions, handle_socks_conn};
use mahoro_inbound::tunnel::{self as tunnel_inbound, ForwardTarget, TunnelRoute};
use mahoro_net::auth::AuthStore;
use mahoro_net::listener::{TcpListenOptions, bind_tcp_listener};
use mahoro_net::transparent;
use mahoro_outbound::adapter::BoxFuture;
use mahoro_rules::cidr::{IpPrefix, IpRange};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};

#[cfg(target_os = "linux")]
use crate::firewall::Firewall;

mod named_proxy;
mod service_ports;
mod tun;

#[derive(Clone, Copy)]
enum Inbound {
    Http,
    Socks,
    Mixed,
    Redir,
    TProxy,
}

impl Inbound {
    fn name(self) -> &'static str {
        match self {
            Self::Http => "DEFAULT-HTTP",
            Self::Socks => "DEFAULT-SOCKS",
            Self::Mixed => "DEFAULT-MIXED",
            Self::Redir => "DEFAULT-REDIR",
            Self::TProxy => "DEFAULT-TPROXY",
        }
    }

    fn serves_udp(self) -> bool {
        !matches!(self, Self::Http)
    }

    fn socket_mode(self) -> ListenerSocket {
        match self {
            Self::Redir => ListenerSocket::Redir,
            Self::TProxy => ListenerSocket::TProxy,
            _ => ListenerSocket::Regular,
        }
    }
}

pub enum ConfigSource {
    File(PathBuf),
    Bytes(Vec<u8>),
}

impl ConfigSource {
    pub fn read(&self) -> io::Result<Vec<u8>> {
        match self {
            Self::File(path) => crate::read_config_file(path),
            Self::Bytes(bytes) => Ok(bytes.clone()),
        }
    }
}

struct Live {
    running: RunningConfig,
    addresses: BTreeMap<SocketAddr, Inbound>,
    auth: Option<AuthStore>,
    allowed: Vec<IpRange>,
    denied: Vec<IpRange>,
    skip_auth: Vec<IpRange>,
    sniffing_configured: bool,
}

impl Live {
    async fn new(raw: RawConfig, tunnel: Arc<Tunnel>) -> Result<Self, String> {
        let addresses = inbound_addresses(&raw).await?;
        let sniffing_configured = raw.sniffer.enable;
        let auth = AuthStore::from_entries(raw.authentication.iter().map(String::as_str));
        let allowed = prefixes(&raw.lan_allowed_ips)?;
        let denied = prefixes(&raw.lan_disallowed_ips)?;
        let skip_auth = prefixes(&raw.skip_auth_prefixes)?;
        Ok(Self {
            running: RunningConfig {
                raw: Arc::new(raw),
                tunnel,
            },
            addresses,
            auth: (!auth.is_empty()).then_some(auth),
            allowed,
            denied,
            skip_auth,
            sniffing_configured,
        })
    }

    fn accepts(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.allowed.iter().any(|range| range.contains(ip))
            && !self.denied.iter().any(|range| range.contains(ip))
    }

    fn listener_keys(&self) -> impl Iterator<Item = ListenerKey> + '_ {
        self.addresses.iter().flat_map(|(&address, &kind)| {
            let tcp = ListenerKey {
                address,
                transport: ListenerTransport::Tcp,
                mode: kind.socket_mode(),
            };
            let udp = ListenerKey {
                address,
                transport: ListenerTransport::Udp,
                mode: kind.socket_mode(),
            };
            std::iter::once(tcp).chain(kind.serves_udp().then_some(udp))
        })
    }

    fn clear_failed_transparent_tcp(&mut self, key: ListenerKey) -> bool {
        if key.transport != ListenerTransport::Tcp || key.mode == ListenerSocket::Regular {
            return false;
        }
        self.addresses.remove(&key.address);
        let raw = Arc::make_mut(&mut self.running.raw);
        if key.mode == ListenerSocket::Redir {
            raw.redir_port = 0;
        } else {
            raw.tproxy_port = 0;
        }
        true
    }
}

fn prefixes(values: &[String]) -> Result<Vec<IpRange>, String> {
    values
        .iter()
        .map(|value| {
            value
                .parse::<IpPrefix>()
                .map(|prefix| prefix.to_range())
                .map_err(|_| "Body invalid".to_owned())
        })
        .collect()
}

async fn inbound_addresses(raw: &RawConfig) -> Result<BTreeMap<SocketAddr, Inbound>, String> {
    let mut addresses = BTreeMap::new();
    for (port, role) in [
        (raw.port, Inbound::Http),
        (raw.socks_port, Inbound::Socks),
        (raw.mixed_port, Inbound::Mixed),
        (raw.redir_port, Inbound::Redir),
        (raw.tproxy_port, Inbound::TProxy),
    ] {
        if port == 0 {
            continue;
        }
        let ip = if !raw.allow_lan {
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        } else if matches!(raw.bind_address.as_str(), "" | "*") {
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        } else {
            let host = raw
                .bind_address
                .trim_start_matches('[')
                .trim_end_matches(']');
            tokio::net::lookup_host((host, 0))
                .await
                .map_err(|e| format!("bind-address {host}: {e}"))?
                .next()
                .ok_or_else(|| format!("no address for {host}"))?
                .ip()
        };
        let addr = SocketAddr::new(ip, port);
        if addresses.insert(addr, role).is_some() {
            return Err(format!("multiple inbound listeners use {addr}"));
        }
    }
    Ok(addresses)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ListenerTransport {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ListenerSocket {
    Regular,
    Redir,
    TProxy,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ListenerKey {
    address: SocketAddr,
    transport: ListenerTransport,
    mode: ListenerSocket,
}

impl ListenerKey {
    fn enable_tproxy(self) -> bool {
        self.mode == ListenerSocket::TProxy
            || (self.mode == ListenerSocket::Redir && self.transport == ListenerTransport::Udp)
    }

    fn optional_udp(self) -> bool {
        self.enable_tproxy() && self.transport == ListenerTransport::Udp
    }
}

impl std::fmt::Display for ListenerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.transport {
            ListenerTransport::Tcp => self.address.fmt(f),
            ListenerTransport::Udp => write!(f, "UDP {}", self.address),
        }
    }
}

enum BoundListener {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

impl BoundListener {
    fn bind(key: ListenerKey, mark: i32, options: TcpListenOptions) -> io::Result<Self> {
        // net.Listen and net.ListenPacket use a dual-stack socket for either
        // wildcard. TPROXY chooses its control messages from the configured
        // address, so keep the original address family in the listener key.
        let dual_stack = key.address.ip().is_unspecified();
        let address = if dual_stack {
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, key.address.port()))
        } else {
            key.address
        };
        if key.transport == ListenerTransport::Tcp {
            let options = if key.mode == ListenerSocket::Regular {
                options
            } else {
                TcpListenOptions::default()
            };
            let listener = bind_tcp_listener(address, dual_stack, mark, options)?;
            if key.enable_tproxy() {
                transparent::configure_listener(&SockRef::from(&listener), key.address.is_ipv6())?;
            }
            return Ok(Self::Tcp(listener));
        }
        let socket = Socket::new(
            Domain::for_address(address),
            Type::DGRAM,
            Some(Protocol::UDP),
        )?;
        if dual_stack {
            socket.set_only_v6(false)?;
        }
        #[cfg(target_os = "linux")]
        if mark != 0 {
            socket.set_mark(mark as u32)?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = mark;
        socket.bind(&address.into())?;
        if key.enable_tproxy() {
            transparent::configure_listener(&socket, key.address.is_ipv6())?;
        }
        socket.set_nonblocking(true)?;
        UdpSocket::from_std(socket.into()).map(Self::Udp)
    }

    fn spawn(
        self,
        key: ListenerKey,
        live: watch::Receiver<Arc<Live>>,
        udp_sessions: &SocksUdpSessions,
    ) -> JoinHandle<()> {
        let target = match (key.mode, key.transport) {
            (ListenerSocket::Redir, ListenerTransport::Tcp) => {
                Some(ForwardTarget::redirected(TunnelRoute {
                    name: Some(Inbound::Redir.name().to_owned()),
                    ..TunnelRoute::default()
                }))
            }
            (ListenerSocket::Redir | ListenerSocket::TProxy, _) => {
                Some(ForwardTarget::transparent(TunnelRoute {
                    name: Some(Inbound::TProxy.name().to_owned()),
                    ..TunnelRoute::default()
                }))
            }
            _ => None,
        };
        if let Some(target) = target {
            return self.spawn_forwarding(target, live, udp_sessions, key.to_string());
        }
        match self {
            Self::Tcp(listener) => listener_task(listener, key.address, live),
            Self::Udp(socket) => {
                let udp_sessions = udp_sessions.clone();
                tokio::spawn(async move {
                    let result = udp_sessions
                        .serve(socket, |peer| {
                            let live = live.borrow();
                            let kind = *live.addresses.get(&key.address)?;
                            // The standard mixed port shares the SOCKS UDP inbound name.
                            (kind.serves_udp() && live.accepts(peer.ip())).then(|| {
                                (
                                    Inbound::Socks.name().to_string(),
                                    live.running.tunnel.clone(),
                                )
                            })
                        })
                        .await;
                    if let Err(error) = result {
                        eprintln!("listener {key}: {error}");
                    }
                })
            }
        }
    }

    fn spawn_forwarding(
        self,
        target: ForwardTarget,
        live: watch::Receiver<Arc<Live>>,
        udp_sessions: &SocksUdpSessions,
        label: String,
    ) -> JoinHandle<()> {
        let udp_sessions = udp_sessions.clone();
        tokio::spawn(async move {
            let result = match self {
                BoundListener::Tcp(listener) => {
                    tunnel_inbound::serve_tcp(listener, target, || {
                        let live = live.borrow();
                        (live.running.tunnel.clone(), live.running.raw.clone())
                    })
                    .await
                }
                BoundListener::Udp(socket) => {
                    tunnel_inbound::serve_udp(
                        socket,
                        target,
                        || live.borrow().running.tunnel.clone(),
                        udp_sessions,
                    )
                    .await
                }
            };
            if let Err(error) = result {
                eprintln!("forwarding listener {label}: {error}");
            }
        })
    }
}

fn listener_task(
    listener: TcpListener,
    address: SocketAddr,
    live: watch::Receiver<Arc<Live>>,
) -> JoinHandle<()> {
    let listener_config = live.borrow().running.raw.clone();
    tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(connection) => connection,
                Err(err) => {
                    eprintln!("listener {address}: {err}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            let live = live.borrow().clone();
            let Some(kind) = live.addresses.get(&address).copied() else {
                continue;
            };
            let ip = peer.ip().to_canonical();
            if !live.accepts(ip) {
                continue;
            }
            if matches!(kind, Inbound::Socks | Inbound::Mixed) {
                mahoro_net::listener::configure_accepted_tcp(
                    &stream,
                    listener_config.disable_keep_alive,
                    listener_config.keep_alive_idle,
                    listener_config.keep_alive_interval,
                );
            }
            tokio::spawn(async move {
                let auth = live
                    .auth
                    .as_ref()
                    .filter(|_| !live.skip_auth.iter().any(|range| range.contains(ip)));
                let tunnel = live.running.tunnel.clone();
                let local = stream.local_addr().unwrap_or(address);
                let result = match kind {
                    Inbound::Http => {
                        handle_http_conn(stream, peer, local, kind.name(), auth, tunnel).await
                    }
                    Inbound::Socks => {
                        handle_socks_conn(stream, peer, local, kind.name(), auth, tunnel).await
                    }
                    Inbound::Mixed => {
                        handle_mixed_conn(stream, peer, local, kind.name(), auth, tunnel).await
                    }
                    Inbound::Redir | Inbound::TProxy => Ok(()),
                };
                if let Err(error) = result
                    && live.running.raw.log_level == mahoro_common::constant::LogLevel::Debug
                {
                    eprintln!("{} {peer}: {error}", kind.name());
                }
            });
        }
    })
}

struct ListenerTask {
    task: JoinHandle<()>,
    options: TcpListenOptions,
}

type ListenerTasks = BTreeMap<ListenerKey, ListenerTask>;

#[derive(Clone, PartialEq, Eq, Hash)]
struct TunnelBinding {
    transport: ListenerTransport,
    address: String,
    destination: TunnelDestination,
    route: TunnelRoute,
    routing_mark: i32,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum TunnelDestination {
    Fixed(String),
    Redir,
    TProxy,
}

impl TunnelBinding {
    async fn bind(&self, options: TcpListenOptions) -> io::Result<BoundListener> {
        let mut key = resolve_listener_endpoint(&self.address, self.transport).await?;
        key.mode = match self.destination {
            TunnelDestination::Fixed(_) => ListenerSocket::Regular,
            TunnelDestination::Redir => ListenerSocket::Redir,
            TunnelDestination::TProxy => ListenerSocket::TProxy,
        };
        BoundListener::bind(key, self.routing_mark, options)
    }

    fn forward_target(&self) -> Option<ForwardTarget> {
        match &self.destination {
            TunnelDestination::Fixed(target) => {
                let (host, port) = split_tunnel_address(target)?;
                ForwardTarget::new(host, port.parse().ok()?, self.route.clone())
            }
            TunnelDestination::Redir => Some(ForwardTarget::redirected(self.route.clone())),
            TunnelDestination::TProxy => Some(ForwardTarget::transparent(self.route.clone())),
        }
    }

    fn target_label(&self) -> &str {
        match &self.destination {
            TunnelDestination::Fixed(target) => target,
            _ => &self.address,
        }
    }
}

async fn bind_endpoint(
    endpoint: &str,
    transport: ListenerTransport,
    routing_mark: i32,
    options: TcpListenOptions,
) -> io::Result<BoundListener> {
    BoundListener::bind(
        resolve_listener_endpoint(endpoint, transport).await?,
        routing_mark,
        options,
    )
}

async fn resolve_listener_endpoint(
    endpoint: &str,
    transport: ListenerTransport,
) -> io::Result<ListenerKey> {
    let (host, port) = split_tunnel_address(endpoint).ok_or(io::ErrorKind::InvalidInput)?;
    let port = if port.is_empty() {
        0
    } else if let Ok(number) = port.parse::<i64>() {
        u16::try_from(number).map_err(|_| io::ErrorKind::InvalidInput)?
    } else {
        service_ports::lookup(transport, port).ok_or_else(|| {
            let network = match transport {
                ListenerTransport::Tcp => "tcp",
                ListenerTransport::Udp => "udp",
            };
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("listen {network}: lookup {network}/{port}: unknown port"),
            )
        })?
    };
    let address = match host {
        "" => SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)),
        "localhost" => SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
        host => match host.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, port),
            Err(_)
                if host
                    .split_once('%')
                    .is_some_and(|(ip, _)| ip.parse::<std::net::Ipv6Addr>().is_ok()) =>
            {
                tokio::net::lookup_host((host, port))
                    .await?
                    .next()
                    .ok_or(io::ErrorKind::AddrNotAvailable)?
            }
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid network address: {endpoint}"),
                ));
            }
        },
    };
    Ok(ListenerKey {
        address,
        transport,
        mode: ListenerSocket::Regular,
    })
}

fn named_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn named_tunnel_bindings(listener: NamedTunnelConfig) -> impl Iterator<Item = TunnelBinding> {
    let types: Vec<_> = listener
        .network
        .iter()
        .filter_map(|network| match network.as_str() {
            "tcp" => Some(ListenerTransport::Tcp),
            "udp" => Some(ListenerTransport::Udp),
            network => {
                eprintln!("unknown network type: {network}, passed");
                None
            }
        })
        .collect();
    let route = TunnelRoute {
        name: Some(listener.name),
        proxy: listener.proxy,
        rule: listener.rule,
    };
    listener.ports.into_iter().flatten().flat_map(move |port| {
        let address = named_endpoint(&listener.listen, port);
        types
            .iter()
            .map(|&transport| TunnelBinding {
                transport,
                address: address.clone(),
                destination: TunnelDestination::Fixed(listener.target.clone()),
                route: route.clone(),
                routing_mark: listener.routing_mark,
            })
            .collect::<Vec<_>>()
    })
}

fn named_transparent_bindings(
    config: NamedTransparentConfig,
) -> impl Iterator<Item = TunnelBinding> {
    let listener = config.listener;
    let route = TunnelRoute {
        name: Some(listener.name),
        proxy: listener.proxy,
        rule: listener.rule,
    };
    let (destination, udp) = match config.kind {
        NamedTransparentKind::Redir => (TunnelDestination::Redir, false),
        NamedTransparentKind::TProxy { udp } => (TunnelDestination::TProxy, udp),
    };
    listener.ports.into_iter().flatten().flat_map(move |port| {
        let route = route.clone();
        let host = named_endpoint(&listener.listen, port);
        let destination = destination.clone();
        std::iter::once(ListenerTransport::Tcp)
            .chain(udp.then_some(ListenerTransport::Udp))
            .map(move |transport| TunnelBinding {
                transport,
                address: host.clone(),
                destination: destination.clone(),
                route: route.clone(),
                routing_mark: 0,
            })
    })
}

#[derive(Default)]
struct TunnelListeners {
    tasks: HashMap<TunnelBinding, JoinHandle<()>>,
}

impl TunnelListeners {
    async fn update(
        &mut self,
        tunnels: Vec<TunnelConfig>,
        named: Vec<NamedTunnelConfig>,
        redirects: Vec<NamedTransparentConfig>,
        live: watch::Receiver<Arc<Live>>,
        udp_sessions: &SocksUdpSessions,
    ) {
        let options = live.borrow().running.raw.tcp_listen_options();
        let mut desired = HashSet::new();
        let mut ordered = Vec::new();
        let named_bindings = named.into_iter().flat_map(named_tunnel_bindings);
        let redir_bindings = redirects.into_iter().flat_map(named_transparent_bindings);
        for binding in named_bindings.chain(redir_bindings) {
            if desired.insert(binding.clone()) {
                ordered.push(binding);
            }
        }
        for tunnel in tunnels {
            for network in tunnel.network {
                let binding = TunnelBinding {
                    transport: if network == "tcp" {
                        ListenerTransport::Tcp
                    } else {
                        ListenerTransport::Udp
                    },
                    address: tunnel.address.clone(),
                    destination: TunnelDestination::Fixed(tunnel.target.clone()),
                    route: TunnelRoute {
                        proxy: tunnel.proxy.clone(),
                        ..TunnelRoute::default()
                    },
                    routing_mark: 0,
                };
                if desired.insert(binding.clone()) {
                    ordered.push(binding);
                }
            }
        }
        let retired: Vec<_> = self
            .tasks
            .extract_if(|binding, task| !desired.contains(binding) || task.is_finished())
            .map(|(_, task)| task)
            .collect();
        for task in &retired {
            task.abort();
        }
        for task in retired {
            let _ = task.await;
        }
        let mut failed_names = HashSet::new();
        for binding in ordered {
            if self.tasks.contains_key(&binding) {
                continue;
            }
            let name = binding.route.name.as_ref();
            if name.is_some_and(|name| failed_names.contains(name)) {
                continue;
            }
            let opened = async {
                let target = binding.forward_target().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid target address {}", binding.target_label()),
                    )
                })?;
                Ok::<_, io::Error>((binding.bind(options).await?, target))
            }
            .await;
            let (listener, target) = match opened {
                Ok(opened) => opened,
                Err(error) => {
                    if let Some(name) = name {
                        eprintln!("Listener {name} listen err: {error}");
                        failed_names.insert(name.clone());
                    } else {
                        eprintln!("Start tunnel {} error: {error}", binding.target_label());
                    }
                    continue;
                }
            };
            let task = listener.spawn_forwarding(
                target,
                live.clone(),
                udp_sessions,
                binding.address.clone(),
            );
            self.tasks.insert(binding, task);
        }
    }
}

impl Drop for TunnelListeners {
    fn drop(&mut self) {
        for task in self.tasks.values() {
            task.abort();
        }
    }
}

#[derive(Default)]
struct DnsListeners {
    address: Option<SocketAddr>,
    tasks: Vec<JoinHandle<()>>,
}

impl DnsListeners {
    async fn update(&mut self, live: watch::Receiver<Arc<Live>>) {
        let config = live.borrow().running.raw.clone();
        let address = if config.dns.enable && !config.dns.listen.is_empty() {
            match dns_listen_address(&config.dns.listen).await {
                Ok(address) => address,
                Err(error) => {
                    eprintln!("DNS listener {}: {error}", config.dns.listen);
                    None
                }
            }
        } else {
            None
        };
        if self.address == address {
            return;
        }
        for task in self.tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }
        self.address = address;
        let Some(address) = address else {
            return;
        };
        for transport in [ListenerTransport::Tcp, ListenerTransport::Udp] {
            let key = ListenerKey {
                address,
                transport,
                mode: ListenerSocket::Regular,
            };
            let listener = match BoundListener::bind(
                key,
                config.dns.listen_routing_mark,
                config.tcp_listen_options(),
            ) {
                Ok(listener) => listener,
                Err(error) => {
                    eprintln!("DNS listener {key}: {error}");
                    continue;
                }
            };
            let live = live.clone();
            self.tasks.push(tokio::spawn(async move {
                let resolver = move || live.borrow().running.tunnel.resolver().clone();
                let result = match listener {
                    BoundListener::Tcp(listener) => server::serve_tcp(listener, resolver).await,
                    BoundListener::Udp(socket) => server::serve_udp(socket, resolver).await,
                };
                if let Err(error) = result {
                    eprintln!("DNS listener {key}: {error}");
                }
            }));
        }
    }
}

impl Drop for DnsListeners {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn dns_listen_address(address: &str) -> io::Result<Option<SocketAddr>> {
    let wildcard;
    let address = if address.starts_with(':') {
        wildcard = format!("[::]{address}");
        wildcard.as_str()
    } else {
        address
    };
    let Some((_, port)) = address.rsplit_once(':') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing DNS port",
        ));
    };
    if matches!(port, "" | "0") {
        return Ok(None);
    }
    let address = tokio::net::lookup_host(address)
        .await?
        .next()
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "no DNS listener address")
        })?;
    Ok((address.port() != 0).then_some(address))
}

#[derive(Clone)]
pub struct Executor {
    live: Arc<watch::Sender<Arc<Live>>>,
    listeners: Arc<Mutex<ListenerTasks>>,
    udp_sessions: SocksUdpSessions,
    dns: Arc<Mutex<DnsListeners>>,
    tunnels: Arc<Mutex<TunnelListeners>>,
    named_proxy: Arc<Mutex<named_proxy::ProxyListeners>>,
    global_shadowsocks: Arc<Mutex<named_proxy::GlobalShadowsocks>>,
    global_vmess: Arc<Mutex<named_proxy::GlobalVmess>>,
    global_tuic: Arc<Mutex<named_proxy::GlobalTuic>>,
    tun: Arc<Mutex<tun::TunSlot>>,
    named_tun: Arc<Mutex<tun::NamedTunListeners>>,
    #[cfg(target_os = "linux")]
    firewall: Firewall,
    source: Arc<ConfigSource>,
    home: Arc<PathBuf>,
    cache: Arc<CacheStore>,
    ui_updates: Arc<Mutex<()>>,
    geo_updates: Arc<Mutex<()>>,
    outbound_logs: mpsc::Sender<(LogLevel, String)>,
}

impl Executor {
    pub async fn start(
        config: ValidatedConfig,
        source: ConfigSource,
        home: PathBuf,
        cache: Arc<CacheStore>,
        outbound_logs: mpsc::Sender<(LogLevel, String)>,
    ) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        Firewall::validate(&config.raw).map_err(firewall_error)?;
        let stats = ConnectionManager::new();
        cache.set_store_selected(config.raw.profile.store_selected);
        let tunnel = Tunnel::from_validated_config_at(&config, Some(cache.clone()), stats, &home)?;
        tunnel.set_outbound_logger(outbound_logs.clone());
        tunnel.initialize_providers().await;
        let mut live = Live::new(config.raw, tunnel).await?;
        let initial_routing_mark = live.running.raw.effective_routing_mark();
        let options = live.running.raw.tcp_listen_options();
        let mut pending = Vec::new();
        let keys: Vec<_> = live.listener_keys().collect();
        for key in keys {
            if !live.addresses.contains_key(&key.address) {
                continue;
            }
            match BoundListener::bind(key, 0, options) {
                Ok(listener) => pending.push((key, listener)),
                Err(error) if key.optional_udp() => eprintln!("listen {key}: {error}"),
                Err(error) if live.clear_failed_transparent_tcp(key) => {
                    eprintln!("listen {key}: {error}")
                }
                Err(error) => return Err(format!("listen {key}: {error}")),
            }
        }
        if live.running.raw.effective_routing_mark() != initial_routing_mark {
            live.running
                .tunnel
                .apply_runtime_settings(&live.running.raw);
        }
        #[cfg(target_os = "linux")]
        let firewall = {
            let firewall = Firewall::default();
            firewall
                .configure(&live.running.raw)
                .await
                .map_err(firewall_error)?;
            firewall
        };
        let (sender, rx) = watch::channel(Arc::new(live));
        let sender = Arc::new(sender);
        Self::bind_dns_service(&sender.borrow().running.tunnel, &sender);
        cache.set_fakeip_ranges(
            sender
                .borrow()
                .running
                .tunnel
                .resolver()
                .persistent_fakeip_ranges(),
        );
        let udp_sessions = SocksUdpSessions::default();
        let listeners = pending
            .into_iter()
            .map(|(key, listener)| {
                let task = listener.spawn(key, rx.clone(), &udp_sessions);
                (key, ListenerTask { task, options })
            })
            .collect();
        let mut dns = DnsListeners::default();
        dns.update(rx.clone()).await;
        let mut named_proxy = named_proxy::ProxyListeners::default();
        named_proxy
            .update(
                config.named_proxy,
                rx.clone(),
                &home,
                &udp_sessions,
                &outbound_logs,
            )
            .await;
        let mut global_shadowsocks = named_proxy::GlobalShadowsocks::default();
        let raw = sender.borrow().running.raw.clone();
        global_shadowsocks
            .update(&raw.ss_config, rx.clone(), &udp_sessions)
            .await;
        let mut global_vmess = named_proxy::GlobalVmess::default();
        global_vmess.update(&raw.vmess_config, rx.clone()).await;
        let mut global_tuic = named_proxy::GlobalTuic::default();
        global_tuic
            .update(&raw.tuic_server, rx.clone(), &home)
            .await;
        let mut named_tun = tun::NamedTunListeners::default();
        named_tun.update(config.named_tun, rx.clone()).await;
        let mut tun = tun::TunSlot::default();
        tun.update(&raw, rx.clone()).await;
        let mut tunnels = TunnelListeners::default();
        tunnels
            .update(
                config.tunnels,
                config.named_tunnels,
                config.named_transparent,
                rx,
                &udp_sessions,
            )
            .await;
        cache.set_store_selected(sender.borrow().running.raw.profile.store_selected);
        let executor = Self {
            live: sender,
            listeners: Arc::new(Mutex::new(listeners)),
            udp_sessions,
            dns: Arc::new(Mutex::new(dns)),
            tunnels: Arc::new(Mutex::new(tunnels)),
            named_proxy: Arc::new(Mutex::new(named_proxy)),
            global_shadowsocks: Arc::new(Mutex::new(global_shadowsocks)),
            global_vmess: Arc::new(Mutex::new(global_vmess)),
            global_tuic: Arc::new(Mutex::new(global_tuic)),
            tun: Arc::new(Mutex::new(tun)),
            named_tun: Arc::new(Mutex::new(named_tun)),
            #[cfg(target_os = "linux")]
            firewall,
            source: Arc::new(source),
            home: Arc::new(home),
            cache,
            ui_updates: Arc::new(Mutex::new(())),
            geo_updates: Arc::new(Mutex::new(())),
            outbound_logs,
        };
        executor.auto_update_ui().await;
        Ok(executor)
    }

    async fn apply_change(&self, change: ConfigChange) -> Result<(), String> {
        let mut listeners = self.listeners.lock().await;
        let old = self.current();
        match change {
            ConfigChange::Patch(mut patch) => {
                let tun_patch = patch.take_tun_patch().map_err(str::to_owned)?;
                let tuic_patch = patch.take_tuic_server_patch().map_err(str::to_owned)?;
                if !cfg!(any(target_os = "linux", target_os = "android"))
                    && [patch.redir_port, patch.tproxy_port]
                        .into_iter()
                        .flatten()
                        .any(|port| port != 0)
                {
                    return Err("requested inbound type is unavailable".to_owned());
                }
                let configured = self.live.borrow().sniffing_configured;
                if !configured {
                    patch.sniffing = None;
                }
                let mut raw = (*old.raw).clone();
                // Go uses each listener's reported JSON as its fallback PATCH value.
                // Parsing that string as a listener URL closes the listener.
                raw.ss_config.clear();
                raw.vmess_config.clear();
                let tun_patched = tun_patch.is_some();
                if let Some(tun_patch) = tun_patch {
                    tun_patch.apply_to(&mut raw.tun);
                    tun::ensure_supported(&raw.tun, &raw)?;
                }
                patch.apply_to(&mut raw);
                if let Some(tuic_patch) = tuic_patch {
                    tuic_patch.apply_to(&mut raw.tuic_server);
                }
                let mut live = Live::new(raw, old.tunnel.clone()).await?;
                live.sniffing_configured = configured;
                self.replace_listeners(&mut listeners, live, false).await?;
                self.update_global_proxies().await;
                if tun_patched {
                    self.update_tun().await;
                }
                Ok(())
            }
            ConfigChange::Reload {
                path,
                payload,
                force,
            } => {
                let bytes = if !payload.is_empty() {
                    payload.into_bytes()
                } else if path.is_empty() {
                    self.source.read().map_err(|e| e.to_string())?
                } else {
                    read_reload_path(&self.home, Path::new(&path))?
                };
                let mut config = parse_and_validate(&bytes).map_err(|e| e.to_string())?;
                let raw = &mut config.raw;
                raw.secret.clone_from(&old.raw.secret);
                raw.external_controller
                    .clone_from(&old.raw.external_controller);
                raw.external_controller_cors
                    .clone_from(&old.raw.external_controller_cors);
                if !force {
                    raw.port = old.raw.port;
                    raw.socks_port = old.raw.socks_port;
                    raw.mixed_port = old.raw.mixed_port;
                    raw.redir_port = old.raw.redir_port;
                    raw.tproxy_port = old.raw.tproxy_port;
                    raw.ss_config.clone_from(&old.raw.ss_config);
                    raw.vmess_config.clone_from(&old.raw.vmess_config);
                    raw.tuic_server.clone_from(&old.raw.tuic_server);
                    raw.allow_lan = old.raw.allow_lan;
                    raw.bind_address.clone_from(&old.raw.bind_address);
                    raw.skip_auth_prefixes
                        .clone_from(&old.raw.skip_auth_prefixes);
                    raw.lan_allowed_ips.clone_from(&old.raw.lan_allowed_ips);
                    raw.lan_disallowed_ips
                        .clone_from(&old.raw.lan_disallowed_ips);
                }
                self.reload(&mut listeners, config, &old, force).await?;
                Ok(())
            }
        }
    }

    #[cfg(unix)]
    pub(crate) async fn reload_from_source(
        &self,
        flags: &crate::flags::Flags,
    ) -> Result<Arc<RawConfig>, String> {
        let mut listeners = self.listeners.lock().await;
        let bytes = self.source.read().map_err(|error| error.to_string())?;
        let mut config = parse_and_validate(&bytes).map_err(|error| error.to_string())?;
        flags.overrides(&mut config.raw);
        crate::check_controller(&config.raw)?;
        self.reload(&mut listeners, config, &self.current(), true)
            .await
    }

    async fn reload(
        &self,
        listeners: &mut ListenerTasks,
        config: ValidatedConfig,
        old: &RunningConfig,
        reload_global_proxies: bool,
    ) -> Result<Arc<RawConfig>, String> {
        ensure_supported_inbounds(&config)?;
        #[cfg(target_os = "linux")]
        Firewall::validate(&config.raw).map_err(firewall_error)?;
        mahoro_net::interfaces::flush_interface_cache();
        Tunnel::prepare_geodata(&config, &self.home).await?;
        let forwarding = old.tunnel.suspend_forwarding();
        let tunnel = Tunnel::reload_validated_config_at(
            &config,
            Some(self.cache.clone()),
            &old.tunnel,
            &old.raw,
            &self.home,
        )?;
        tunnel.set_outbound_logger(self.outbound_logs.clone());
        tunnel.inherit_geodata_usage(&old.tunnel);
        tunnel.inherit_udp_dispatcher(&old.tunnel);
        tunnel.inherit_forwarding_status(&old.tunnel);
        forwarding.allow_internal();
        tunnel.initialize_providers().await;
        Self::bind_dns_service(&tunnel, &self.live);
        let live = Live::new(config.raw, tunnel).await?;
        self.replace_listeners(listeners, live, true).await?;
        self.dns.lock().await.update(self.live.subscribe()).await;
        self.named_proxy
            .lock()
            .await
            .update(
                config.named_proxy,
                self.live.subscribe(),
                &self.home,
                &self.udp_sessions,
                &self.outbound_logs,
            )
            .await;
        if reload_global_proxies {
            self.update_global_proxies().await;
        }
        self.named_tun
            .lock()
            .await
            .update(config.named_tun, self.live.subscribe())
            .await;
        // Named listeners are applied before the top-level TUN on every reload.
        self.update_tun().await;
        self.tunnels
            .lock()
            .await
            .update(
                config.tunnels,
                config.named_tunnels,
                config.named_transparent,
                self.live.subscribe(),
                &self.udp_sessions,
            )
            .await;
        drop(forwarding);
        old.tunnel.stop_provider_updates();
        self.auto_update_ui().await;
        Ok(self.current().raw)
    }

    fn bind_dns_service(tunnel: &Tunnel, live: &Arc<watch::Sender<Arc<Live>>>) {
        // The published configuration already owns the tunnel.
        let live = Arc::downgrade(live);
        tunnel.set_dns_service(move || {
            Some(live.upgrade()?.borrow().running.tunnel.resolver().clone())
        });
    }

    async fn update_global_proxies(&self) {
        let raw = self.current().raw;
        self.global_shadowsocks
            .lock()
            .await
            .update(&raw.ss_config, self.live.subscribe(), &self.udp_sessions)
            .await;
        self.global_vmess
            .lock()
            .await
            .update(&raw.vmess_config, self.live.subscribe())
            .await;
        self.global_tuic
            .lock()
            .await
            .update(&raw.tuic_server, self.live.subscribe(), &self.home)
            .await;
    }

    async fn update_tun(&self) {
        let raw = self.current().raw;
        self.tun
            .lock()
            .await
            .update(&raw, self.live.subscribe())
            .await;
    }

    /// Stops the top-level and named TUN interfaces.
    pub(crate) async fn stop_tun(&self) {
        let _listeners = self.listeners.lock().await;
        self.named_tun.lock().await.close().await;
        self.tun.lock().await.close().await;
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn stop_firewall(&self) -> Result<(), String> {
        let _listeners = self.listeners.lock().await;
        self.firewall.stop().await.map_err(firewall_error)
    }

    async fn auto_update_ui(&self) {
        if let Err(error) = self.sync_ui(true).await {
            eprintln!("Error downloading UI: {error}");
        }
    }

    async fn sync_ui(&self, automatic: bool) -> Result<(), String> {
        let _update = self.ui_updates.lock().await;
        let current = self.current();
        mahoro_core::ui::update(&current.raw, &current.tunnel, &self.home, automatic).await
    }

    async fn sync_geodata(&self) -> Result<(), String> {
        let _update = self
            .geo_updates
            .try_lock()
            .map_err(|_| "GEO database is updating, skip".to_owned())?;
        let _config = self.listeners.lock().await;
        let current = self.current();
        current.tunnel.update_geodata().await
    }

    pub(crate) async fn run_ntp(&self, controller: &Controller) {
        let mut configs = self.live.subscribe();
        let log = |level: LogLevel, message: String| {
            controller.log(level, message);
        };
        loop {
            let current = configs.borrow_and_update().running.clone();
            let reloaded = async {
                while configs.changed().await.is_ok() {
                    if !Arc::ptr_eq(&configs.borrow_and_update().running.tunnel, &current.tunnel) {
                        return true;
                    }
                }
                false
            };
            let active = if let Some(service) = crate::ntp::Service::new(&current, &log) {
                tokio::select! {
                    biased;
                    active = reloaded => active,
                    () = service.run() => false,
                }
            } else {
                reloaded.await
            };
            if !active {
                break;
            }
        }
    }

    pub(crate) async fn run_geo_updater(&self, controller: &Controller) {
        let interval = self.current().raw.geo_update_interval;
        if interval <= 0 {
            log_geo_updater_error(
                controller,
                format!("[GEO] Invalid update interval: {interval}"),
            );
            return;
        }
        self.run_geo_schedule(controller, Duration::from_secs(interval as u64 * 3600))
            .await;
    }

    async fn run_geo_schedule(&self, controller: &Controller, period: Duration) {
        let mut ticker = tokio::time::interval_at(Instant::now() + period, period);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let home = self.home.clone();
        let modified = tokio::task::spawn_blocking(move || Tunnel::geodata_modified_at(&home))
            .await
            .map_err(|error| error.to_string())
            .and_then(|result| result.map_err(|error| error.to_string()));
        let modified = match modified {
            Ok(modified) => modified,
            Err(error) => {
                log_geo_updater_error(
                    controller,
                    format!("[GEO] Get GEO database update time error: {error}"),
                );
                return;
            }
        };
        if SystemTime::now()
            .duration_since(modified)
            .is_ok_and(|age| age > period)
            && let Err(error) = self.sync_geodata().await
        {
            log_geo_updater_error(
                controller,
                format!("[GEO] Failed to update GEO database: {error}"),
            );
            return;
        }
        loop {
            ticker.tick().await;
            if let Err(error) = self.sync_geodata().await {
                log_geo_updater_error(
                    controller,
                    format!("[GEO] Failed to update GEO database: {error}"),
                );
            }
        }
    }

    async fn replace_listeners(
        &self,
        tasks: &mut ListenerTasks,
        mut live: Live,
        rebuild: bool,
    ) -> Result<(), String> {
        let mut pending = Vec::new();
        let mut stopped = Vec::new();
        let mut failure = None;
        let initial_routing_mark = live.running.raw.effective_routing_mark();
        let options = live.running.raw.tcp_listen_options();
        let mut keys: std::collections::BTreeSet<_> = live.listener_keys().collect();
        let added = keys
            .iter()
            .copied()
            .filter(|key| !tasks.contains_key(key))
            .collect::<Vec<_>>();
        for key in added {
            if !keys.contains(&key) {
                continue;
            }
            let overlapping: Vec<_> = tasks
                .keys()
                .filter(|old| {
                    !keys.contains(old)
                        && old.transport == key.transport
                        && old.address.port() == key.address.port()
                        && (old.address == key.address
                            || old.address.ip().is_unspecified()
                            || key.address.ip().is_unspecified())
                })
                .copied()
                .collect();
            for old in overlapping {
                if let Some(task) = tasks.remove(&old) {
                    task.task.abort();
                    let _ = task.task.await;
                    stopped.push((old, task.options));
                }
            }
            match BoundListener::bind(key, 0, options) {
                Ok(listener) => pending.push((key, listener)),
                Err(error) if key.optional_udp() => eprintln!("listen {key}: {error}"),
                Err(error) if live.clear_failed_transparent_tcp(key) => {
                    keys.retain(|desired| desired.address != key.address);
                    eprintln!("listen {key}: {error}");
                }
                Err(error) => {
                    failure = Some(format!("listen {key}: {error}"));
                    break;
                }
            }
        }
        #[cfg(target_os = "linux")]
        if failure.is_none() {
            failure = self
                .firewall
                .configure(&live.running.raw)
                .await
                .err()
                .map(firewall_error);
        }
        if let Some(error) = failure {
            drop(pending);
            for (old, options) in stopped {
                let listener = BoundListener::bind(old, 0, options)
                    .map_err(|rollback| format!("{error}; restore {old}: {rollback}"))?;
                let task = listener.spawn(old, self.live.subscribe(), &self.udp_sessions);
                tasks.insert(old, ListenerTask { task, options });
            }
            return Err(error);
        }
        if !rebuild || live.running.raw.effective_routing_mark() != initial_routing_mark {
            live.running
                .tunnel
                .apply_runtime_settings(&live.running.raw);
        }
        if rebuild {
            live.running
                .tunnel
                .resolver()
                .inherit_address_mappings(self.live.borrow().running.tunnel.resolver());
            self.cache
                .set_fakeip_ranges(live.running.tunnel.resolver().persistent_fakeip_ranges());
        }
        self.cache
            .set_store_selected(live.running.raw.profile.store_selected);
        let live = Arc::new(live);
        self.live.send_replace(live.clone());
        let retired: Vec<_> = tasks
            .keys()
            .filter(|key| !keys.contains(key))
            .copied()
            .collect();
        for address in retired {
            if let Some(task) = tasks.remove(&address) {
                task.task.abort();
                let _ = task.task.await;
            }
        }
        for (key, listener) in pending {
            let task = listener.spawn(key, self.live.subscribe(), &self.udp_sessions);
            tasks.insert(key, ListenerTask { task, options });
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn firewall_error(error: String) -> String {
    format!("[IPTABLES] setting iptables failed: {error}")
}

fn log_geo_updater_error(controller: &Controller, message: String) {
    controller.log(LogLevel::Error, message);
}

impl ConfigRuntime for Executor {
    fn current(&self) -> RunningConfig {
        self.live.borrow().running.clone()
    }

    fn shadowsocks_listener_config(&self) -> BoxFuture<'_, String> {
        Box::pin(async { self.global_shadowsocks.lock().await.controller_config() })
    }

    fn vmess_listener_config(&self) -> BoxFuture<'_, String> {
        Box::pin(async { self.global_vmess.lock().await.controller_config() })
    }

    fn tuic_listener_config(&self) -> BoxFuture<'_, Option<RawTuicServer>> {
        Box::pin(async { self.global_tuic.lock().await.controller_config() })
    }

    fn tun_device(&self) -> BoxFuture<'_, Option<String>> {
        Box::pin(async { self.tun.lock().await.device() })
    }

    fn tun_listener_config(&self) -> BoxFuture<'_, Option<mahoro_api::RunningTunConfig>> {
        Box::pin(async { self.tun.lock().await.controller_config() })
    }

    fn apply(&self, change: ConfigChange) -> BoxFuture<'_, Result<(), String>> {
        let executor = self.clone();
        Box::pin(async move {
            tokio::spawn(async move { executor.apply_change(change).await })
                .await
                .map_err(|e| e.to_string())?
        })
    }

    fn update_ui(&self) -> BoxFuture<'_, Result<(), String>> {
        let executor = self.clone();
        Box::pin(async move {
            tokio::spawn(async move { executor.sync_ui(false).await })
                .await
                .map_err(|error| error.to_string())?
        })
    }

    fn update_geodata(&self) -> BoxFuture<'_, Result<(), String>> {
        let executor = self.clone();
        Box::pin(async move {
            tokio::spawn(async move { executor.sync_geodata().await })
                .await
                .map_err(|error| error.to_string())?
        })
    }

    fn upgrade_core(
        &self,
        executable: PathBuf,
        channel: String,
        force: bool,
    ) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let current = self.current();
            let asset_base = core_asset_base();
            let update = CoreUpdate {
                release_root: option_env!("MAHORO_UPDATE_RELEASE_ROOT")
                    .unwrap_or("https://github.com/VOD-Studio/mahoro/releases/"),
                current_version: mahoro_common::constant::VERSION,
                asset_base: &asset_base,
                channel: &channel,
                force,
            };
            update
                .install(executable, &current.tunnel, &current.raw.global_ua)
                .await
        })
    }
}

fn core_asset_base() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        os => os,
    };
    let target = env!("MAHORO_TARGET");
    let arch = match std::env::consts::ARCH {
        "x86" => "386",
        "x86_64" if os == "android" => "amd64",
        "x86_64" => "amd64-v1",
        "aarch64" if os == "android" => "arm64-v8",
        "aarch64" => "arm64",
        "arm" if target.starts_with("armv7") => "armv7",
        "arm" if target.starts_with("armv5") => "armv5",
        "arm" => "armv6",
        "mips" if cfg!(target_endian = "little") => "mipsle-softfloat",
        "mips" => "mips-softfloat",
        "mips64" if cfg!(target_endian = "little") => "mips64le",
        "powerpc64" if cfg!(target_endian = "little") => "ppc64le",
        "powerpc64" => "ppc64",
        arch => arch,
    };
    format!("mahoro-{os}-{arch}")
}

pub(crate) fn read_reload_path(home: &Path, path: &Path) -> Result<Vec<u8>, String> {
    if !path.is_absolute() {
        return Err("path is not a absolute path".to_owned());
    }
    let mut roots = vec![home.to_owned()];
    if let Some(paths) = std::env::var_os("SAFE_PATHS") {
        roots.extend(std::env::split_paths(&paths));
    }
    let resolved = path.canonicalize().map_err(|e| e.to_string())?;
    if !roots.iter().any(|root| {
        root.canonicalize()
            .ok()
            .is_some_and(|root| resolved.starts_with(root))
    }) {
        let allowed = roots
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(" ");
        return Err(format!(
            "path is not subpath of home directory or SAFE_PATHS: {} \n allowed paths: [{allowed}]",
            path.display()
        ));
    }
    crate::read_config_file(&resolved).map_err(|error| error.to_string())
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_tun_route_indices(config: &ValidatedConfig) -> Result<(), String> {
    tun::validate_route_indices(&config.raw.tun)?;
    for inbound in &config.named_tun {
        tun::validate_route_indices(&inbound.tun)?;
    }
    Ok(())
}

pub fn ensure_supported_inbounds(config: &ValidatedConfig) -> Result<(), String> {
    let raw = &config.raw;
    if !cfg!(any(target_os = "linux", target_os = "android"))
        && (raw.redir_port != 0 || raw.tproxy_port != 0 || !config.named_transparent.is_empty())
    {
        return Err("transparent listeners are unavailable on this platform".to_owned());
    }
    tun::ensure_supported(&raw.tun, raw)?;
    for inbound in &config.named_tun {
        tun::ensure_supported(&inbound.tun, raw)?;
    }
    if GlobalShadowsocksConfig::parse(&raw.ss_config).is_some_and(|config| !config.is_supported())
        || raw.listeners.iter().any(|listener| {
            !matches!(listener.get("type"), Some(DynValue::String(kind)) if matches!(kind.as_str(), "http" | "socks" | "mixed" | "tunnel" | "tun" | "redir" | "tproxy" | "trojan" | "anytls" | "shadowsocks" | "snell" | "mieru" | "sudoku" | "trusttunnel" | "vless" | "vmess" | "shadowquic" | "hysteria2" | "hysteria2-realm" | "tuic"))
        })
    {
        return Err("requested inbound type is unavailable".to_owned());
    }
    if config.named_proxy.iter().any(|proxy| {
        matches!(
            proxy.protocol,
            NamedProxyProtocol::Trojan {
                extra_transport: true,
                ..
            }
        )
    }) {
        return Err("requested Trojan inbound transport is unavailable".to_owned());
    }
    if config.named_proxy.iter().any(|proxy| {
        matches!(
            proxy.protocol,
            NamedProxyProtocol::AnyTls {
                extra_transport: true,
                ..
            }
        )
    }) {
        return Err("requested AnyTLS inbound transport is unavailable".to_owned());
    }
    if config.named_proxy.iter().any(|proxy| {
        matches!(
            proxy.protocol,
            NamedProxyProtocol::Vless {
                extra_transport: true,
                ..
            }
        )
    }) {
        return Err("requested VLESS inbound transport is unavailable".to_owned());
    }
    if config.named_proxy.iter().any(|proxy| {
        matches!(
            proxy.protocol,
            NamedProxyProtocol::Vmess {
                extra_transport: true
            }
        )
    }) {
        return Err("requested VMess inbound transport is unavailable".to_owned());
    }
    if config.named_proxy.iter().any(|proxy| {
        matches!(
            proxy.protocol,
            NamedProxyProtocol::Shadowsocks {
                extra_transport: true,
                ..
            }
        )
    }) {
        return Err("requested Shadowsocks inbound cipher or transport is unavailable".to_owned());
    }
    for proxy in &config.named_proxy {
        if let Some(kcp) = proxy
            .shadowsocks
            .as_ref()
            .and_then(|options| options.kcptun.as_ref())
        {
            kcp.server_options()
                .map_err(|error| format!("Listener {}: {error}", proxy.listener.name))?;
        }
    }
    if config.named_proxy.iter().any(|proxy| {
        matches!(
            proxy.protocol,
            NamedProxyProtocol::Snell {
                extra_transport: true
            }
        )
    }) {
        return Err("requested Snell inbound transport is unavailable".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn fresh_geo_data_refreshes_on_each_scheduled_tick() {
        let home = tempfile::tempdir().unwrap();
        let database = home.path().join("GeoSite.dat");
        std::fs::write(
            &database,
            b"\x0a\x12\x0a\x02CN\x12\x0c\x08\x03\x12\x08old.test",
        )
        .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&database)
            .unwrap()
            .set_modified(SystemTime::now() + Duration::from_secs(3600))
            .unwrap();
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = format!(
            "geox-url:\n  geosite: http://{}/list\nrules:\n  - GEOSITE,cn,REJECT\n",
            http.local_addr().unwrap()
        );
        let cache = CacheStore::open(home.path().join("cache.redb")).unwrap();
        let executor = Arc::new(
            Executor::start(
                parse_and_validate(config.as_bytes()).unwrap(),
                ConfigSource::Bytes(config.into_bytes()),
                home.path().to_owned(),
                Arc::new(cache),
                mpsc::channel(1).0,
            )
            .await
            .unwrap(),
        );
        let controller = Controller::new(executor.clone());
        let (sent, mut requests) = mpsc::unbounded_channel();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            for response in [
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".as_slice(),
                b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n\x0a\x12\x0a\x02CN\x12\x0c\x08\x03\x12\x08new.test",
            ] {
                let (connection, _) = http.accept().await.unwrap();
                let mut connection = BufReader::new(connection);
                let mut line = String::new();
                while connection.read_line(&mut line).await.unwrap() != 0 && line != "\r\n" {
                    line.clear();
                }
                connection.write_all(response).await.unwrap();
                sent.send(Instant::now()).unwrap();
            }
        });
        let period = Duration::from_millis(35);
        let start = Instant::now();
        tasks.spawn(async move { executor.run_geo_schedule(&controller, period).await });
        let (first, second) = tokio::time::timeout(Duration::from_secs(3), async {
            (
                requests.recv().await.unwrap(),
                requests.recv().await.unwrap(),
            )
        })
        .await
        .unwrap();
        assert!(first.duration_since(start) >= period);
        assert!(second.duration_since(start) >= period * 2);
        tokio::time::timeout(Duration::from_secs(3), async {
            while !std::fs::read(&database).unwrap().ends_with(b"new.test") {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        tasks.shutdown().await;
    }
}
