//! 守护进程和嵌入式宿主共用的端口、访问控制、转发及协议服务。
use crate::http::handle_http_conn;
use crate::mixed::handle_mixed_conn;
use crate::socks::{SocksUdpSessions, handle_socks_conn};
use crate::tunnel::{self as tunnel_inbound, ForwardTarget, TunnelRoute};
use mahoro_common::constant::LogLevel;
use mahoro_core::config::{
    NamedTransparentConfig, NamedTransparentKind, NamedTunnelConfig, RawConfig, TunnelConfig,
    split_tunnel_address,
};
use mahoro_core::tunnel::Tunnel;
use mahoro_dns::server;
use mahoro_net::auth::AuthStore;
use mahoro_net::listener::{TcpAcceptor, TcpListenOptions, bind_tcp_listener};
use mahoro_net::transparent;
use mahoro_rules::cidr::{IpPrefix, IpRange};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
#[cfg(windows)]
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

// 宿主自行记录脱敏的启动结果；守护进程的原始诊断可能含配置名称和路径。
macro_rules! daemon_error {
    ($($args:tt)*) => {
        if !crate::listener::managed() { eprintln!($($args)*); }
    };
}

#[cfg(feature = "embed")]
pub mod embed;
pub mod listeners;
pub mod named_proxy;
#[cfg(any(windows, test))]
pub mod rebind;
mod service_ports;

#[derive(Clone, Copy)]
pub struct Logs<'a> {
    pub sender: &'a mpsc::Sender<(LogLevel, String)>,
    pub fallback: fn(&str, &str),
}

#[derive(Clone, Copy, PartialEq, Eq)]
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

#[derive(Clone, Copy)]
struct KeepAlive {
    disable_keep_alive: bool,
    keep_alive_idle: i32,
    keep_alive_interval: i32,
}

impl KeepAlive {
    fn new(raw: &RawConfig) -> Self {
        Self {
            disable_keep_alive: raw.disable_keep_alive,
            keep_alive_idle: raw.keep_alive_idle,
            keep_alive_interval: raw.keep_alive_interval,
        }
    }

    fn configure(&self, stream: &tokio::net::TcpStream) {
        mahoro_net::listener::configure_accepted_tcp(
            stream,
            self.disable_keep_alive,
            self.keep_alive_idle,
            self.keep_alive_interval,
        );
    }
}

pub struct Access {
    auth: Option<AuthStore>,
    allowed: Vec<IpRange>,
    denied: Vec<IpRange>,
    skip_auth: Vec<IpRange>,
    keep_alive: KeepAlive,
    options: TcpListenOptions,
    debug: bool,
}

impl Access {
    pub fn new(raw: &RawConfig) -> Result<Self, String> {
        let auth = AuthStore::from_entries(raw.authentication.iter().map(String::as_str));
        let allowed = prefixes(&raw.lan_allowed_ips)?;
        let denied = prefixes(&raw.lan_disallowed_ips)?;
        let skip_auth = prefixes(&raw.skip_auth_prefixes)?;
        Ok(Self {
            auth: (!auth.is_empty()).then_some(auth),
            allowed,
            denied,
            skip_auth,
            keep_alive: KeepAlive::new(raw),
            options: raw.tcp_listen_options(),
            debug: raw.log_level == LogLevel::Debug,
        })
    }

    fn auth(&self, ip: IpAddr) -> Option<&AuthStore> {
        self.auth.as_ref().filter(|_| {
            !self
                .skip_auth
                .iter()
                .any(|range| range.contains(ip.to_canonical()))
        })
    }

    fn accepts(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.allowed.iter().any(|range| range.contains(ip))
            && !self.denied.iter().any(|range| range.contains(ip))
    }
}

pub struct Snapshot {
    pub access: Arc<Access>,
    pub tunnel: Arc<Tunnel>,
}

/// 一次取出同一代的隧道和访问策略，避免跨配置检查用户。
pub type Live = Arc<dyn Fn() -> Snapshot + Send + Sync>;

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
pub struct ListenerKey {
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

// Preserve the initial exclusive bind, then allow compatible peers to share it.
fn share_udp_port(socket: &UdpSocket) {
    if let Err(error) = mahoro_net::listener::configure_udp_listener_reuse(socket) {
        daemon_error!("Failed to Reuse UDP Address: {error}");
    }
}

impl BoundListener {
    async fn open(key: ListenerKey, mark: i32, options: TcpListenOptions) -> io::Result<Self> {
        let result = Self::bind(key, mark, options);
        #[cfg(windows)]
        if rebind::retry(key.address, key.transport, &result) {
            // Keep exclusive binding even when the retired TCP socket is
            // awaiting its final I/O completion in Winsock.
            tokio::time::sleep(Duration::from_millis(10)).await;
            return Self::bind(key, mark, options);
        }
        result
    }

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
        kind: Inbound,
        live: Live,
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
            Self::Tcp(listener) => listener_task(listener, key.address, kind, live),
            Self::Udp(socket) => {
                let udp_sessions = udp_sessions.clone();
                crate::listener::start_service(async move {
                    let result = udp_sessions
                        .serve(socket, |peer| {
                            let live = live();
                            // The standard mixed port shares the SOCKS UDP inbound name.
                            live.access
                                .accepts(peer.ip())
                                .then(|| (Inbound::Socks.name().to_string(), live.tunnel))
                        })
                        .await;
                    if let Err(error) = result {
                        daemon_error!("listener {key}: {error}");
                    }
                })
            }
        }
    }

    fn spawn_forwarding(
        self,
        target: ForwardTarget,
        live: Live,
        udp_sessions: &SocksUdpSessions,
        label: String,
    ) -> JoinHandle<()> {
        let udp_sessions = udp_sessions.clone();
        crate::listener::start_service(async move {
            let result = match self {
                BoundListener::Tcp(listener) => {
                    tunnel_inbound::serve_tcp_with(listener, target, |stream, transparent| {
                        let live = live();
                        if transparent {
                            live.access.keep_alive.configure(stream);
                        }
                        live.tunnel
                    })
                    .await
                    .inspect_err(|error| crate::listener::record_accept_error(error.kind()))
                }
                BoundListener::Udp(socket) => {
                    tunnel_inbound::serve_udp(socket, target, || live().tunnel, udp_sessions).await
                }
            };
            if let Err(error) = result {
                daemon_error!("forwarding listener {label}: {error}");
            }
        })
    }
}

fn listener_task(
    listener: TcpListener,
    address: SocketAddr,
    kind: Inbound,
    live: Live,
) -> JoinHandle<()> {
    let listener_config = live().access.keep_alive;
    crate::listener::start_service(async move {
        let mut listener = TcpAcceptor::new(listener);
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(connection) => connection,
                Err(err) => {
                    daemon_error!("listener {address}: {err}");
                    crate::listener::record_accept_error(err.kind());
                    return;
                }
            };
            let live = live();
            let ip = peer.ip().to_canonical();
            if !live.access.accepts(ip) {
                continue;
            }
            if matches!(kind, Inbound::Socks | Inbound::Mixed) {
                listener_config.configure(&stream);
            }
            let tunnel = live.tunnel.clone();
            crate::listener::accept(
                &live.tunnel,
                mahoro_common::metadata::InboundType::Http,
                async move {
                    let auth = live.access.auth(ip);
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
                        && live.access.debug
                    {
                        daemon_error!("{} {peer}: {error}", kind.name());
                    }
                },
            );
        }
    })
}

pub struct ListenerTask {
    task: JoinHandle<()>,
    kind: Inbound,
    options: TcpListenOptions,
}

pub type ListenerTasks = BTreeMap<ListenerKey, ListenerTask>;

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
        BoundListener::open(key, self.routing_mark, options).await
    }

    async fn open(&self, options: TcpListenOptions) -> io::Result<(BoundListener, ForwardTarget)> {
        let target = self
            .forward_target()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid tunnel target"))?;
        Ok((self.bind(options).await?, target))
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
    BoundListener::open(
        resolve_listener_endpoint(endpoint, transport).await?,
        routing_mark,
        options,
    )
    .await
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

pub struct NamedInbounds {
    pub proxies: Vec<mahoro_core::config::NamedProxyConfig>,
    pub tunnels: Vec<NamedTunnelConfig>,
    pub redirects: Vec<NamedTransparentConfig>,
}

#[derive(Default)]
pub struct TunnelListeners {
    tasks: HashMap<TunnelBinding, JoinHandle<()>>,
}

impl TunnelListeners {
    pub async fn update(
        &mut self,
        tunnels: Vec<TunnelConfig>,
        live: Live,
        udp_sessions: &SocksUdpSessions,
    ) {
        let options = live().access.options;
        self.apply(Self::bindings(tunnels), options, live, udp_sessions)
            .await;
    }

    fn bindings(tunnels: Vec<TunnelConfig>) -> Vec<TunnelBinding> {
        let mut ordered = Vec::new();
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
                ordered.push(binding);
            }
        }
        ordered
    }

    async fn retire(&mut self, desired: &HashSet<&TunnelBinding>) {
        let retired: Vec<_> = self
            .tasks
            .extract_if(|binding, task| {
                let remove = !desired.contains(binding) || task.is_finished();
                #[cfg(windows)]
                if remove
                    && binding.transport == ListenerTransport::Tcp
                    && !task.is_finished()
                    && let Ok(address) = binding.address.parse()
                {
                    rebind::released(address);
                }
                remove
            })
            .map(|(_, task)| task)
            .collect();
        for task in &retired {
            task.abort();
        }
        for task in retired {
            let _ = task.await;
        }
    }

    async fn apply(
        &mut self,
        ordered: Vec<TunnelBinding>,
        options: TcpListenOptions,
        live: Live,
        udp_sessions: &SocksUdpSessions,
    ) -> bool {
        self.retire(&ordered.iter().collect()).await;
        for binding in ordered {
            if self.tasks.contains_key(&binding) {
                continue;
            }
            let name = binding.route.name.as_ref();
            let opened = binding.open(options).await;
            let (listener, target) = match opened {
                Ok(opened) => opened,
                Err(error) => {
                    if let Some(name) = name {
                        daemon_error!("Listener {name} listen err: {error}");
                        return false;
                    } else {
                        daemon_error!("Start tunnel {} error: {error}", binding.target_label());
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
        true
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
pub struct DnsListeners {
    address: String,
    tcp: Option<JoinHandle<()>>,
    udp: Option<JoinHandle<()>>,
}

impl DnsListeners {
    pub async fn release_changed(&mut self, config: &RawConfig) {
        if config.dns.enable && config.dns.listen == self.address {
            return;
        }
        for task in [self.tcp.take(), self.udp.take()].into_iter().flatten() {
            task.abort();
            let _ = task.await;
        }
        self.address.clear();
    }

    pub async fn update(&mut self, config: &RawConfig, live: Live) {
        self.release_changed(config).await;
        let address = &config.dns.listen;
        if !config.dns.enable || address.is_empty() {
            return;
        }
        // Preserve partial initial binds, but let a reload replace a TCP task
        // that failed after startup without interrupting the UDP listener.
        let repair_tcp = !self.address.is_empty();
        if repair_tcp && !self.tcp.as_ref().is_some_and(JoinHandle::is_finished) {
            return;
        }
        let Some((_, port)) = split_tunnel_address(address) else {
            daemon_error!("Start DNS server error: invalid network address: {address}");
            return;
        };
        if matches!(port, "" | "0") {
            return;
        }
        // ReCreateServer identifies an existing listener by its configured
        // spelling, even when only one network was successfully bound.
        self.address.clone_from(address);
        for transport in [ListenerTransport::Tcp, ListenerTransport::Udp] {
            if repair_tcp && transport == ListenerTransport::Udp {
                continue;
            }
            let listener = match bind_endpoint(
                address,
                transport,
                config.dns.listen_routing_mark,
                config.tcp_listen_options(),
            )
            .await
            {
                Ok(listener) => listener,
                Err(error) => {
                    let network = match transport {
                        ListenerTransport::Tcp => "TCP",
                        ListenerTransport::Udp => "UDP",
                    };
                    daemon_error!("Start DNS server({network}) error: {address}: {error}");
                    continue;
                }
            };
            if let BoundListener::Udp(socket) = &listener {
                share_udp_port(socket);
            }
            let address = address.clone();
            let live = live.clone();
            let task = tokio::spawn(async move {
                let resolver = move || live().tunnel.resolver().clone();
                let result = match listener {
                    BoundListener::Tcp(listener) => server::serve_tcp(listener, resolver).await,
                    BoundListener::Udp(socket) => server::serve_udp(socket, resolver).await,
                };
                if let Err(error) = result {
                    daemon_error!("DNS listener {address}: {error}");
                }
            });
            match transport {
                ListenerTransport::Tcp => self.tcp = Some(task),
                ListenerTransport::Udp => self.udp = Some(task),
            }
        }
    }
}

impl Drop for DnsListeners {
    fn drop(&mut self) {
        for task in [&self.tcp, &self.udp].into_iter().flatten() {
            task.abort();
        }
    }
}
