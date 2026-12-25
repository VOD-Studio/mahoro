//! TUN inbound: the connections, datagrams and echo requests the host sends through a TUN
//! interface.
//!
//! Ported from `reference/mihomo/listener/sing_tun/`. Every stack mode is served by the
//! userspace stack of [`mahoro_tun::device`], which takes packets to every destination as
//! sing-tun's gVisor forwarders do.

use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::tunnel::Tunnel;
use mahoro_dns::{SystemDnsBlacklist, server::relay_dns_message};
use mahoro_net::dialer::IcmpSocket;
use mahoro_transport::socks5::SocksAddr;
#[cfg(any(target_os = "macos", target_os = "ios", windows))]
pub use mahoro_tun::device::InstalledRoutes;
#[cfg(windows)]
pub use mahoro_tun::device::WindowsNetwork;
pub use mahoro_tun::device::{BufferPool, Congestion};
use mahoro_tun::device::{
    Datagram, DeviceConfig, Ping, Pings, TcpListener, TcpStream, TunDevice, UdpSocket,
};
#[cfg(target_os = "linux")]
pub use mahoro_tun::device::{TunFdOptions, TunHealthCounters};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::canonical_socket_addr;
use crate::listener::{ListenerHandle, spawn};
use crate::tunnel::TunnelRoute;
use crate::udp::UdpIngress;
pub use crate::udp::UdpSessions;

/// The inbound name of the TUN listener.
pub const INBOUND_NAME: &str = "DEFAULT-TUN";
/// How long a hijacked TCP DNS connection waits for its next query.
const DNS_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a hijacked DNS query may take.
const DNS_RELAY_TIMEOUT: Duration = Duration::from_secs(5);

/// Returns the current routing engine.
pub type CurrentTunnel = Arc<dyn Fn() -> Arc<Tunnel> + Send + Sync>;

/// What a TUN listener is started with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunOptions {
    /// The interface name.
    pub device: String,
    pub mtu: u32,
    pub gso: bool,
    pub inet4_address: Vec<IpNet>,
    pub inet6_address: Vec<IpNet>,
    pub loopback_addresses: Vec<IpAddr>,
    /// The parsed `dns-hijack` entries. The address after each interface address is added.
    pub dns_hijack: Vec<SocketAddr>,
    pub disable_icmp_forwarding: bool,
    pub icmp_timeout: Duration,
    pub congestion: Option<Congestion>,
    pub route: TunnelRoute,
}

/// A TUN interface and the tasks that route what arrives on it.
pub struct TunListener {
    system_dns_blacklist: SystemDnsBlacklist,
    device: TunDevice,
    tasks: ListenerHandle,
    name: String,
}

impl TunListener {
    /// Creates the interface and starts routing its traffic through the current tunnel.
    pub fn start(options: &TunOptions, tunnel: CurrentTunnel) -> Result<Self, String> {
        Self::start_with_sessions(options, tunnel, UdpSessions::default())
    }

    /// Start with the daemon's UDP table. In Mihomo the tunnel owns each
    /// source's association even if a new device takes over its replies.
    pub fn start_with_sessions(
        options: &TunOptions,
        tunnel: CurrentTunnel,
        sessions: UdpSessions,
    ) -> Result<Self, String> {
        let device = TunDevice::open(&DeviceConfig {
            name: options.device.clone(),
            mtu: options.mtu,
            addresses: options
                .inet4_address
                .iter()
                .chain(&options.inet6_address)
                .copied()
                .collect(),
            offload: options.gso,
            loopback_addresses: options.loopback_addresses.clone(),
        });
        Self::serve(options, tunnel, device, sessions)
    }

    /// Routes traffic from an already configured interface through the current tunnel.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))]
    pub fn start_from_fd(
        options: &TunOptions,
        tunnel: CurrentTunnel,
        fd: OwnedFd,
    ) -> Result<Self, String> {
        Self::start_from_fd_with_sessions(options, tunnel, fd, UdpSessions::default())
    }

    /// Adopt a configured queue without resetting the daemon's UDP associations.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))]
    pub fn start_from_fd_with_sessions(
        options: &TunOptions,
        tunnel: CurrentTunnel,
        fd: OwnedFd,
        sessions: UdpSessions,
    ) -> Result<Self, String> {
        Self::serve(
            options,
            tunnel,
            TunDevice::from_fd(fd, options.mtu, &options.loopback_addresses),
            sessions,
        )
    }

    /// 接管宿主交付的独立描述符。关闭监听器不会关闭宿主保留的原件。
    #[cfg(target_os = "linux")]
    pub async fn start_from_fd_with_options(
        options: &TunOptions,
        tunnel: CurrentTunnel,
        fd: OwnedFd,
        fd_options: TunFdOptions,
        sessions: UdpSessions,
    ) -> Result<Self, String> {
        let device = TunDevice::from_fd_with_options(
            fd,
            options.mtu,
            &options.loopback_addresses,
            fd_options,
        )
        .map_err(|error| format!("configure tun interface: {error}"))?;
        let opened = match Self::open_stack(&device, options) {
            Ok(opened) => opened,
            Err(error) => {
                device.close().await;
                return Err(error);
            }
        };
        Ok(Self::serve_opened(
            options, tunnel, device, sessions, opened,
        ))
    }

    fn open_stack(
        device: &TunDevice,
        options: &TunOptions,
    ) -> Result<(TcpListener, UdpSocket, Pings), String> {
        (|| {
            Ok::<_, io::Error>((
                device.listen_tcp(options.congestion)?,
                device.bind_udp()?,
                device.pings()?,
            ))
        })()
        .map_err(|error| format!("start tun stack: {error}"))
    }

    fn serve(
        options: &TunOptions,
        tunnel: CurrentTunnel,
        device: io::Result<TunDevice>,
        sessions: UdpSessions,
    ) -> Result<Self, String> {
        let device = device.map_err(|error| format!("configure tun interface: {error}"))?;
        let opened = Self::open_stack(&device, options)?;
        Ok(Self::serve_opened(
            options, tunnel, device, sessions, opened,
        ))
    }

    fn serve_opened(
        options: &TunOptions,
        tunnel: CurrentTunnel,
        device: TunDevice,
        sessions: UdpSessions,
        (tcp, udp, pings): (TcpListener, UdpSocket, Pings),
    ) -> Self {
        let addresses = options.inet4_address.iter().chain(&options.inet6_address);
        let dns = dns_hijack_addresses(&options.dns_hijack, addresses.clone());
        // The derived interface addresses follow the explicit DNS hijack entries.
        let system_dns_blacklist = SystemDnsBlacklist::register(&dns[options.dns_hijack.len()..]);
        let name = device.name().unwrap_or_else(|_| options.device.clone());
        let handler = Handler {
            dns: dns.into(),
            prefixes: addresses.copied().collect(),
            disable_icmp_forwarding: options.disable_icmp_forwarding,
            icmp_timeout: options.icmp_timeout,
            tunnel,
            route: options.route.clone(),
        };
        let tasks = ListenerHandle::start(async move {
            tokio::join!(
                serve_tcp(tcp, handler.clone()),
                serve_udp(udp, handler.clone(), sessions),
                serve_pings(pings, handler),
            );
            Ok(())
        });
        Self {
            system_dns_blacklist,
            device,
            tasks,
            name,
        }
    }

    /// The name of the interface.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns a handle to the TUN stack's shared payload buffer pool.
    pub fn buffer_pool(&self) -> BufferPool {
        self.device.buffer_pool()
    }

    /// Drops idle payload blocks beyond `keep` for each size class and returns the bytes freed.
    pub fn trim_buffers(&self, keep: [usize; 3]) -> usize {
        self.device.trim_buffers(keep)
    }

    /// The kernel index of the open interface.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn index(&self) -> u32 {
        self.device.index()
    }

    /// Install routes only on a listener-created interface.
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    pub fn install_routes(&self, routes: Vec<(IpNet, IpAddr)>) -> io::Result<InstalledRoutes> {
        self.device.install_routes(routes)
    }

    /// Apply the per-adapter IP options, DNS servers and routes to this Wintun.
    #[cfg(windows)]
    pub fn install_windows_network(&self, network: WindowsNetwork) -> io::Result<InstalledRoutes> {
        network.install(&self.device)
    }

    /// Stops routing, ends the connections it accepted and closes its device handle.
    pub async fn close(self) {
        let _ = self.close_checked().await;
    }

    /// 先等所有转发退出，再收回队列。任一环节失败均通知宿主。
    pub async fn close_checked(self) -> io::Result<()> {
        let tasks = self.tasks.close().await;
        drop(self.system_dns_blacklist);
        tasks.and(self.device.close_checked().await)
    }
}

/// The addresses whose DNS queries are answered here: the configured ones and port 53 of the
/// address after each interface address, as `listener/sing_tun` adds them.
pub fn dns_hijack_addresses<'a>(
    entries: &[SocketAddr],
    interface: impl Iterator<Item = &'a IpNet>,
) -> Vec<SocketAddr> {
    let mut addresses = entries.to_vec();
    addresses.extend(
        interface
            .filter_map(|prefix| next_address(prefix.addr()))
            .map(|ip| SocketAddr::new(ip, 53)),
    );
    addresses
}

fn next_address(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(ip) => u32::from(ip)
            .checked_add(1)
            .map(|next| IpAddr::V4(next.into())),
        IpAddr::V6(ip) => u128::from(ip)
            .checked_add(1)
            .map(|next| IpAddr::V6(next.into())),
    }
}

#[derive(Clone)]
struct Handler {
    dns: Arc<[SocketAddr]>,
    prefixes: Arc<[IpNet]>,
    disable_icmp_forwarding: bool,
    icmp_timeout: Duration,
    tunnel: CurrentTunnel,
    route: TunnelRoute,
}

impl Handler {
    fn inbound_name(&self) -> &str {
        self.route.name.as_deref().unwrap_or(INBOUND_NAME)
    }

    fn tcp_metadata(&self, peer: SocketAddr, local: SocketAddr) -> Metadata {
        Metadata {
            network: Network::Tcp,
            inbound_type: InboundType::Tun,
            src_ip: Some(peer.ip()),
            src_port: peer.port(),
            dst_ip: Some(local.ip()),
            dst_port: local.port(),
            in_ip: Some(local.ip()),
            in_port: local.port(),
            in_name: self.inbound_name().to_owned(),
            raw_src_addr: Some(peer),
            raw_dst_addr: Some(local),
            special_proxy: self.route.proxy.clone(),
            special_rules: self.route.rule.clone(),
            ..Default::default()
        }
    }

    fn hijacks_dns(&self, target: SocketAddr) -> bool {
        self.dns
            .iter()
            .any(|entry| *entry == target || (entry.ip().is_unspecified() && target.port() == 53))
    }

    /// Whether an echo request is answered here rather than sent on.
    fn fakes_ping(&self, tunnel: &Tunnel, destination: IpAddr) -> bool {
        self.disable_icmp_forwarding
            || self
                .prefixes
                .iter()
                .any(|prefix| prefix.contains(&destination))
            || tunnel.resolver().is_fakeip(destination)
    }
}

async fn serve_tcp(listener: TcpListener, handler: Handler) {
    loop {
        tokio::task::coop::consume_budget().await;
        let Ok(incoming) = listener.accept().await else {
            return;
        };
        let tunnel = (handler.tunnel)();
        let Some(permit) = tunnel.admit_forwarding(InboundType::Tun) else {
            continue;
        };
        let peer = canonical_socket_addr(incoming.peer_addr());
        let local = canonical_socket_addr(incoming.local_addr());
        let metadata = (!handler.hijacks_dns(local)).then(|| handler.tcp_metadata(peer, local));
        spawn(permit, async move {
            let Ok(stream) = incoming.accept().await else {
                return;
            };
            if let Some(metadata) = metadata {
                let _ = tunnel.handle_tcp(stream, metadata).await;
            } else {
                relay_dns_stream(stream, &tunnel).await;
            }
        });
    }
}

/// Answers DNS queries framed by their length, as `resolver.RelayDnsConn` does.
async fn relay_dns_stream(mut stream: TcpStream, tunnel: &Tunnel) {
    loop {
        let query = timeout(DNS_READ_TIMEOUT, async {
            let size = stream.read_u16().await?;
            let mut wire = vec![0; usize::from(size)];
            stream.read_exact(&mut wire).await?;
            Ok::<_, io::Error>(wire)
        })
        .await;
        let Ok(Ok(query)) = query else {
            return;
        };
        let answer = timeout(
            DNS_RELAY_TIMEOUT,
            relay_dns_message(tunnel.resolver(), &query, false),
        )
        .await;
        let Ok(Ok(answer)) = answer else {
            return;
        };
        let Ok(size) = u16::try_from(answer.len()) else {
            return;
        };
        let mut framed = Vec::with_capacity(answer.len() + 2);
        framed.extend_from_slice(&size.to_be_bytes());
        framed.extend_from_slice(&answer);
        if stream.write_all(&framed).await.is_err() {
            return;
        }
    }
}

async fn serve_udp(socket: UdpSocket, handler: Handler, sessions: UdpSessions) {
    loop {
        tokio::task::coop::consume_budget().await;
        let Ok(datagram) = socket.recv().await else {
            return;
        };
        let src = canonical_socket_addr(datagram.src);
        let dst = canonical_socket_addr(datagram.dst);
        let tunnel = (handler.tunnel)();
        // A device that joins datagrams hands several of the same flow over as one.
        let size = datagram
            .segment_size
            .map_or(datagram.payload.len(), usize::from)
            .max(1);
        let mut segments = datagram.payload.chunks(size);
        // An empty payload still represents one UDP datagram.
        let first = segments.next().unwrap_or_default();
        for payload in std::iter::once(first).chain(segments) {
            if handler.hijacks_dns(dst) {
                let Some(permit) = tunnel.admit_forwarding(InboundType::Tun) else {
                    continue;
                };
                let socket = socket.clone();
                let tunnel = tunnel.clone();
                let query = payload.to_vec();
                let (from, to) = (datagram.dst, datagram.src);
                spawn(permit, async move {
                    let answer = timeout(
                        DNS_RELAY_TIMEOUT,
                        relay_dns_message(tunnel.resolver(), &query, true),
                    )
                    .await;
                    if let Ok(Ok(answer)) = answer {
                        let _ = socket.send(&[Datagram::new(from, to, answer.into())]).await;
                    }
                });
                continue;
            }
            sessions.forward_tun(
                src,
                UdpIngress {
                    target: SocksAddr::from_socket_addr(dst),
                    payload: payload.into(),
                    inbound_type: InboundType::Tun,
                    name: handler.inbound_name().to_owned(),
                    user: String::new(),
                    proxy: handler.route.proxy.clone(),
                    rule: handler.route.rule.clone(),
                    tunnel: tunnel.clone(),
                },
                socket.clone(),
            );
        }
    }
}

async fn serve_pings(pings: Pings, handler: Handler) {
    loop {
        tokio::task::coop::consume_budget().await;
        let Ok(ping) = pings.recv().await else {
            return;
        };
        let tunnel = (handler.tunnel)();
        let Some(permit) = tunnel.admit_forwarding(InboundType::Tun) else {
            continue;
        };
        let destination = ping.dst.to_canonical();
        if handler.fakes_ping(&tunnel, destination) {
            let _ = pings.reply(&ping);
            continue;
        }
        let pings = pings.clone();
        let wait = handler.icmp_timeout;
        spawn(permit, async move {
            let Ok(socket) = tunnel.dial_context().dialer.connect_icmp(destination, None) else {
                return;
            };
            if let Ok(Ok(())) = timeout(wait, echo(&socket, &ping)).await {
                let _ = pings.reply(&ping);
            }
        });
    }
}

/// Asks the destination of `ping` the same question and waits for its echo reply.
async fn echo(socket: &IcmpSocket, ping: &Ping) -> io::Result<()> {
    let (request, reply) = if ping.dst.is_ipv4() {
        (8, 0)
    } else {
        (128, 129)
    };
    let mut packet = Vec::with_capacity(8 + ping.payload.len());
    packet.extend_from_slice(&[request, 0, 0, 0]);
    packet.extend_from_slice(&ping.id.to_be_bytes());
    packet.extend_from_slice(&ping.seq.to_be_bytes());
    packet.extend_from_slice(&ping.payload);
    if ping.dst.is_ipv4() {
        let checksum = internet_checksum(&packet);
        packet[2..4].copy_from_slice(&checksum.to_be_bytes());
    }
    socket.send(&packet).await?;
    let mut buffer = vec![0; usize::from(u16::MAX)];
    loop {
        let range = socket.recv(&mut buffer).await?;
        let message = &buffer[range];
        // A raw socket sees every message from the destination; an unprivileged one only
        // replies to its own identifier, which the system chose.
        if message.len() >= 8
            && message[0] == reply
            && message[6..8] == ping.seq.to_be_bytes()
            && (!socket.privileged() || message[4..6] == ping.id.to_be_bytes())
        {
            return Ok(());
        }
    }
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_hijack_adds_the_address_after_each_interface_address() {
        let interface: Vec<IpNet> = vec![
            "198.18.0.1/30".parse().unwrap(),
            "fdfe:dcba:9876::1/126".parse().unwrap(),
        ];
        let configured: Vec<SocketAddr> = vec!["0.0.0.0:53".parse().unwrap()];
        let addresses = dns_hijack_addresses(&configured, interface.iter());
        let expected: Vec<SocketAddr> = vec![
            "0.0.0.0:53".parse().unwrap(),
            "198.18.0.2:53".parse().unwrap(),
            "[fdfe:dcba:9876::2]:53".parse().unwrap(),
        ];
        assert_eq!(addresses, expected);
    }

    #[test]
    fn hijacks_listed_addresses_and_port_53_of_unspecified_entries() {
        let handler = Handler {
            dns: vec![
                "0.0.0.0:5353".parse().unwrap(),
                "198.18.0.2:53".parse().unwrap(),
            ]
            .into(),
            prefixes: Vec::new().into(),
            disable_icmp_forwarding: false,
            icmp_timeout: Duration::from_secs(10),
            tunnel: Arc::new(|| unreachable!()),
            route: TunnelRoute::default(),
        };
        assert!(handler.hijacks_dns("1.1.1.1:53".parse().unwrap()));
        assert!(handler.hijacks_dns("0.0.0.0:5353".parse().unwrap()));
        assert!(!handler.hijacks_dns("1.1.1.1:5353".parse().unwrap()));
    }

    #[test]
    fn echo_request_checksum_matches_rfc_1071() {
        let packet = [8, 0, 0, 0, 0x12, 0x34, 0, 1, b'a', b'b', b'c'];
        let checksum = internet_checksum(&packet);
        let mut filled = packet;
        filled[2..4].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(internet_checksum(&filled), 0);
    }
}
