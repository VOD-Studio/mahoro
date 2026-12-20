//! Cross-platform async TCP/UDP dialer and socket options (`component/dialer`, `common/sockopt`,
//! `component/keepalive`).
//!
//! Applies TCP keepalive, Fast Open, `SO_REUSEADDR`, Linux `SO_MARK` / `SO_BINDTODEVICE`,
//! and concurrent happy-eyeballs dialing (`tcp-concurrent`).

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
use std::num::NonZeroU32;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpSocket, UdpSocket};
use tokio::time::{Instant, sleep_until, timeout};

pub use crate::tcp::TcpConnection;
#[cfg(windows)]
mod windows;

#[cfg(all(unix, feature = "embed"))]
mod protect;
#[cfg(all(unix, feature = "embed"))]
pub use protect::{SocketProtector, set_socket_protector};

/// Whether adapters opening their own sockets would bypass an active TUN
/// routing hook or a VPN service's socket protection callback.
#[must_use]
pub fn underlay_hooks_active() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let routing = TunDialMark::is_active()
        || crate::interfaces::auto_detect::InterfaceMonitor::outbound_selection_active();
    #[cfg(any(target_os = "macos", target_os = "ios", windows))]
    let routing = crate::interfaces::auto_detect::InterfaceMonitor::outbound_selection_active();
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        windows
    )))]
    let routing = false;
    #[cfg(all(unix, feature = "embed"))]
    let protected = protect::is_active();
    #[cfg(not(all(unix, feature = "embed")))]
    let protected = false;
    routing || protected
}

/// Default TCP connect timeout (5 seconds, matching mihomo's `DefaultTCPTimeout`).
pub const DEFAULT_TCP_TIMEOUT: Duration = Duration::from_secs(5);
/// Default TCP keepalive idle duration (`keep-alive-idle` default).
pub const DEFAULT_KEEPALIVE_IDLE: Duration = Duration::from_secs(15);
/// Default TCP keepalive probe interval (`keep-alive-interval` default).
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const FAMILY_FALLBACK_DELAY: Duration = Duration::from_millis(300);

#[cfg(any(target_os = "linux", target_os = "android"))]
static TUN_OUTPUT_MARK: AtomicU32 = AtomicU32::new(0);

/// Owns the default outbound socket mark while a TUN uses marked routing.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct TunDialMark {
    _owned: (),
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl TunDialMark {
    /// Returns whether native underlay sockets currently need the TUN output mark.
    #[must_use]
    pub fn is_active() -> bool {
        TUN_OUTPUT_MARK.load(Ordering::Acquire) != 0
    }

    pub fn claim(mark: NonZeroU32) -> Option<Self> {
        TUN_OUTPUT_MARK
            .compare_exchange(0, mark.get(), Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self { _owned: () })
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Drop for TunDialMark {
    fn drop(&mut self) {
        TUN_OUTPUT_MARK.store(0, Ordering::Release);
    }
}

/// Per-dial socket options mirroring `component/dialer.option`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialOptions {
    /// Outbound network interface name (`interface-name`).
    pub interface_name: Option<String>,
    /// Linux netfilter routing mark (`routing-mark`, `SO_MARK`).
    pub routing_mark: Option<u32>,
    /// Disable TCP keepalive probes (`disable-keep-alive`).
    pub disable_keepalive: bool,
    /// TCP keepalive idle time in seconds. Zero selects the proxy default.
    pub keepalive_idle: i32,
    /// TCP keepalive probe interval in seconds. Negative values retain kernel settings.
    pub keepalive_interval: i32,
    /// Connect timeout per dial attempt.
    pub connect_timeout: Duration,
    /// Prefer Multipath TCP for TCP sockets when supported.
    pub multipath: bool,
    /// Allow the first write to travel in the TCP SYN when supported.
    pub fast_open: bool,
    /// Enable `SO_REUSEADDR` when binding an explicit UDP port.
    pub reuse_addr: bool,
}

impl Default for DialOptions {
    fn default() -> Self {
        Self {
            interface_name: None,
            routing_mark: None,
            disable_keepalive: false,
            keepalive_idle: 0,
            keepalive_interval: 0,
            connect_timeout: DEFAULT_TCP_TIMEOUT,
            multipath: false,
            fast_open: false,
            reuse_addr: true,
        }
    }
}

/// Async outbound TCP/UDP dialer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dialer {
    default_options: DialOptions,
    tcp_concurrent: bool,
}

impl Default for Dialer {
    fn default() -> Self {
        Self::new(DialOptions::default())
    }
}

impl Dialer {
    /// Creates a [`Dialer`] with custom default [`DialOptions`].
    #[must_use]
    pub fn new(default_options: DialOptions) -> Self {
        Self {
            default_options,
            tcp_concurrent: true,
        }
    }

    pub fn with_tcp_concurrent(mut self, enabled: bool) -> Self {
        self.tcp_concurrent = enabled;
        self
    }

    #[must_use]
    pub fn with_tcp_options(mut self, multipath: bool, fast_open: bool) -> Self {
        self.default_options.multipath |= multipath;
        self.default_options.fast_open |= fast_open;
        self
    }

    /// Returns the dialer's default options.
    #[must_use]
    pub const fn default_options(&self) -> &DialOptions {
        &self.default_options
    }

    /// Dials a single TCP `SocketAddr` with configured socket options and connect timeout.
    pub async fn dial_tcp(
        &self,
        addr: SocketAddr,
        opts: Option<&DialOptions>,
    ) -> io::Result<TcpConnection> {
        let opts = opts.unwrap_or(&self.default_options);
        dial_tcp_addr(addr, opts).await
    }

    /// Concurrently races TCP connects to all `addrs` (`tcp-concurrent: true`), returning
    /// the first established stream and aborting all remaining attempts.
    pub async fn dial_tcp_concurrent(
        &self,
        addrs: &[SocketAddr],
        opts: Option<&DialOptions>,
    ) -> io::Result<TcpConnection> {
        let opts = opts.unwrap_or(&self.default_options);
        self.dial_tcp_addresses(addrs, &|addr| dial_tcp_addr(addr, opts))
            .await
    }

    async fn dial_tcp_addresses<T, F, Fut>(
        &self,
        addrs: &[SocketAddr],
        connect: &F,
    ) -> io::Result<T>
    where
        F: Fn(SocketAddr) -> Fut,
        Fut: Future<Output = io::Result<T>>,
    {
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no target addresses to dial",
            ));
        }
        if addrs.len() == 1 {
            return connect(addrs[0]).await;
        }

        if !self.tcp_concurrent {
            let mut error = io::Error::new(io::ErrorKind::NotConnected, "all dial attempts failed");
            for &addr in addrs {
                match connect(addr).await {
                    Ok(stream) => return Ok(stream),
                    Err(err) => error = err,
                }
            }
            return Err(error);
        }

        // 竞速分支归拨号 Future 所有。返回胜者或取消时先释放其余 socket，不留待调度的任务。
        let mut pending: FuturesUnordered<_> = addrs.iter().copied().map(connect).collect();
        let mut last_err = io::Error::from(io::ErrorKind::NotConnected);
        while let Some(result) = pending.next().await {
            match result {
                Ok(stream) => return Ok(stream),
                Err(error) => last_err = error,
            }
        }
        Err(last_err)
    }

    /// Races address families while using serial attempts within each family unless
    /// `tcp-concurrent` enables a race across all addresses.
    pub async fn dial_tcp_dual_stack(
        &self,
        addrs: &[SocketAddr],
        opts: Option<&DialOptions>,
    ) -> io::Result<TcpConnection> {
        let opts = opts.unwrap_or(&self.default_options);
        self.dial_tcp_with(addrs, None, |addr| dial_tcp_addr(addr, opts))
            .await
    }

    /// Races both families while allowing the preferred family to win before fallback.
    pub async fn dial_tcp_preferred(
        &self,
        addrs: &[SocketAddr],
        prefer_v6: bool,
        opts: Option<&DialOptions>,
    ) -> io::Result<TcpConnection> {
        let opts = opts.unwrap_or(&self.default_options);
        self.dial_tcp_with(addrs, Some(prefer_v6), |addr| dial_tcp_addr(addr, opts))
            .await
    }

    /// Applies the configured TCP race policy to a caller-provided socket connector.
    pub async fn dial_tcp_with<T, F, Fut>(
        &self,
        addrs: &[SocketAddr],
        prefer_v6: Option<bool>,
        connect: F,
    ) -> io::Result<T>
    where
        F: Fn(SocketAddr) -> Fut,
        Fut: Future<Output = io::Result<T>>,
    {
        if prefer_v6.is_none() && self.tcp_concurrent {
            return self.dial_tcp_addresses(addrs, &connect).await;
        }
        let (preferred, alternate): (Vec<_>, Vec<_>) = addrs
            .iter()
            .copied()
            .partition(|addr| addr.is_ipv6() == prefer_v6.unwrap_or(false));
        if preferred.is_empty() || alternate.is_empty() {
            return self.dial_tcp_addresses(addrs, &connect).await;
        }
        let primary = self.dial_tcp_addresses(&preferred, &connect);
        let fallback = self.dial_tcp_addresses(&alternate, &connect);
        tokio::pin!(primary, fallback);
        if prefer_v6.is_none() {
            return tokio::select! {
                result = &mut primary => match result {
                    Ok(stream) => Ok(stream),
                    Err(_) => fallback.await,
                },
                result = &mut fallback => match result {
                    Ok(stream) => Ok(stream),
                    Err(_) => primary.await,
                },
            };
        }
        let deadline = Instant::now() + FAMILY_FALLBACK_DELAY;
        tokio::select! {
            biased;
            result = &mut primary => match result {
                Ok(stream) => Ok(stream),
                Err(_) => fallback.await,
            },
            result = &mut fallback => match result {
                Ok(stream) => tokio::select! {
                    biased;
                    preferred = &mut primary => Ok(preferred.unwrap_or(stream)),
                    () = sleep_until(deadline) => Ok(stream),
                },
                Err(_) => primary.await,
            },
        }
    }

    /// Binds a local UDP socket with configured socket options (`SO_REUSEADDR`, mark, iface).
    pub fn bind_udp(
        &self,
        local_addr: SocketAddr,
        opts: Option<&DialOptions>,
    ) -> io::Result<UdpSocket> {
        self.bind_udp_socket(local_addr, None, opts)
    }

    /// Binds a UDP socket for a known peer, allowing TUN interface selection by destination.
    pub fn bind_udp_for(
        &self,
        local_addr: SocketAddr,
        peer: SocketAddr,
        opts: Option<&DialOptions>,
    ) -> io::Result<UdpSocket> {
        self.bind_udp_socket(local_addr, Some(peer), opts)
    }

    /// Binds an unconnected UDP socket using the same destination policy as a UDP dial.
    pub fn bind_udp_for_dial(
        &self,
        local_addr: SocketAddr,
        peer: SocketAddr,
        opts: Option<&DialOptions>,
    ) -> io::Result<UdpSocket> {
        self.udp_socket(local_addr, opts, |socket, opts| {
            apply_connect_socket_options(socket, opts, peer.ip())
        })
    }

    /// Opens a connected UDP socket with the same interface policy as a TCP dial.
    pub async fn connect_udp(
        &self,
        peer: SocketAddr,
        opts: Option<&DialOptions>,
    ) -> io::Result<UdpSocket> {
        let local = crate::datagram_queue::wildcard_addr(peer);
        let socket = self.bind_udp_for_dial(local, peer, opts)?;
        socket.connect(peer).await?;
        Ok(socket)
    }

    fn bind_udp_socket(
        &self,
        local: SocketAddr,
        peer: Option<SocketAddr>,
        opts: Option<&DialOptions>,
    ) -> io::Result<UdpSocket> {
        self.udp_socket(local, opts, |socket, opts| {
            let configured_local = (!local.ip().is_unspecified()).then_some(local);
            apply_listener_socket_options(socket, opts, configured_local, peer)
        })
    }

    fn udp_socket(
        &self,
        local_addr: SocketAddr,
        opts: Option<&DialOptions>,
        configure: impl FnOnce(&Socket, &DialOptions) -> io::Result<()>,
    ) -> io::Result<UdpSocket> {
        let opts = opts.unwrap_or(&self.default_options);
        let domain = match local_addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if local_addr.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
            sock.set_only_v6(false)?;
        }
        sock.set_nonblocking(true)?;
        // With SO_REUSEADDR, concurrent ephemeral binds can pick the same
        // source port and deliver replies to the wrong DNS query or UDP relay.
        if local_addr.port() != 0 && opts.reuse_addr {
            sock.set_reuse_address(true)?;
        }
        configure(&sock, opts)?;
        sock.bind(&local_addr.into())?;
        let std_udp: std::net::UdpSocket = sock.into();
        UdpSocket::from_std(std_udp)
    }
}

/// An ICMP echo socket connected to one destination.
#[derive(Debug)]
pub struct IcmpSocket {
    socket: UdpSocket,
    privileged: bool,
}

impl IcmpSocket {
    /// Whether the socket is raw. An unprivileged socket has the system choose the identifier
    /// of each request and only hands over replies that carry it.
    pub fn privileged(&self) -> bool {
        self.privileged
    }

    /// Sends one ICMP message.
    pub async fn send(&self, message: &[u8]) -> io::Result<()> {
        self.socket.send(message).await.map(|_| ())
    }

    /// Receives one ICMP message into `buffer` and returns where it lies. A raw IPv4 socket
    /// hands over the IP header too, which is skipped.
    pub async fn recv(&self, buffer: &mut [u8]) -> io::Result<std::ops::Range<usize>> {
        let size = self.socket.recv(buffer).await?;
        let start = match (self.privileged, self.socket.peer_addr()?) {
            (true, SocketAddr::V4(_)) if size > 0 => usize::from(buffer[0] & 0x0f) * 4,
            _ => 0,
        };
        Ok(start.min(size)..size)
    }
}

impl Dialer {
    /// Opens an ICMP echo socket connected to `destination`, with the routing mark and
    /// interface of the dialer. As sing-tun does on Linux, a raw socket is tried first and an
    /// unprivileged one is used when raw sockets are not permitted.
    pub fn connect_icmp(
        &self,
        destination: IpAddr,
        opts: Option<&DialOptions>,
    ) -> io::Result<IcmpSocket> {
        let opts = opts.unwrap_or(&self.default_options);
        let (domain, protocol) = match destination {
            IpAddr::V4(_) => (Domain::IPV4, Protocol::ICMPV4),
            IpAddr::V6(_) => (Domain::IPV6, Protocol::ICMPV6),
        };
        let raw = if cfg!(any(target_os = "linux", target_os = "android")) {
            match Socket::new(domain, Type::RAW, Some(protocol)) {
                Ok(sock) => Some(sock),
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => None,
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        let privileged = raw.is_some();
        let sock = match raw {
            Some(sock) => sock,
            None => Socket::new(domain, Type::DGRAM, Some(protocol))?,
        };
        sock.set_nonblocking(true)?;
        apply_connect_socket_options(&sock, opts, destination)?;
        sock.connect(&SocketAddr::new(destination, 0).into())?;
        let std_udp: std::net::UdpSocket = sock.into();
        Ok(IcmpSocket {
            socket: UdpSocket::from_std(std_udp)?,
            privileged,
        })
    }
}

async fn dial_tcp_addr(addr: SocketAddr, opts: &DialOptions) -> io::Result<TcpConnection> {
    let connect = async {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if opts.multipath
            && let Ok(stream) = connect_tcp(addr, opts, Protocol::from(libc::IPPROTO_MPTCP)).await
        {
            return Ok(stream);
        }
        connect_tcp(addr, opts, Protocol::TCP).await
    };
    match timeout(opts.connect_timeout, connect).await {
        Ok(res) => res,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("tcp connect timeout to {addr}"),
        )),
    }
}

async fn connect_tcp(
    addr: SocketAddr,
    opts: &DialOptions,
    protocol: Protocol,
) -> io::Result<TcpConnection> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(protocol))?;
    sock.set_nonblocking(true)?;
    sock.set_tcp_nodelay(true)?;
    crate::listener::configure_tcp_keepalive(
        &sock,
        opts.disable_keepalive,
        opts.keepalive_idle,
        opts.keepalive_interval,
    );
    apply_connect_socket_options(&sock, opts, addr.ip())?;

    let fast_open = opts.fast_open
        && cfg!(all(
            any(target_os = "linux", target_os = "android"),
            not(feature = "embed")
        ));
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if fast_open {
        crate::sockopt::set_tcp_option(&sock, libc::TCP_FASTOPEN_CONNECT, 1)?;
    }
    let std_stream: std::net::TcpStream = sock.into();
    let tcp_sock = TcpSocket::from_std_stream(std_stream);
    Ok(TcpConnection::new(
        tcp_sock.connect(addr).await?,
        addr,
        fast_open,
    ))
}

#[allow(unused_variables)]
/// Applies outbound listener socket policy before binding a TCP or UDP socket.
///
/// Use `None` when the configuration omitted the local address.
pub fn apply_listener_socket_options(
    socket: &Socket,
    options: &DialOptions,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
) -> io::Result<()> {
    let peer = peer.map(|address| address.ip().to_canonical());
    let markable_local =
        local.is_none_or(|address| crate::interfaces::is_global_unicast(address.ip()));
    let bind_interface = markable_local && !peer.is_some_and(|ip| ip.is_loopback());
    #[cfg(target_os = "linux")]
    let apply_mark = markable_local;
    #[cfg(not(target_os = "linux"))]
    let apply_mark = true;
    apply_platform_options(socket, options, peer, bind_interface, apply_mark)
}

/// Applies outbound dial socket policy before connecting to the destination.
pub fn apply_connect_socket_options(
    socket: &Socket,
    options: &DialOptions,
    peer: IpAddr,
) -> io::Result<()> {
    let global_unicast = crate::interfaces::is_global_unicast(peer);
    apply_platform_options(socket, options, Some(peer), global_unicast, global_unicast)
}

/// 仅供必须自行选择接口的协议在 bind/connect 之前调用；普通出站使用 Dialer。
pub fn apply_socket_protection(socket: &Socket) -> io::Result<()> {
    #[cfg(all(unix, feature = "embed"))]
    if let Some(result) = protect::apply(socket) {
        return result;
    }
    #[cfg(not(all(unix, feature = "embed")))]
    let _ = socket;
    Ok(())
}

fn apply_platform_options(
    sock: &Socket,
    opts: &DialOptions,
    peer: Option<IpAddr>,
    bind_interface: bool,
    apply_mark: bool,
) -> io::Result<()> {
    #[cfg(all(unix, feature = "embed"))]
    if let Some(protected) = protect::apply(sock) {
        return protected;
    }
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
    if apply_mark {
        let mark = opts.routing_mark.filter(|&mark| mark != 0);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let mark = mark.or_else(|| {
            let mark = TUN_OUTPUT_MARK.load(Ordering::Acquire);
            (mark != 0).then_some(mark)
        });
        if let Some(mark) = mark {
            sock.set_mark(mark)?;
        }
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "fuchsia",
        windows
    ))]
    if bind_interface {
        let configured = opts
            .interface_name
            .as_deref()
            .filter(|name| !name.is_empty());
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            windows
        ))]
        let automatic = configured
            .is_none()
            .then(|| crate::interfaces::auto_detect::find_interface(peer))
            .flatten();
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            windows
        ))]
        let configured = configured.or(automatic.as_deref());
        if let Some(iface) = configured {
            #[cfg(windows)]
            windows::bind(sock, iface, peer)?;
            #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
            sock.bind_device(Some(iface.as_bytes()))?;
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            {
                let table = crate::interfaces::interfaces()?;
                let index = NonZeroU32::new(table.by_name(iface)?.index);
                if sock.local_addr()?.is_ipv6() {
                    sock.bind_device_by_index_v6(index)?;
                } else {
                    sock.bind_device_by_index_v4(index)?;
                }
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = peer;
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "fuchsia")))]
    let _ = (sock, opts, bind_interface, apply_mark);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{DialOptions, Dialer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[cfg(target_os = "macos")]
    #[test]
    fn apple_socket_options_bind_both_families_to_the_requested_interface() {
        use socket2::{Domain, Socket, Type};

        let index = crate::interfaces::interfaces()
            .unwrap()
            .by_name("lo0")
            .unwrap()
            .index;
        let options = DialOptions {
            interface_name: Some("lo0".to_owned()),
            ..DialOptions::default()
        };
        for (domain, peer) in [
            (Domain::IPV4, "198.19.253.2"),
            (Domain::IPV6, "2001:db8::2"),
        ] {
            for kind in [Type::STREAM, Type::DGRAM] {
                let socket = Socket::new(domain, kind, None).unwrap();
                super::apply_connect_socket_options(&socket, &options, peer.parse().unwrap())
                    .unwrap();
                let selected = if domain == Domain::IPV4 {
                    socket.device_index_v4()
                } else {
                    socket.device_index_v6()
                };
                assert_eq!(selected.unwrap().unwrap().get(), index);
            }
        }
    }

    #[tokio::test]
    async fn cancelled_address_race_releases_every_socket_before_returning() {
        let addresses = [
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
        ];
        let (bound, mut sockets) = tokio::sync::mpsc::unbounded_channel();
        let dialer = Dialer::new(DialOptions::default());
        let endpoints = tokio::select! {
            biased;
            _ = dialer.dial_tcp_with(&addresses, None, |_| async {
                let pending = TcpListener::bind("127.0.0.1:0").await?;
                bound.send(pending.local_addr()?).unwrap();
                std::future::pending::<()>().await;
                Ok(pending)
            }) => panic!("unexpected dial completion"),
            endpoints = async { [sockets.recv().await.unwrap(), sockets.recv().await.unwrap()] } => endpoints,
        };
        for addr in endpoints {
            std::net::TcpListener::bind(addr).unwrap();
        }
    }

    #[tokio::test]
    async fn dial_tcp_and_concurrent_race_succeed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4];
                s.read_exact(&mut buf).await.unwrap();
                s.write_all(&buf).await.unwrap();
            }
        });

        let dialer = Dialer::new(DialOptions::default());

        let mut c1 = dialer.dial_tcp(addr, None).await.unwrap();
        c1.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        c1.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ping");

        // Race a closed/unreachable local port alongside the live listener
        let unused_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = unused_listener.local_addr().unwrap();
        drop(unused_listener);

        let mut c2 = dialer
            .dial_tcp_concurrent(&[closed_addr, addr], None)
            .await
            .unwrap();
        c2.write_all(b"pong").await.unwrap();
        c2.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");

        server.await.unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn listener_interface_policy_distinguishes_an_omitted_address_from_a_wildcard() {
        use super::apply_listener_socket_options;
        use socket2::{Domain, Socket, Type};

        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        let opts = DialOptions {
            interface_name: Some("invalid-iface".to_owned()),
            ..DialOptions::default()
        };
        for local in ["0.0.0.0:0", "127.0.0.1:0", "[::]:0", "[::1]:0"] {
            apply_listener_socket_options(&socket, &opts, Some(local.parse().unwrap()), None)
                .unwrap();
        }
        assert!(apply_listener_socket_options(&socket, &opts, None, None).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn udp_listener_skips_mark_for_an_explicit_wildcard_or_loopback() -> std::io::Result<()> {
        use super::apply_listener_socket_options;
        use socket2::{Domain, Socket, Type};
        use std::net::SocketAddr;

        let options = DialOptions {
            routing_mark: Some(0x6351),
            ..DialOptions::default()
        };
        for local in ["0.0.0.0:0", "127.0.0.1:0", "[::]:0", "[::1]:0"] {
            let local: SocketAddr = local.parse().unwrap();
            let socket = Socket::new(Domain::for_address(local), Type::DGRAM, None)?;
            apply_listener_socket_options(&socket, &options, Some(local), None)?;
            assert_eq!(socket.mark()?, 0, "{local}");
        }
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires a private Linux network namespace with the fixture's local IPs"]
    fn udp_listener_routing_marks_match_pinned_go() -> std::io::Result<()> {
        use super::apply_listener_socket_options;
        use crate::datagram_queue::wildcard_addr;
        use socket2::{Domain, Socket, Type};
        use std::net::{SocketAddr, UdpSocket};
        use std::time::Duration;

        let mark = 0x8000_6353;
        let options = DialOptions {
            routing_mark: Some(mark),
            ..DialOptions::default()
        };
        for (echo_address, local_address, expected) in [
            ("127.0.0.1:0", None, mark),
            ("127.0.0.1:0", Some("0.0.0.0:0"), 0),
            ("127.0.0.1:0", Some("127.0.0.1:0"), 0),
            ("127.0.0.1:0", Some("10.241.73.2:0"), mark),
            ("[::1]:0", None, mark),
            ("[::1]:0", Some("[::]:0"), 0),
            ("[::1]:0", Some("[::1]:0"), 0),
            ("[::1]:0", Some("[fd43:241:73::2]:0"), mark),
        ] {
            let echo = UdpSocket::bind(echo_address)?;
            let peer = echo.local_addr()?;
            let local: Option<SocketAddr> = local_address.map(|address| address.parse().unwrap());
            let socket = Socket::new(Domain::for_address(peer), Type::DGRAM, None)?;
            apply_listener_socket_options(&socket, &options, local, Some(peer))?;
            socket.bind(&local.unwrap_or_else(|| wildcard_addr(peer)).into())?;
            let actual = socket.mark()?;
            let socket = UdpSocket::from(socket);
            let deadline = Some(Duration::from_secs(2));
            echo.set_read_timeout(deadline)?;
            socket.set_read_timeout(deadline)?;
            socket.send_to(b"ping", peer)?;
            let mut packet = [0; 16];
            let (len, sender) = echo.recv_from(&mut packet)?;
            echo.send_to(&packet[..len], sender)?;
            let (len, sender) = socket.recv_from(&mut packet)?;
            assert_eq!((&packet[..len], sender), (&b"ping"[..], peer));
            println!(
                "{echo_address}\t{}\t{actual:08x}",
                local_address.unwrap_or("")
            );
            assert_eq!(actual, expected, "{local_address:?} via {peer}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn ephemeral_udp_sockets_cannot_be_shadowed_by_a_second_bind() {
        let dialer = Dialer::default();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = peer.local_addr().unwrap();
        let local = "127.0.0.1:0".parse().unwrap();
        for socket in [
            dialer.connect_udp(remote, None).await.unwrap(),
            dialer.bind_udp_for(local, remote, None).unwrap(),
        ] {
            let address = socket.local_addr().unwrap();
            let err = dialer.bind_udp(address, None).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
            socket.send_to(b"query", remote).await.unwrap();
            let mut buf = [0; 5];
            assert_eq!(peer.recv_from(&mut buf).await.unwrap(), (5, address));
            assert_eq!(&buf, b"query");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn explicit_udp_port_can_still_be_shared() {
        use socket2::{Domain, Socket, Type};

        let first = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        first.set_reuse_address(true).unwrap();
        let local: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        first.bind(&local.into()).unwrap();
        let address = first.local_addr().unwrap().as_socket().unwrap();
        let second = Dialer::default().bind_udp(address, None).unwrap();
        assert_eq!(second.local_addr().unwrap(), address);
        let exclusive = DialOptions {
            reuse_addr: false,
            ..DialOptions::default()
        };
        let err = Dialer::default()
            .bind_udp(address, Some(&exclusive))
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
    }

    #[tokio::test]
    async fn bind_udp_loopback_roundtrip() {
        let dialer = Dialer::default();
        let s1 = dialer
            .bind_udp("127.0.0.1:0".parse().unwrap(), None)
            .unwrap();
        let s2 = dialer
            .bind_udp("127.0.0.1:0".parse().unwrap(), None)
            .unwrap();
        s1.send_to(b"hello-udp", s2.local_addr().unwrap())
            .await
            .unwrap();
        let mut buf = [0u8; 32];
        let (n, _) = s2.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello-udp");
    }
}
