//! Cross-platform async TCP/UDP dialer and socket options (`component/dialer`, `common/sockopt`,
//! `component/keepalive`).
//!
//! Applies TCP keepalive, Fast Open, `SO_REUSEADDR`, Linux `SO_MARK` / `SO_BINDTODEVICE`,
//! and concurrent happy-eyeballs dialing (`tcp-concurrent`).

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::{TcpSocket, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};

pub use crate::tcp::TcpConnection;

/// Default TCP connect timeout (5 seconds, matching mihomo's `DefaultTCPTimeout`).
pub const DEFAULT_TCP_TIMEOUT: Duration = Duration::from_secs(5);
/// Default TCP keepalive idle duration (`keep-alive-idle` default).
pub const DEFAULT_KEEPALIVE_IDLE: Duration = Duration::from_secs(600);
/// Default TCP keepalive probe interval (`keep-alive-interval` default).
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const FAMILY_FALLBACK_DELAY: Duration = Duration::from_millis(300);

/// Per-dial socket options mirroring `component/dialer.option`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialOptions {
    /// Outbound network interface name (`interface-name`).
    pub interface_name: Option<String>,
    /// Linux netfilter routing mark (`routing-mark`, `SO_MARK`).
    pub routing_mark: Option<u32>,
    /// Disable TCP keepalive probes (`disable-keep-alive`).
    pub disable_keepalive: bool,
    /// TCP keepalive idle time.
    pub keepalive_idle: Duration,
    /// TCP keepalive probe interval.
    pub keepalive_interval: Duration,
    /// Connect timeout per dial attempt.
    pub connect_timeout: Duration,
    /// Prefer Multipath TCP for TCP sockets when supported.
    pub multipath: bool,
    /// Allow the first write to travel in the TCP SYN when supported.
    pub fast_open: bool,
    /// Enable `SO_REUSEADDR` on bound sockets.
    pub reuse_addr: bool,
}

impl Default for DialOptions {
    fn default() -> Self {
        Self {
            interface_name: None,
            routing_mark: None,
            disable_keepalive: false,
            keepalive_idle: DEFAULT_KEEPALIVE_IDLE,
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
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
        self.dial_tcp_addresses(addrs, &|addr| {
            let options = opts.clone();
            async move { dial_tcp_addr(addr, &options).await }
        })
        .await
    }

    async fn dial_tcp_addresses<T, F, Fut>(
        &self,
        addrs: &[SocketAddr],
        connect: &F,
    ) -> io::Result<T>
    where
        T: Send + 'static,
        F: Fn(SocketAddr) -> Fut,
        Fut: Future<Output = io::Result<T>> + Send + 'static,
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

        let mut set = JoinSet::new();
        for &addr in addrs {
            set.spawn(connect(addr));
        }

        let mut last_err = io::Error::new(io::ErrorKind::NotConnected, "all dial attempts failed");
        while let Some(res) = set.join_next().await {
            match res {
                Ok(Ok(stream)) => {
                    set.abort_all();
                    return Ok(stream);
                }
                Ok(Err(e)) => last_err = e,
                Err(join_err) => {
                    last_err = io::Error::other(join_err.to_string());
                }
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
        self.dial_tcp_with(addrs, None, |addr| {
            let options = opts.clone();
            async move { dial_tcp_addr(addr, &options).await }
        })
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
        self.dial_tcp_with(addrs, Some(prefer_v6), |addr| {
            let options = opts.clone();
            async move { dial_tcp_addr(addr, &options).await }
        })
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
        T: Send + 'static,
        F: Fn(SocketAddr) -> Fut,
        Fut: Future<Output = io::Result<T>> + Send + 'static,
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
        if opts.reuse_addr {
            sock.set_reuse_address(true)?;
        }
        apply_platform_options(&sock, opts, None)?;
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
        apply_platform_options(&sock, opts, Some(destination))?;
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
    if !opts.disable_keepalive {
        let ka = TcpKeepalive::new()
            .with_time(opts.keepalive_idle)
            .with_interval(opts.keepalive_interval);
        let _ = sock.set_tcp_keepalive(&ka);
    }
    apply_platform_options(&sock, opts, Some(addr.ip()))?;

    let fast_open = opts.fast_open
        && cfg!(all(
            any(target_os = "linux", target_os = "android"),
            not(feature = "android-cmfa")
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
fn apply_platform_options(
    sock: &Socket,
    opts: &DialOptions,
    peer: Option<IpAddr>,
) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
    {
        if let Some(mark) = opts.routing_mark
            && mark != 0
        {
            sock.set_mark(mark)?;
        }
        if let Some(ref iface) = opts.interface_name
            && !iface.is_empty()
            && peer.is_none_or(crate::interfaces::is_global_unicast)
        {
            sock.bind_device(Some(iface.as_bytes()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{DialOptions, Dialer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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
