//! Listener binding and socket options.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::time::Duration;

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{Instant, sleep_until};

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd"
))]
use crate::sockopt::set_tcp_option;

const LISTEN_BACKLOG: i32 = 1024;
const MAX_ACCEPT_RETRIES: u8 = 32;

/// Keeps the socket and the retry deadline together. A competing `select!` arm
/// (e.g. a completed client) may drop an accept future but must not skip its
/// backoff or reset its retry budget. Dropping the acceptor cancels both.
pub struct TcpAcceptor {
    listener: TcpListener,
    retries: u8,
    retry_at: Option<Instant>,
}

impl TcpAcceptor {
    pub fn new(listener: TcpListener) -> Self {
        Self {
            listener,
            retries: 0,
            retry_at: None,
        }
    }

    pub async fn accept(&mut self) -> io::Result<(TcpStream, SocketAddr)> {
        self.accept_with(TcpListener::accept, sleep_until).await
    }

    async fn accept_with<W: Future<Output = ()>>(
        &mut self,
        mut accept: impl AsyncFnMut(&TcpListener) -> io::Result<(TcpStream, SocketAddr)>,
        mut wait: impl FnMut(Instant) -> W,
    ) -> io::Result<(TcpStream, SocketAddr)> {
        loop {
            if let Some(deadline) = self.retry_at {
                wait(deadline).await;
                self.retry_at = None;
            }
            let error = match accept(&self.listener).await {
                Ok(connection) => {
                    self.retries = 0;
                    return Ok(connection);
                }
                Err(error) => error,
            };
            if self.retries == MAX_ACCEPT_RETRIES || !temporary_accept_error(&error) {
                return Err(error);
            }
            let delay = Duration::from_millis((10 << self.retries.min(7)).min(1000));
            self.retries += 1;
            self.retry_at = Some(Instant::now() + delay);
            if self.retries.is_power_of_two() {
                // Don't expose configured names or paths in embedded hosts.
                let _ = writeln!(
                    io::stderr(),
                    "TCP accept failed: {error}; retry {}/{MAX_ACCEPT_RETRIES} in {delay:?}",
                    self.retries
                );
            }
        }
    }
}

fn temporary_accept_error(error: &io::Error) -> bool {
    use io::ErrorKind::*;

    if matches!(
        error.kind(),
        Interrupted
            | WouldBlock
            | ConnectionAborted
            | ConnectionReset
            | ConnectionRefused
            | TimedOut
            | NetworkDown
            | NetworkUnreachable
            | HostUnreachable
            | OutOfMemory
    ) {
        return true;
    }
    match error.raw_os_error() {
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "openbsd"
        ))]
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS) => true,
        // Linux can return pending network errors from the *new* socket.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Some(
            libc::EPROTO | libc::ENOPROTOOPT | libc::ENONET | libc::EHOSTDOWN | libc::EOPNOTSUPP,
        ) => true,
        #[cfg(windows)]
        Some(code) => {
            use windows_sys::Win32::Networking::WinSock::*;
            matches!(code, WSAEMFILE | WSAENOBUFS | WSAENETRESET | WSAEHOSTDOWN)
        }
        _ => false,
    }
}

/// Lets compatible peers share an already-bound UDP listener address.
pub fn configure_udp_listener_reuse(socket: &UdpSocket) -> io::Result<()> {
    let socket = SockRef::from(socket);
    let reuse = socket.set_reuse_address(true);
    #[cfg(all(
        unix,
        not(any(
            target_os = "solaris",
            target_os = "illumos",
            target_os = "cygwin",
            target_os = "nuttx",
            target_os = "wasi"
        ))
    ))]
    let reuse = reuse.and(socket.set_reuse_port(true));
    reuse
}

#[derive(Clone, Copy, Debug, Default)]
pub struct TcpListenOptions {
    pub fast_open: bool,
    pub multipath: bool,
}

/// Queries the original destination of a TCP connection redirected by netfilter.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn original_tcp_destination(stream: &TcpStream, local: SocketAddr) -> io::Result<SocketAddr> {
    let socket = SockRef::from(stream);
    let destination = if local.ip().to_canonical().is_ipv4() {
        socket.original_dst_v4()?
    } else {
        socket.original_dst_v6()?
    };
    destination
        .as_socket()
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

#[cfg(any(target_os = "freebsd", target_vendor = "apple", test))]
mod original_destination;
#[cfg(any(target_os = "freebsd", target_vendor = "apple"))]
pub use original_destination::original_tcp_destination;

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_vendor = "apple"
)))]
pub fn original_tcp_destination(_: &TcpStream, _: SocketAddr) -> io::Result<SocketAddr> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Applies TCP no-delay and keepalive to an accepted socket using the Go listener defaults.
pub fn configure_accepted_tcp(
    stream: &TcpStream,
    disable_keepalive: bool,
    idle: i32,
    interval: i32,
) {
    let _ = stream.set_nodelay(true);
    let socket = SockRef::from(stream);
    configure_tcp_keepalive(&socket, disable_keepalive, idle, interval);
}

// OpenBSD only exposes the per-socket switch. Timings are system-wide.
#[cfg(target_os = "openbsd")]
pub(crate) fn configure_tcp_keepalive(socket: &Socket, disable_keepalive: bool, _: i32, _: i32) {
    let _ = socket.set_keepalive(!disable_keepalive);
}

#[cfg(not(target_os = "openbsd"))]
pub(crate) fn configure_tcp_keepalive(
    socket: &Socket,
    disable_keepalive: bool,
    idle: i32,
    interval: i32,
) {
    use crate::dialer::{DEFAULT_KEEPALIVE_IDLE, DEFAULT_KEEPALIVE_INTERVAL};

    if disable_keepalive || cfg!(target_os = "android") {
        let _ = socket.set_keepalive(false);
        return;
    }
    let mut options = socket2::TcpKeepalive::new();
    if idle >= 0 {
        options = options.with_time(if idle == 0 {
            DEFAULT_KEEPALIVE_IDLE
        } else {
            Duration::from_secs(idle as u64)
        });
    }
    if interval >= 0 {
        options = options.with_interval(if interval == 0 {
            DEFAULT_KEEPALIVE_INTERVAL
        } else {
            Duration::from_secs(interval as u64)
        });
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    let options = options.with_retries(9);
    let _ = socket.set_tcp_keepalive(&options);
}

/// Binds a TCP listener with the requested dual-stack, routing mark and TCP options.
pub fn bind_tcp_listener(
    address: SocketAddr,
    dual_stack: bool,
    routing_mark: i32,
    options: TcpListenOptions,
) -> io::Result<TcpListener> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if options.multipath
        && let Ok(listener) = bind_for_protocol(
            address,
            dual_stack,
            routing_mark,
            options.fast_open,
            Protocol::from(libc::IPPROTO_MPTCP),
        )
    {
        return Ok(listener);
    }
    bind_for_protocol(
        address,
        dual_stack,
        routing_mark,
        options.fast_open,
        Protocol::TCP,
    )
}

fn bind_for_protocol(
    address: SocketAddr,
    dual_stack: bool,
    routing_mark: i32,
    fast_open: bool,
    protocol: Protocol,
) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(address), Type::STREAM, Some(protocol))?;
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    if dual_stack {
        socket.set_only_v6(false)?;
    }
    #[cfg(target_os = "linux")]
    if routing_mark != 0 {
        socket.set_mark(routing_mark as u32)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = routing_mark;

    if fast_open {
        before_listen_fast_open(&socket)?;
    }
    socket.bind(&address.into())?;
    socket.listen(LISTEN_BACKLOG)?;
    #[cfg(target_os = "macos")]
    if fast_open {
        set_tcp_option(&socket, libc::TCP_FASTOPEN, 1)?;
    }
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn before_listen_fast_open(socket: &Socket) -> io::Result<()> {
    // On Linux TCP_FASTOPEN takes a queue length. Match net.ListenConfig's
    // system backlog, using SOMAXCONN when procfs is unavailable.
    let backlog = std::fs::read_to_string("/proc/sys/net/core/somaxconn")
        .ok()
        .and_then(|value| value.trim().parse::<i32>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(libc::SOMAXCONN);
    set_tcp_option(socket, libc::TCP_FASTOPEN, backlog)
}

#[cfg(target_os = "macos")]
fn before_listen_fast_open(socket: &Socket) -> io::Result<()> {
    // XNU requires FORCE_ENABLE before listen and TCP_FASTOPEN after listen.
    const TCP_FASTOPEN_FORCE_ENABLE: libc::c_int = 0x218;
    set_tcp_option(socket, TCP_FASTOPEN_FORCE_ENABLE, 1)
}

#[cfg(target_os = "freebsd")]
fn before_listen_fast_open(socket: &Socket) -> io::Result<()> {
    set_tcp_option(socket, libc::TCP_FASTOPEN, 1)
}

#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "socket2 has no typed TCP_FASTOPEN socket option"
)]
fn before_listen_fast_open(socket: &Socket) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IPPROTO_TCP, SOCKET_ERROR, TCP_FASTOPEN, WSAGetLastError, setsockopt,
    };

    let enabled = 1_i32;
    // SAFETY: setsockopt borrows the live socket and reads one initialized int.
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            IPPROTO_TCP,
            TCP_FASTOPEN,
            (&raw const enabled).cast(),
            size_of_val(&enabled) as i32,
        )
    };
    if result == SOCKET_ERROR {
        // SAFETY: WSAGetLastError reads this thread's most recent Winsock error.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
    windows
)))]
fn before_listen_fast_open(_: &Socket) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP Fast Open listeners are unavailable on this platform",
    ))
}

#[cfg(all(test, any(target_os = "linux", target_os = "openbsd")))]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[tokio::test]
    async fn tcp_accept_recovers_on_same_socket_and_renews_budget() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let mut acceptor = TcpAcceptor::new(listener);
        for code in [libc::EMFILE, libc::ECONNABORTED] {
            let client = TcpStream::connect(address).await?;
            let mut errors = MAX_ACCEPT_RETRIES;
            let (stream, peer) = acceptor
                .accept_with(
                    async |listener| {
                        if errors != 0 {
                            errors -= 1;
                            return Err(io::Error::from_raw_os_error(code));
                        }
                        listener.accept().await
                    },
                    |_| std::future::ready(()),
                )
                .await?;
            assert_eq!(peer, client.local_addr()?);
            assert_eq!(stream.local_addr()?, address);
        }
        Ok(())
    }

    #[tokio::test]
    async fn tcp_accept_bounds_persistent_failures_and_propagates_fatal_errors() -> io::Result<()> {
        for (code, retries) in [(libc::EMFILE, 32), (libc::EBADF, 0)] {
            let mut acceptor = TcpAcceptor::new(TcpListener::bind("127.0.0.1:0").await?);
            let attempts = Cell::new(0);
            let waits = Cell::new(0);
            let started = Cell::new(Instant::now());
            let error = acceptor
                .accept_with(
                    async |_| {
                        assert_eq!(attempts.get(), waits.get());
                        assert!(attempts.get() <= retries);
                        attempts.set(attempts.get() + 1);
                        started.set(Instant::now());
                        Err(io::Error::from_raw_os_error(code))
                    },
                    |deadline| {
                        let minimum = [10, 20, 40, 80, 160, 320, 640]
                            .get(waits.get())
                            .copied()
                            .unwrap_or(1000);
                        assert!(deadline >= started.get() + Duration::from_millis(minimum));
                        waits.set(waits.get() + 1);
                        std::future::ready(())
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(code));
            assert_eq!(waits.get(), retries);
            assert_eq!(attempts.get(), retries + 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn tcp_accept_cancellation_keeps_deadline_until_listener_is_dropped() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let mut acceptor = TcpAcceptor::new(listener);
        let mut attempts = 0;
        let mut deadlines = Vec::new();
        // Simulate repeated client completions winning the DNS select, then
        // shutdown. Nothing may retry early or retain the socket after drop.
        for _ in 0..3 {
            tokio::select! {
                biased;
                result = acceptor.accept_with(
                    async |_| {
                        attempts += 1;
                        Err(io::ErrorKind::ConnectionAborted.into())
                    },
                    |deadline| {
                        deadlines.push(deadline);
                        std::future::pending()
                    },
                ) => panic!("unexpected completion: {result:?}"),
                _ = std::future::ready(()) => {}
            }
        }
        assert_eq!(attempts, 1);
        assert_eq!(deadlines, [deadlines[0]; 3]);
        drop(acceptor);
        let _rebound = TcpListener::bind(address).await?;
        Ok(())
    }

    #[tokio::test]
    async fn accepted_tcp_applies_no_delay_and_keepalive_parameters() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let _client = TcpStream::connect(listener.local_addr()?).await?;
        let (stream, _) = listener.accept().await?;
        let socket = SockRef::from(&stream);

        configure_accepted_tcp(&stream, false, 29, 17);
        assert!(socket.tcp_nodelay()?);
        assert!(socket.keepalive()?);
        #[cfg(target_os = "linux")]
        {
            assert_eq!(socket.tcp_keepalive_time()?, Duration::from_secs(29));
            assert_eq!(socket.tcp_keepalive_interval()?, Duration::from_secs(17));
            assert_eq!(socket.tcp_keepalive_retries()?, 9);
        }

        configure_accepted_tcp(&stream, true, 29, 17);
        assert!(!socket.keepalive()?);
        Ok(())
    }
}
