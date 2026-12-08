//! TCP listener binding and the socket options applied at creation.

use std::io;
use std::net::SocketAddr;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;

const LISTEN_BACKLOG: i32 = 1024;

#[derive(Clone, Copy, Debug, Default)]
pub struct TcpListenOptions {
    pub fast_open: bool,
    pub multipath: bool,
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

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd"
))]
#[expect(
    unsafe_code,
    reason = "socket2 has no typed TCP_FASTOPEN socket option"
)]
fn set_tcp_option(socket: &Socket, option: libc::c_int, value: libc::c_int) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    // SAFETY: setsockopt borrows the live descriptor and reads one initialized c_int.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            option,
            (&raw const value).cast(),
            size_of_val(&value) as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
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
