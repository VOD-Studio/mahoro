//! Watch the routing socket and resolve the first active IPv4 default gateway.

use std::io;
use std::mem::MaybeUninit;

use getifs::Flags;
use socket2::{Domain, Socket, Type};
use tokio::io::unix::AsyncFd;

use crate::interfaces::{Interface, flush_interface_cache, interfaces};

pub(super) struct Updates(AsyncFd<Socket>);

#[expect(
    unsafe_code,
    reason = "Tokio requires a stable descriptor for readiness"
)]
pub(super) fn updates() -> io::Result<Updates> {
    let socket = Socket::new(Domain::from(libc::AF_ROUTE), Type::RAW, None)?;
    socket.set_nonblocking(true)?;
    // SAFETY: Updates owns this socket exclusively and never mutates or
    // replaces its descriptor before AsyncFd deregisters it on drop.
    let registered =
        unsafe { AsyncFd::register_with_interest(socket, tokio::io::Interest::READABLE)? };
    Ok(Updates(registered))
}

pub(super) async fn receive(socket: &mut Updates) -> io::Result<()> {
    let mut buffer = [MaybeUninit::uninit(); 8192];
    loop {
        let mut ready = socket.0.readable().await?;
        if let Ok(result) = ready.try_io(|socket| socket.get_ref().recv(&mut buffer)) {
            return result.map(|_| ());
        }
    }
}

pub(super) async fn current_default() -> io::Result<(Option<Interface>, bool)> {
    flush_interface_cache();
    let table = interfaces()?;
    for route in getifs::route_ipv4_table()? {
        if !route.is_default() || route.gateway().is_none() {
            continue;
        }
        if let Some(interface) = table.entries().iter().find(|interface| {
            interface.index == route.index()
                && interface.flags.contains(Flags::UP)
                && !interface.flags.contains(Flags::LOOPBACK)
        }) {
            return Ok((Some(interface.clone()), false));
        }
    }
    Ok((None, false))
}
