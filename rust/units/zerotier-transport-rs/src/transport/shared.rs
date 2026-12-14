// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::time::{Instant, MissedTickBehavior, interval_at, sleep};

use super::{Inner, Socket, now};
use crate::{LogLevel, MAX_PACKET_SIZE, lock};

const REFRESH: Duration = Duration::from_secs(30);
const ROTATE_AFTER: Duration = Duration::from_secs(120);
const SUPERSEDED: &str = "ZeroTier UDP socket bind was superseded by a port change";

/// Stable handles exposed to the node. The low bit is the address family.
#[derive(Clone, Copy, Debug)]
struct Id(usize);

impl Id {
    const ALL: [Self; 4] = [Self(0), Self(1), Self(2), Self(3)];
    fn slot(self) -> usize {
        self.0 / 2
    }
    fn family(self) -> usize {
        self.0 % 2
    }
    fn wildcard(self, port: u16) -> SocketAddr {
        if self.family() == 0 {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))
        }
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            [
                "primary IPv4",
                "primary IPv6",
                "secondary IPv4",
                "secondary IPv6",
            ][self.0],
        )
    }
}

impl super::Port {
    fn confirm(&mut self, port: Self, actual: u16) -> io::Result<()> {
        // Discard late bind results even if the new port happens to repeat.
        if *self != port {
            return Err(io::Error::other(SUPERSEDED));
        }
        if port.number == 0 {
            self.number = actual;
            self.generation = self.generation.wrapping_add(1);
        } else if port.number != actual {
            return Err(io::Error::other(format!(
                "ZeroTier UDP socket bound port {actual} instead of {}",
                port.number
            )));
        }
        Ok(())
    }
}

impl Inner {
    pub(super) async fn start_shared(self: &Arc<Self>) -> io::Result<()> {
        let mut opened = false;
        let mut last = None;
        for id in Id::ALL {
            if id.slot() == 1 && self.config.secondary_port < 0 {
                continue;
            }
            match self.bind_shared(id).await {
                Ok(()) => opened = true,
                Err(err) => {
                    last = Some(err);
                    self.restore(id);
                }
            }
        }
        if !opened {
            let err = last.unwrap_or_else(|| io::Error::other("no UDP socket family is available"));
            if self.config.require_shared_udp {
                self.log(
                    LogLevel::Debug,
                    format_args!("required shared UDP sockets are unavailable: {err}"),
                );
                return Err(err);
            }
            self.log(
                LogLevel::Debug,
                format_args!("shared UDP sockets unavailable, using connected fallback: {err}"),
            );
        }
        let state = lock(&self.state);
        state.active()?;
        self.workers.spawn(self.clone().maintenance());
        Ok(())
    }

    async fn bind_shared(self: &Arc<Self>, id: Id) -> io::Result<()> {
        let port = {
            let state = lock(&self.state);
            state.active()?;
            state.ports[id.slot()]
        };
        let io = self
            .cancellable(self.dialer.listen_packet(id.wildcard(port.number)))
            .await?;
        let socket = self.socket(io);
        let actual = socket.io.local_addr()?.port();
        if actual == 0 {
            return Err(io::Error::other("ZeroTier UDP socket has no local port"));
        }
        let mut state = lock(&self.state);
        state.active()?;
        state.ports[id.slot()].confirm(port, actual)?;
        if state.shared[id.0].is_none() {
            state.shared[id.0] = Some(socket.clone());
            self.workers.spawn(self.clone().read_shared(id, socket));
        }
        Ok(())
    }

    fn restore(self: &Arc<Self>, id: Id) {
        let mut state = lock(&self.state);
        if state.active().is_err() || state.shared[id.0].is_some() || state.opening[id.0] {
            return;
        }
        state.opening[id.0] = true;
        self.workers.spawn(self.clone().restore_loop(id));
    }

    async fn restore_loop(self: Arc<Self>, id: Id) {
        let mut delay = Duration::from_secs(1);
        while !self.stop.is_cancelled() {
            match self.bind_shared(id).await {
                Ok(()) => {
                    self.log(
                        LogLevel::Info,
                        format_args!("restored shared UDP socket {id}"),
                    );
                    break;
                }
                Err(_) if self.stop.is_cancelled() => break,
                Err(err) if err.to_string() == SUPERSEDED => continue,
                Err(err) => self.log(
                    LogLevel::Debug,
                    format_args!("restore shared UDP socket {id}: {err}"),
                ),
            }
            tokio::select! {
                ()=self.stop.cancelled()=>break,
                ()=sleep(delay)=>delay=(delay*2).min(REFRESH),
            }
        }
        lock(&self.state).opening[id.0] = false;
        // A replacement may already have failed in its first read.
        self.restore(id);
    }

    async fn maintenance(self: Arc<Self>) {
        let mut offline = Instant::now();
        let mut ticker = interval_at(offline + REFRESH, REFRESH);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            let tick = tokio::select! {
                ()=self.stop.cancelled()=>return,
                tick=ticker.tick()=>tick,
            };
            let Some(node) = lock(&self.state).node.clone() else {
                return;
            };
            if node.online() {
                offline = tick;
            } else if self.config.secondary_port == 0
                && tick.saturating_duration_since(offline) >= ROTATE_AFTER
            {
                self.rotate_secondary().await;
                offline = tick;
            }
        }
    }

    async fn rotate_secondary(self: &Arc<Self>) {
        let retired = {
            let mut state = lock(&self.state);
            if state.closed {
                return;
            }
            let port = &mut state.ports[1];
            port.number = self.config.secondary_port as u16;
            port.generation = port.generation.wrapping_add(1);
            [state.shared[2].take(), state.shared[3].take()]
        };
        for socket in retired.into_iter().flatten() {
            socket.stop.cancel();
        }
        for &id in &Id::ALL[2..] {
            if let Err(err) = self.bind_shared(id).await {
                self.log(
                    LogLevel::Debug,
                    format_args!("rotate secondary UDP socket {id}: {err}"),
                );
                self.restore(id);
            }
        }
    }

    async fn read_shared(self: Arc<Self>, id: Id, socket: Arc<Socket>) {
        let mut buffer = vec![0; MAX_PACKET_SIZE];
        loop {
            let result = tokio::select! {
                biased;
                ()=socket.stop.cancelled()=>return,
                result=socket.io.recv_from(&mut buffer)=>result,
            };
            let current = {
                let state = lock(&self.state);
                if !state.shared[id.0]
                    .as_ref()
                    .is_some_and(|s| Arc::ptr_eq(s, &socket))
                {
                    return;
                }
                state.node.clone()
            };
            let Some(node) = current else {
                return;
            };
            match result {
                Ok((n, remote)) if n <= buffer.len() => {
                    let received = now();
                    let remote = unmap(remote);
                    self.note_direct(remote, n, received);
                    self.process(node.as_ref(), id.0 as i64, remote, &buffer[..n], received)
                        .await;
                    continue;
                }
                Ok(_) => self.log(
                    LogLevel::Debug,
                    format_args!("shared wire receive: invalid packet size"),
                ),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(err) => self.log(LogLevel::Debug, format_args!("shared wire receive: {err}")),
            }
            break;
        }
        {
            let mut state = lock(&self.state);
            if !state.shared[id.0]
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(s, &socket))
            {
                return;
            }
            state.shared[id.0] = None;
        }
        socket.stop.cancel();
        drop(socket);
        self.restore(id);
    }

    pub(super) async fn send_direct(
        self: &Arc<Self>,
        id: i64,
        remote: SocketAddr,
        packet: &[u8],
    ) -> io::Result<()> {
        let sockets = {
            let state = lock(&self.state);
            state.active()?;
            let family = usize::from(remote.is_ipv6());
            if let Ok(i) = usize::try_from(id)
                && i % 2 == family
                && let Some(Some(socket)) = state.shared.get(i)
            {
                [Some(socket.clone()), None]
            } else {
                [
                    state.shared[family].clone(),
                    state.shared[family + 2].clone(),
                ]
            }
        };
        let mut sent = false;
        let mut failure = None;
        for socket in sockets.into_iter().flatten() {
            match socket.send(packet, remote).await {
                Ok(n) if n == packet.len() => sent = true,
                Ok(_) => failure = Some(io::Error::new(io::ErrorKind::WriteZero, "short write")),
                Err(err) => failure = Some(err),
            }
        }
        if sent {
            return Ok(());
        }
        if let Some(error) = failure {
            return Err(error);
        }
        self.send_connected(remote, packet).await
    }

    pub(super) fn addresses(&self) -> impl Iterator<Item = (usize, SocketAddr)> + use<> {
        let shared = lock(&self.state).shared.clone();
        shared.into_iter().enumerate().filter_map(|(index, entry)| {
            let local = unmap(entry?.io.local_addr().ok()?);
            Some((Id(index).family(), local))
        })
    }

    pub(super) fn direct_paths(&self) -> Vec<SocketAddr> {
        let mut paths = Vec::new();
        let mut ports = [Vec::new(), Vec::new()];
        for (family, addr) in self.addresses() {
            if addr.port() == 0 {
                continue;
            }
            if addr.ip().is_unspecified() {
                if !ports[family].contains(&addr.port()) {
                    ports[family].push(addr.port());
                }
            } else {
                paths.push(addr);
            }
        }
        let Some(provider) = &self.config.interfaces else {
            return paths;
        };
        let Ok(interfaces) = provider() else {
            return paths;
        };
        for interface in interfaces {
            if !interface.up
                || interface.loopback
                || (!self.config.interface_name.is_empty()
                    && interface.name != self.config.interface_name)
                || blacklisted(std::env::consts::OS, &interface.name)
            {
                continue;
            }
            for ip in interface.addresses {
                let ip = ip.to_canonical();
                for &port in &ports[usize::from(ip.is_ipv6())] {
                    paths.push(SocketAddr::new(ip, port));
                }
            }
        }
        paths
    }
}

fn blacklisted(os: &str, name: &str) -> bool {
    let prefixes: &[&str] = match os {
        "linux" => &["lo", "zt", "tun", "tap"],
        "macos" => &["feth", "lo", "zt", "tun", "tap", "utun"],
        "freebsd" => &["lo", "zt"],
        "windows" => return name.to_lowercase().starts_with("zerotier"),
        _ => return false,
    };
    prefixes.iter().any(|prefix| name.starts_with(prefix))
}

fn unmap(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = address
        && let Some(v4) = v6.ip().to_ipv4_mapped()
    {
        return SocketAddr::from((v4, v6.port()));
    }
    address
}

#[cfg(test)]
mod tests {
    use super::{SUPERSEDED, blacklisted};
    use crate::transport::Port;

    #[test]
    fn rejects_a_late_bind_even_after_reusing_the_same_port_number() {
        let old = Port {
            number: 22100,
            generation: 1,
        };
        let mut new = Port {
            number: old.number,
            generation: 2,
        };
        assert_eq!(
            new.confirm(old, old.number).unwrap_err().to_string(),
            SUPERSEDED
        );
        assert_eq!(
            new.confirm(new, 22999).unwrap_err().to_string(),
            "ZeroTier UDP socket bound port 22999 instead of 22100"
        );
        assert_eq!(new.number, 22100);
        assert_eq!(new.generation, 2);
        new.confirm(new, 22100).unwrap();
    }

    #[test]
    fn physical_interface_blacklists_follow_the_host_os() {
        for (platform, name, excluded) in [
            ("linux", "localhost", true),
            ("linux", "tun3", true),
            ("linux", "tap2", true),
            ("linux", "eth0", false),
            ("macos", "feth0", true),
            ("macos", "utun4", true),
            ("freebsd", "zt0", true),
            ("freebsd", "tun4", false),
            ("windows", "ZeroTier One [local]", true),
            ("windows", "zerotier-custom", true),
            ("windows", "Tailscale", false),
            ("android", "tun0", false),
            ("macos", "en0", false),
        ] {
            assert_eq!(blacklisted(platform, name), excluded);
        }
    }
}
