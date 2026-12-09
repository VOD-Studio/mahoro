//! Source socket registration for the direct outbound's loopback detector.

#[derive(Debug)]
pub struct LoopbackRejection(pub String);

impl std::fmt::Display for LoopbackRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "reject loopback connection to: {}", self.0)
    }
}

impl std::error::Error for LoopbackRejection {}

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::hash::Hash;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};

use network_interface::{NetworkInterface, NetworkInterfaceConfig};
use tokio::sync::watch;

#[derive(Debug)]
struct ActiveSockets<K>(Arc<Mutex<HashMap<K, usize>>>);

impl<K: Copy + Eq + Hash> ActiveSockets<K> {
    fn new() -> Self {
        Self(Arc::default())
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<K, usize>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn register(&self, key: K) -> LoopbackRegistration<K> {
        *self.lock().entry(key).or_default() += 1;
        LoopbackRegistration {
            active: Self(self.0.clone()),
            key,
        }
    }
}

/// Removes a socket's registration when the owning connection closes.
pub struct LoopbackRegistration<K: Copy + Eq + Hash> {
    active: ActiveSockets<K>,
    key: K,
}

impl<K: Copy + Eq + Hash> Drop for LoopbackRegistration<K> {
    fn drop(&mut self) {
        let mut active = self.active.lock();
        if let Entry::Occupied(mut entry) = active.entry(self.key) {
            if *entry.get() == 1 {
                entry.remove();
            } else {
                *entry.get_mut() -= 1;
            }
        }
    }
}

/// Detects traffic reentering a direct adapter from one of its own sockets.
#[derive(Debug)]
pub struct LoopbackDetector {
    tcp: ActiveSockets<SocketAddr>,
    udp: ActiveSockets<u16>,
    pending_tcp: Mutex<HashMap<SocketAddr, PendingDial>>,
}

#[derive(Debug)]
struct PendingDial {
    count: usize,
    completion: Option<watch::Sender<()>>,
}

/// Marks destination addresses until the dial has failed or registered its source socket.
pub struct PendingTcp<'a> {
    detector: &'a LoopbackDetector,
    targets: &'a [SocketAddr],
}

impl Drop for PendingTcp<'_> {
    fn drop(&mut self) {
        let mut pending = self.detector.pending_tcp();
        for &target in self.targets {
            if let Entry::Occupied(mut entry) = pending.entry(canonical_addr(target)) {
                if entry.get().count == 1 {
                    // Dropping the sender releases receivers waiting for this dial.
                    entry.remove();
                } else {
                    entry.get_mut().count -= 1;
                }
            }
        }
    }
}

impl LoopbackDetector {
    /// Creates a detector unless disabled by the reference environment setting or CMFA.
    #[must_use]
    pub fn from_environment() -> Option<Self> {
        let disabled = std::env::var("DISABLE_LOOPBACK_DETECTOR")
            .ok()
            .is_some_and(|value| {
                matches!(value.as_str(), "1" | "t" | "T" | "true" | "TRUE" | "True")
            });
        (!cfg!(feature = "android-cmfa") && !disabled).then(|| Self {
            tcp: ActiveSockets::new(),
            udp: ActiveSockets::new(),
            pending_tcp: Mutex::default(),
        })
    }

    fn pending_tcp(&self) -> MutexGuard<'_, HashMap<SocketAddr, PendingDial>> {
        self.pending_tcp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn begin_tcp<'a>(&'a self, targets: &'a [SocketAddr]) -> PendingTcp<'a> {
        let mut pending = self.pending_tcp();
        for &target in targets {
            pending
                .entry(canonical_addr(target))
                .or_insert_with(|| PendingDial {
                    count: 0,
                    completion: None,
                })
                .count += 1;
        }
        PendingTcp {
            detector: self,
            targets,
        }
    }

    pub async fn is_tcp_loopback(
        &self,
        source: SocketAddr,
        inbound: Option<SocketAddr>,
    ) -> io::Result<bool> {
        let source = canonical_addr(source);
        if self.tcp.lock().contains_key(&source) {
            return Ok(true);
        }
        let completion = inbound.and_then(|inbound| {
            self.pending_tcp()
                .get_mut(&canonical_addr(inbound))
                .map(|dial| {
                    dial.completion
                        .get_or_insert_with(|| watch::Sender::new(()))
                        .subscribe()
                })
        });
        // The listener can accept before the outbound connect task resumes.
        // Wait only when a local peer arrived at a destination we are dialing.
        if let Some(mut completion) = completion
            && is_local_ip(source.ip())?
        {
            let _ = completion.changed().await;
        }
        Ok(self.tcp.lock().contains_key(&source))
    }

    pub fn is_udp_loopback(&self, source: SocketAddr) -> io::Result<bool> {
        if !self.udp.lock().contains_key(&source.port()) {
            return Ok(false);
        }
        // Datagram listeners can bind a wildcard address. A matching port
        // belongs to us only when the sender used a locally assigned address.
        is_local_ip(source.ip().to_canonical())
    }

    pub fn register_tcp(&self, addr: SocketAddr) -> LoopbackRegistration<SocketAddr> {
        self.tcp.register(canonical_addr(addr))
    }

    pub fn register_udp(&self, port: u16) -> LoopbackRegistration<u16> {
        self.udp.register(port)
    }
}

fn is_local_ip(ip: IpAddr) -> io::Result<bool> {
    if ip.is_loopback() {
        return Ok(true);
    }
    let interfaces = NetworkInterface::show().map_err(io::Error::other)?;
    Ok(interfaces
        .into_iter()
        .flat_map(|interface| interface.addr)
        .any(|address| address.ip().to_canonical() == ip))
}

fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

#[cfg(test)]
mod tests {
    use super::{ActiveSockets, LoopbackDetector, Mutex};

    #[tokio::test]
    async fn early_accept_waits_for_socket_registration() {
        let detector = LoopbackDetector {
            tcp: ActiveSockets::new(),
            udp: ActiveSockets::new(),
            pending_tcp: Mutex::default(),
        };
        let source = "127.0.0.1:12345".parse().unwrap();
        let inbound = "127.0.0.1:54321".parse().unwrap();
        let targets = [inbound];
        let pending = detector.begin_tcp(&targets);
        let check = detector.is_tcp_loopback(source, Some(inbound));
        tokio::pin!(check);
        tokio::select! {
            biased;
            _ = &mut check => panic!("accept completed before socket registration"),
            () = tokio::task::yield_now() => {}
        }
        let registration = detector.register_tcp(source);
        drop(pending);
        assert!(check.await.unwrap());
        drop(registration);
        assert!(
            !detector
                .is_tcp_loopback(source, Some(inbound))
                .await
                .unwrap()
        );
    }
}
