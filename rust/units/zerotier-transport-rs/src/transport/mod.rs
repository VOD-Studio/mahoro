// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::time::Instant;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::tcpfallback::{Policy, Session};
use crate::{Config, Datagram, Dialer, LogLevel, Node, TcpFallbackMode, lock};

mod connected;
mod relay;
mod shared;

const CLOSED: &str = "ZeroTier physical transport is closed";
const NOT_STARTED: &str = "ZeroTier physical transport is not started";
const UDP_BUFFER: usize = 1024 * 1024;

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, CLOSED)
}
fn now() -> std::time::Instant {
    Instant::now().into_std()
}

struct Socket {
    io: Arc<dyn Datagram>,
    stop: CancellationToken,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct Port {
    number: u16,
    generation: u64,
}

struct Peer {
    socket: Arc<Socket>,
    last_used: Instant,
}

struct State {
    closed: bool,
    node: Option<Arc<dyn Node>>,
    ports: [Port; 2],
    shared: [Option<Arc<Socket>>; 4],
    opening: [bool; 4],
    peers: HashMap<SocketAddr, Peer>,
    policy: Policy,
    relay: Option<Arc<Session>>,
    relay_opening: bool,
}

impl State {
    fn active(&self) -> io::Result<&Arc<dyn Node>> {
        if self.closed {
            return Err(closed());
        }
        self.node
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, NOT_STARTED))
    }
}

struct Inner {
    config: Config,
    dialer: Arc<dyn Dialer>,
    state: Mutex<State>,
    stop: CancellationToken,
    // Register tasks under the state lock before close can seal the tracker.
    workers: TaskTracker,
}

/// Workers hold only the inner handle, so dropping the last caller initiates shutdown.
struct Owner(Arc<Inner>);

impl Drop for Owner {
    fn drop(&mut self) {
        let _ = self.0.close();
    }
}

/// Physical transport for one node. All clones refer to the same sockets.
#[derive(Clone)]
pub struct Transport(Arc<Owner>);

impl Transport {
    pub fn new(mut config: Config) -> io::Result<Self> {
        config.validate()?;
        let dialer = config.dialer.take().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "nil ZeroTier physical transport dialer",
            )
        })?;
        let state = State {
            closed: false,
            node: None,
            ports: [
                config.primary_port as u16,
                config.secondary_port.max(0) as u16,
            ]
            .map(|number| Port {
                number,
                generation: 0,
            }),
            shared: Default::default(),
            opening: [false; 4],
            peers: HashMap::new(),
            policy: Policy::new(config.tcp_fallback_mode == TcpFallbackMode::Force),
            relay: None,
            relay_opening: false,
        };
        Ok(Self(Arc::new(Owner(Arc::new(Inner {
            config,
            dialer,
            state: Mutex::new(state),
            stop: CancellationToken::new(),
            workers: TaskTracker::new(),
        })))))
    }

    fn inner(&self) -> &Arc<Inner> {
        &self.0.0
    }

    /// Attach the node once. Unavailable address families are restored in the
    /// background, and connected UDP remains an option when all binds fail.
    pub async fn start(&self, node: Arc<dyn Node>) -> io::Result<()> {
        let inner = self.inner();
        {
            let mut state = lock(&inner.state);
            if state.closed {
                return Err(closed());
            }
            if state.node.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "ZeroTier physical transport is already started",
                ));
            }
            state.node = Some(node);
            state.policy.reset(Some(now()));
        }
        if inner.config.shared_udp && inner.config.tcp_fallback_mode != TcpFallbackMode::Force {
            // If the owner cancels start while binding, release any sockets
            // installed earlier in the same sequence.
            let mut guard = Startup(Some(inner));
            inner.start_shared().await?;
            guard.0 = None;
        }
        Ok(())
    }

    /// Send on one learned path, or every available socket of that family.
    pub async fn send(
        &self,
        local_socket: i64,
        remote: SocketAddr,
        packet: &[u8],
    ) -> io::Result<()> {
        let inner = self.inner();
        let fallback = inner.send_relay(remote, packet);
        if inner.config.tcp_fallback_mode == TcpFallbackMode::Force {
            return fallback.unwrap_or_else(|| Err(relay::unavailable()));
        }
        let direct = inner.send_direct(local_socket, remote, packet).await;
        if matches!(fallback, Some(Ok(()))) {
            Ok(())
        } else {
            direct
        }
    }

    pub fn local_addresses(&self) -> Vec<SocketAddr> {
        self.inner().addresses().map(|(_, addr)| addr).collect()
    }

    pub fn direct_paths(&self) -> Vec<SocketAddr> {
        self.inner().direct_paths()
    }

    /// Retire this transport without waiting for any in-flight node callback.
    pub fn close(&self) -> io::Result<()> {
        self.inner().close()
    }

    /// Call after close, from outside a node callback.
    pub async fn wait(&self) {
        self.inner().workers.wait().await
    }
}

struct Startup<'a>(Option<&'a Inner>);
impl Drop for Startup<'_> {
    fn drop(&mut self) {
        if let Some(inner) = self.0 {
            let _ = inner.close();
        }
    }
}

impl Inner {
    fn close(&self) -> io::Result<()> {
        let (node, shared, peers, relay) = {
            let mut state = lock(&self.state);
            if state.closed {
                return Ok(());
            }
            state.closed = true;
            state.policy.reset(None);
            state.relay_opening = false;
            state.opening = [false; 4];
            (
                state.node.take(),
                std::mem::take(&mut state.shared),
                std::mem::take(&mut state.peers),
                state.relay.take(),
            )
        };
        self.stop.cancel();
        self.workers.close();
        drop((node, shared, peers));
        if let Some(relay) = relay {
            relay.close()?;
        }
        Ok(())
    }

    fn log(&self, level: LogLevel, message: std::fmt::Arguments<'_>) {
        if let Some(log) = &self.config.log {
            log(level, &message.to_string());
        }
    }

    async fn cancellable<T>(
        &self,
        operation: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        tokio::select! {
            biased;
            ()=self.stop.cancelled()=>Err(closed()),
            result=operation=>result,
        }
    }

    fn socket(&self, io: Arc<dyn Datagram>) -> Arc<Socket> {
        if let Err(e) = io.set_read_buffer(UDP_BUFFER) {
            self.log(LogLevel::Debug, format_args!("set UDP receive buffer: {e}"));
        }
        if let Err(e) = io.set_write_buffer(UDP_BUFFER) {
            self.log(LogLevel::Debug, format_args!("set UDP send buffer: {e}"));
        }
        Arc::new(Socket {
            io,
            stop: self.stop.child_token(),
        })
    }

    async fn process(
        &self,
        node: &dyn Node,
        id: i64,
        remote: SocketAddr,
        packet: &[u8],
        received: std::time::Instant,
    ) {
        if let Err(error) = node.process_wire_packet(id, remote, packet, received).await {
            let message = error.to_string();
            if !matches!(
                message.as_str(),
                "ZeroTier node is closed" | "unknown ZeroTier peer" | "invalid ZeroTier packet"
            ) {
                self.log(
                    LogLevel::Debug,
                    format_args!("process wire packet from {remote}: {message}"),
                );
            }
        }
    }
}

impl Socket {
    async fn send(&self, packet: &[u8], remote: SocketAddr) -> io::Result<usize> {
        tokio::select! {
            biased;
            ()=self.stop.cancelled()=>Err(closed()),
            result=self.io.send_to(packet,remote)=>result,
        }
    }
}
