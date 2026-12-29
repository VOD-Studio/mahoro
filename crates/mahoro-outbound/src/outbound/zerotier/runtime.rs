//! A single worker serializes node, IP link and configuration transitions.
//! Dial futures only watch readiness. A caller timing out does not tear down
//! another caller's join, and a retired transport cannot feed its successor.

mod events;

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant};

use mahoro_common::constant::LogLevel;
use mahoro_dns::resolver::{DnsResolver, NameServer};
use mahoro_zerotier::{
    config::Config,
    iplink::{DEFAULT_MTU, Link, MAX_MTU, MIN_MTU},
    node::{COLLISION, Node, Options, PathKey},
    state::Store,
};
use mahoro_zerotier_transport::Transport;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::{config::Profile, device::Device, underlay};
use crate::adapter::{DialContext, PooledDialContext};

const SECOND: Duration = Duration::from_secs(1);
const INBOUND_CAPACITY: usize = 2048;
const COLLISION_RETRY: Duration = Duration::from_secs(30);

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "ZeroTier outbound closed")
}

pub(super) struct Ready {
    pub device: Arc<Device>,
    dns: RwLock<Option<Arc<DnsResolver>>>,
}

impl Ready {
    pub fn resolver(&self) -> Option<Arc<DnsResolver>> {
        self.dns.read().unwrap().clone()
    }
}

#[derive(Clone)]
enum Status {
    Joining,
    Ready(Arc<Ready>),
    Retry(Arc<Retry>),
    Stopped(String),
}

enum Retry {
    Controller(String),
    Login,
    Apply(String),
    Collision { address: u64, until: Instant },
}

impl Retry {
    fn error(&self) -> Option<io::Error> {
        match self {
            Self::Login => None,
            Self::Controller(reason) | Self::Apply(reason) => {
                Some(io::Error::other(reason.clone()))
            }
            Self::Collision { address, .. } => Some(io::Error::other(format!(
                "configured ZeroTier identity {address:010x}: {COLLISION}"
            ))),
        }
    }
}

/// Retired ZeroTier workers currently releasing fixed ports and flushing state.
static RETIRING: LazyLock<StdMutex<Vec<watch::Receiver<bool>>>> = LazyLock::new(Default::default);

struct Running {
    context: PooledDialContext,
    status: watch::Receiver<Status>,
    retry: mpsc::Sender<Arc<Retry>>,
    closed: CancellationToken,
    finished: watch::Receiver<bool>,
    worker: JoinHandle<()>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.closed.cancel();
        if !*self.finished.borrow() {
            let mut retiring = RETIRING
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            retiring.retain(|done| !*done.borrow());
            retiring.push(self.finished.clone());
        }
    }
}

#[derive(Default)]
pub(super) struct Runtime(Mutex<Option<Running>>);

impl Runtime {
    pub async fn ready(
        &self,
        profile: &Arc<Profile>,
        context: &DialContext,
    ) -> io::Result<Arc<Ready>> {
        let mut runtime = self.0.lock().await;
        if let Some(active) = runtime.as_mut()
            && (active.worker.is_finished()
                || active.closed.is_cancelled()
                || !active.context.matches(context))
        {
            active.closed.cancel();
            // Retire bound ports and persisted identity state before starting
            // a new generation, even when an earlier waiter was cancelled.
            let _ = (&mut active.worker).await;
            *runtime = None;
        }
        let pending = runtime.is_none();
        let running = runtime.get_or_insert_with(|| Running::start(profile.clone(), context));
        let mut status = running.status.clone();
        let retry = running.retry.clone();
        drop(runtime);
        let current = status.borrow_and_update().clone();
        let mut retrying = false;
        if !pending && let Status::Retry(token) = current {
            if let Retry::Collision { address, until } = token.as_ref()
                && let Some(wait) = until.checked_duration_since(Instant::now())
            {
                let seconds = wait.as_secs_f64().round().max(1.0) as u64;
                return Err(io::Error::other(format!(
                    "configured ZeroTier identity {address:010x} can retry in {seconds}s: {COLLISION}"
                )));
            }
            // All concurrent dials carry the same token. A late retry cannot
            // refresh a new configuration or supersede a newer denial.
            retry.send(token).await.map_err(|_| closed())?;
            retrying = true;
        }
        loop {
            if retrying {
                status.changed().await.map_err(|_| closed())?;
            }
            match status.borrow_and_update().clone() {
                Status::Ready(stack) => return Ok(stack),
                Status::Stopped(error) => return Err(io::Error::other(error)),
                Status::Retry(token) => {
                    if let Some(error) = token.error() {
                        return Err(error);
                    }
                }
                Status::Joining => {}
            }
            retrying = true;
        }
    }
}

impl Running {
    fn start(profile: Arc<Profile>, context: &DialContext) -> Self {
        let (status, observer) = watch::channel(Status::Joining);
        let (retry, receive) = mpsc::channel(1);
        let (finished, done) = watch::channel(false);
        let closed = CancellationToken::new();
        let ipv6_timeout = context.resolver.ipv6_timeout();
        let context = PooledDialContext::new(context);
        let worker = Worker {
            profile,
            ipv6_timeout,
            context: context.clone(),
            closed: closed.clone(),
            finished,
            status,
            retry: receive,
            last_failure: String::new(),
        };
        Self {
            context,
            status: observer,
            retry,
            closed,
            finished: done,
            worker: tokio::spawn(worker.run()),
        }
    }
}

struct Datagram {
    path: PathKey,
    data: Vec<u8>,
    at: Instant,
}

struct Input {
    packets: mpsc::Sender<Datagram>,
    online: AtomicBool,
}

#[async_trait::async_trait]
impl mahoro_zerotier_transport::Node for Input {
    fn online(&self) -> bool {
        self.online.load(Ordering::Relaxed)
    }
    async fn process_wire_packet(
        &self,
        local_socket: i64,
        endpoint: SocketAddr,
        packet: &[u8],
        at: Instant,
    ) -> io::Result<()> {
        let slot = self.packets.reserve().await.map_err(|_| closed())?;
        slot.send(Datagram {
            path: PathKey {
                local_socket,
                endpoint,
            },
            data: packet.to_vec(),
            at,
        });
        Ok(())
    }
}

struct Worker {
    profile: Arc<Profile>,
    ipv6_timeout: Duration,
    context: PooledDialContext,
    closed: CancellationToken,
    finished: watch::Sender<bool>,
    status: watch::Sender<Status>,
    retry: mpsc::Receiver<Arc<Retry>>,
    last_failure: String,
}

struct Generation {
    node: Node,
    link: Link,
    wire: Transport,
    active: Option<Active>,
}

struct Active {
    config: Config,
    stack: Arc<Ready>,
    output: mpsc::Receiver<Vec<u8>>,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.stack.device.close();
    }
}

impl Worker {
    fn log(&self, level: LogLevel, message: impl std::fmt::Display) {
        self.context.log(
            level,
            format!("[ZeroTier]({}) {message}", self.profile.name),
        );
    }

    fn transport(&self) -> io::Result<Transport> {
        let mut config = self.profile.transport.clone();
        config.dialer = Some(underlay::dialer(
            &self.context.context(),
            Some(config.interface_name.clone()),
            self.profile.routing_mark,
            self.profile.preference,
        ));
        config.interfaces = Some(Arc::new(underlay::interfaces));
        let context = self.context.clone();
        let name = self.profile.name.clone();
        config.log = Some(Arc::new(move |level, message| {
            let level = if level == mahoro_zerotier_transport::LogLevel::Info {
                LogLevel::Info
            } else {
                LogLevel::Debug
            };
            context.log(level, format!("[ZeroTier]({name}) {message}"));
        }));
        Transport::new(config)
    }

    async fn initialize(&self) -> io::Result<Generation> {
        let wire = self.transport()?;
        let profile = self.profile.clone();
        let node = tokio::task::spawn_blocking(move || {
            let paths = wire.clone();
            let node = Node::new(Options {
                identity: profile.identity.clone(),
                store: Store::file(profile.state_dir.clone())?,
                planet: profile.planet.clone(),
                orbits: profile.orbits.clone(),
                physical_mtu: profile.physical_mtu,
                encrypted_hello: profile.encrypted_hello,
                low_bandwidth: profile.low_bandwidth,
                remote_trace_target: profile.remote_trace_target,
                remote_trace_level: profile.remote_trace_level,
                direct_paths: Some(Arc::new(move || paths.direct_paths())),
                ..Default::default()
            })?;
            let link = Link::new(profile.network_id, node.address())?;
            Ok::<_, String>(Generation {
                node,
                link,
                wire,
                active: None,
            })
        })
        .await?;
        node.map_err(io::Error::other)
    }

    async fn run(mut self) {
        if let Err(error) = self.supervise().await {
            self.status.send_replace(Status::Stopped(error.to_string()));
        }
        let _ = self.finished.send(true);
    }

    async fn wait_for_retiring(&self) {
        let pending: Vec<_> = {
            let mut retiring = RETIRING
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            retiring.retain(|done| !*done.borrow());
            retiring.clone()
        };
        for mut done in pending {
            tokio::select! {
                biased;
                _ = self.closed.cancelled() => return,
                _ = done.wait_for(|&stopped| stopped) => {}
            }
        }
    }

    async fn supervise(&mut self) -> io::Result<()> {
        self.wait_for_retiring().await;
        while !self.closed.is_cancelled() {
            let mut state = self.initialize().await?;
            let address = state.node.address();
            let (packets, incoming) = mpsc::channel(INBOUND_CAPACITY);
            let input = Arc::new(Input {
                packets,
                online: AtomicBool::new(false),
            });
            let cancelled = self.closed.clone();
            let outcome = tokio::select! {
                biased;
                _ = cancelled.cancelled() => Ok(()),
                result = self.serve(&mut state, input, incoming) => result,
            };
            // The receive channel is dropped before waiting for transport
            // callbacks, including callbacks blocked behind a full queue.
            state.active = None;
            let _ = state.wire.close();
            state.wire.wait().await;
            state.node.save();
            self.log(
                LogLevel::Debug,
                format_args!("node {address:010x} shut down"),
            );
            outcome?;
            if self.closed.is_cancelled() {
                return Ok(());
            }
            // The only normal exit from serve is an identity collision.
            if self.profile.identity.is_some() {
                let token = Arc::new(Retry::Collision {
                    address,
                    until: Instant::now() + COLLISION_RETRY,
                });
                self.status.send_replace(Status::Retry(token.clone()));
                self.log(LogLevel::Warning, format_args!("configured ZeroTier identity {address:010x}: {COLLISION}; the next use can retry in 30s"));
                loop {
                    tokio::select! {
                        _ = self.closed.cancelled() => return Ok(()),
                        item = self.retry.recv() => match item {
                            Some(request) if Arc::ptr_eq(&request, &token) => break,
                            None => return Ok(()),
                            _ => {}
                        }
                    }
                }
            } else {
                state.node.rotate_identity().map_err(|error| {
                    io::Error::other(format!("unable to rotate collided identity: {error}"))
                })?;
                self.log(
                    LogLevel::Warning,
                    format_args!(
                        "node {address:010x} has an identity collision; generating a new identity"
                    ),
                );
            }
            self.status.send_replace(Status::Joining);
        }
        Ok(())
    }

    async fn serve(
        &mut self,
        state: &mut Generation,
        input: Arc<Input>,
        mut incoming: mpsc::Receiver<Datagram>,
    ) -> io::Result<()> {
        state.wire.start(input.clone()).await?;
        let id = self.profile.network_id;
        let address = state.node.address();
        if mahoro_zerotier::is_ad_hoc(id) {
            self.log(
                LogLevel::Info,
                format_args!("node {address:010x} initialized"),
            );
        } else {
            self.log(
                LogLevel::Info,
                format_args!(
                    "node {address:010x} initialized; authorize this ID on network {id:016x}"
                ),
            );
        }
        state.node.join(id).map_err(io::Error::other)?;
        let mut deadline = Instant::now();
        loop {
            if self.process_events(state, &input).await.is_break() {
                self.status.send_replace(Status::Joining);
                return Ok(());
            }
            tokio::select! {
                Some(packet) = incoming.recv() => {
                    let _ = state.node.process(packet.path, packet.data, packet.at);
                }
                packet = async { state.active.as_mut().unwrap().output.recv().await }, if state.active.is_some() => {
                    if let Some(data) = packet {
                        if let Err(error) = state.link.write_packet(&data, &mut state.node) {
                            self.log(LogLevel::Debug, format_args!("send IP packet: {error}"));
                        }
                    } else {
                        self.apply_failed(state, "ZeroTier stack read failed: closed".into());
                    }
                }
                Some(request) = self.retry.recv() => {
                    let current = matches!(&*self.status.borrow(), Status::Retry(token) if Arc::ptr_eq(token, &request));
                    if current {
                        self.status.send_replace(Status::Joining);
                        if matches!(request.as_ref(), Retry::Apply(_)) && let Some(config) = state.node.config().cloned() {
                            self.configure(state, config);
                        }
                        if state.active.is_none() && let Err(error) = state.node.refresh() {
                            self.fail(state, Retry::Controller(format!("refresh network configuration: {error}")));
                        }
                    }
                }
                _ = tokio::time::sleep_until(deadline.into()) => {
                    let now = Instant::now();
                    deadline = now + state.node.tick(now).min(SECOND);
                    if state.active.is_some()
                        && let Err(error) = state.link.process_background_tasks(now, &mut state.node) {
                        self.log(LogLevel::Debug, format_args!("IP link: {error}"));
                    }
                }
            }
        }
    }
}

impl Profile {
    fn effective_mtu(&self, mtu: u32) -> u32 {
        let value = if mtu == 0 {
            DEFAULT_MTU
        } else {
            mtu.clamp(MIN_MTU, MAX_MTU)
        };
        if self.mtu == 0 {
            value
        } else {
            value.min(self.mtu)
        }
    }

    fn resolver(
        &self,
        config: &Config,
        device: &Arc<Device>,
        ipv6_timeout: Duration,
    ) -> io::Result<Option<Arc<DnsResolver>>> {
        if !self.remote_dns {
            return Ok(None);
        }
        let controller;
        let nameservers = if self.nameservers.is_empty() {
            let servers = config
                .dns_servers
                .iter()
                .map(|server| {
                    if server.port() == 0 {
                        server.ip().to_string()
                    } else {
                        server.to_string()
                    }
                })
                .collect::<Vec<_>>();
            controller = NameServer::parse_list(servers.iter().map(String::as_str), false)
                .map_err(|error| {
                    io::Error::other(format!("parse ZeroTier controller DNS servers: {error}"))
                })?;
            &controller
        } else {
            &self.nameservers
        };
        if nameservers.is_empty() {
            return Ok(None);
        }
        let ipv6 = config
            .link
            .assigned
            .iter()
            .any(|network| network.addr().is_ipv6());
        device
            .resolver(nameservers, ipv6, ipv6_timeout)
            .map(|dns| Some(Arc::new(dns)))
    }
}
