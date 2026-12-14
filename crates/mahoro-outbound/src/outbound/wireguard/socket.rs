//! WireGuard UDP transport over Mahoro's direct or named upstream dialer.

use mahoro_common::atomic::AtomicU64;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use gotatun::packet::{Packet, PacketBufPool};
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use mahoro_common::backoff::Backoff;
use mahoro_net::dialer::DialOptions;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;

use crate::adapter::{BoxFuture, DatagramSocket, DialContext, PooledDialContext};
use crate::outbound::DirectDatagram;

const QUEUE: usize = 128;

#[derive(Default)]
pub(super) struct BindBackoff {
    failures: AtomicU32,
    delays: AtomicU32,
}

impl BindBackoff {
    async fn wait(&self) {
        if self.failures.load(Ordering::Relaxed) > 10 {
            let delay = self.delays.fetch_add(1, Ordering::Relaxed);
            let backoff = Backoff::new(Duration::from_millis(10), Duration::from_secs(1), true);
            tokio::time::sleep(backoff.for_attempt(delay)).await;
        }
    }

    fn record(&self, succeeded: bool) {
        if succeeded {
            self.failures.store(0, Ordering::Relaxed);
            self.delays.store(0, Ordering::Relaxed);
        } else {
            self.failures.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(super) type Endpoint = (SocketAddr, [u8; 3]);

#[derive(Clone)]
pub(super) struct Transport {
    state: Arc<TransportState>,
}

struct TransportState {
    context: PooledDialContext,
    initial_endpoints: Vec<Endpoint>,
    options: DialOptions,
    backoff: Arc<BindBackoff>,
    wireguard_reserved: Option<[u8; 3]>,
    binding: RwLock<Option<Arc<Binding>>>,
    next_generation: AtomicU64,
}

impl Transport {
    pub(super) fn new(
        context: &DialContext,
        endpoints: Vec<Endpoint>,
        options: DialOptions,
        backoff: Arc<BindBackoff>,
        wireguard_reserved: Option<[u8; 3]>,
    ) -> Self {
        Self {
            state: Arc::new(TransportState {
                context: PooledDialContext::new(context),
                initial_endpoints: endpoints,
                options,
                backoff,
                wireguard_reserved,
                binding: RwLock::default(),
                next_generation: AtomicU64::default(),
            }),
        }
    }

    pub(super) fn current(&self) -> io::Result<Arc<Binding>> {
        self.state
            .binding
            .read()
            .unwrap()
            .clone()
            .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }

    pub(super) fn endpoints(&self) -> io::Result<Vec<Endpoint>> {
        Ok(self.current()?.endpoints.clone())
    }

    pub(super) async fn prepare_refresh(&self, endpoints: Vec<Endpoint>) -> io::Result<Binding> {
        let binding = self.current()?;
        self.prepare(endpoints, binding.input.clone(), binding.port)
            .await
    }

    pub(super) fn install(&self, binding: Binding) {
        *self.state.binding.write().unwrap() = Some(Arc::new(binding));
    }

    pub(super) async fn open(&self, port: u16) -> io::Result<[Receiver; 2]> {
        let endpoints = self
            .endpoints()
            .unwrap_or_else(|_| self.state.initial_endpoints.clone());
        let (tx4, rx4) = mpsc::channel(QUEUE);
        let (tx6, rx6) = mpsc::channel(QUEUE);
        let binding = self.prepare(endpoints, [tx4, tx6], port).await?;
        self.install(binding);
        Ok([rx4, rx6].map(|input| Receiver {
            transport: self.clone(),
            input,
        }))
    }

    pub(super) async fn rebind(&self) -> io::Result<()> {
        let current = self.current()?;
        let replacement = self
            .prepare(
                current.endpoints.clone(),
                current.input.clone(),
                current.port,
            )
            .await?;
        // An endpoint refresh may have installed a new binding during the dial.
        let mut active = self.state.binding.write().unwrap();
        if active
            .as_ref()
            .is_some_and(|binding| Arc::ptr_eq(binding, &current))
        {
            *active = Some(Arc::new(replacement));
        }
        Ok(())
    }

    async fn prepare(
        &self,
        endpoints: Vec<Endpoint>,
        input: [mpsc::Sender<Incoming>; 2],
        port: u16,
    ) -> io::Result<Binding> {
        self.state.backoff.wait().await;
        let generation = self.state.next_generation.fetch_add(1, Ordering::Relaxed);
        let result = async {
            let mut workers = JoinSet::new();
            let mut sides = [Sockets::default(), Sockets::default()];
            let context = self.state.context.context();
            let clear_reserved = self.state.wireguard_reserved.is_some();
            for (index, ip) in [
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ]
            .into_iter()
            .enumerate()
            {
                let local = SocketAddr::new(ip, port);
                let out = &input[index];
                let side = &mut sides[index];
                let peers: Vec<_> = endpoints
                    .iter()
                    .map(|(peer, _)| *peer)
                    .filter(|peer| peer.is_ipv4() == ip.is_ipv4())
                    .collect();
                if peers.is_empty() {
                    continue;
                }
                if context.has_upstream_proxy() {
                    for peer in peers {
                        let socket = open_relay(&context, peer).await?;
                        let relay = Arc::new(NamedRelay {
                            context: self.state.context.clone(),
                            peer,
                            socket: RwLock::new(Some(socket)),
                            retired: Notify::new(),
                            backoff: BindBackoff::default(),
                        });
                        workers.spawn(receive(
                            relay.clone(),
                            out.clone(),
                            generation,
                            Some(peer),
                            clear_reserved,
                        ));
                        side.relays.push((peer, relay));
                    }
                } else {
                    let peer = (endpoints.len() == 1).then_some(peers[0]);
                    let socket = match peer {
                        Some(peer) => context.dialer.bind_udp_for_dial(
                            local,
                            peer,
                            Some(&self.state.options),
                        )?,
                        None => context.dialer.bind_udp(local, Some(&self.state.options))?,
                    };
                    side.local = Some(socket.local_addr()?);
                    let socket = Arc::new(DirectDatagram {
                        socket,
                        dual_stack: false,
                        _registration: None,
                    });
                    workers.spawn(receive(
                        socket.clone(),
                        out.clone(),
                        generation,
                        peer,
                        clear_reserved,
                    ));
                    side.direct = Some(socket);
                }
            }
            Ok(Binding {
                generation,
                port,
                input,
                endpoints,
                sides,
                _workers: workers,
            })
        };
        let result = result.await;
        self.state.backoff.record(result.is_ok());
        result
    }
}

pub(super) struct Binding {
    generation: u64,
    port: u16,
    input: [mpsc::Sender<Incoming>; 2],
    endpoints: Vec<Endpoint>,
    sides: [Sockets; 2],
    _workers: JoinSet<()>,
}

impl Binding {
    pub(super) fn endpoint(&self, index: usize) -> SocketAddr {
        self.endpoints[index].0
    }

    pub(super) async fn send(&self, packet: &[u8], destination: SocketAddr) -> io::Result<()> {
        let side = &self.sides[usize::from(destination.is_ipv6())];
        if let Some(socket) = &side.direct {
            socket.send_to(packet, destination).await?;
        } else if let Some((_, socket)) = side.relays.iter().find(|(peer, _)| *peer == destination)
        {
            socket.send_to(packet, destination).await?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Sockets {
    direct: Option<Arc<DirectDatagram>>,
    relays: Vec<(SocketAddr, Arc<NamedRelay>)>,
    local: Option<SocketAddr>,
}

type Sides = ((Sender, Receiver), (Sender, Receiver));

impl UdpTransportFactory for Transport {
    type SendV4 = Sender;
    type SendV6 = Sender;
    type RecvV4 = Receiver;
    type RecvV6 = Receiver;

    async fn bind(&mut self, params: &UdpTransportFactoryParams) -> io::Result<Sides> {
        let [rx4, rx6] = self.open(params.port).await?;
        let side = |index, recv| {
            (
                Sender {
                    transport: self.clone(),
                    index,
                },
                recv,
            )
        };
        Ok((side(0, rx4), side(1, rx6)))
    }
}

#[derive(Clone)]
pub(super) struct Sender {
    transport: Transport,
    index: usize,
}

impl UdpSend for Sender {
    type SendManyBuf = ();

    async fn send_to(&self, mut packet: Packet, destination: SocketAddr) -> io::Result<()> {
        let binding = self.transport.current()?;
        if let Some(default) = self.transport.state.wireguard_reserved
            && let Some(field) = packet.get_mut(1..4)
        {
            let reserved = binding
                .endpoints
                .iter()
                .find(|(peer, _)| *peer == destination)
                .map_or(default, |(_, reserved)| *reserved);
            field.copy_from_slice(&reserved);
        }
        binding.send(&packet, destination).await
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(self.transport.current()?.sides[self.index].local)
    }
}

async fn open_relay(
    context: &DialContext,
    peer: SocketAddr,
) -> io::Result<Arc<dyn DatagramSocket>> {
    context
        .dial_datagram_via_proxy(peer)
        .await?
        .map(Arc::from)
        .ok_or_else(|| io::Error::other("WireGuard upstream did not open a UDP relay"))
}

struct NamedRelay {
    context: PooledDialContext,
    peer: SocketAddr,
    socket: RwLock<Option<Arc<dyn DatagramSocket>>>,
    retired: Notify,
    backoff: BindBackoff,
}

impl NamedRelay {
    fn socket(&self) -> Option<Arc<dyn DatagramSocket>> {
        self.socket.read().unwrap().clone()
    }

    fn retire(&self, old: &Arc<dyn DatagramSocket>) {
        let mut current = self.socket.write().unwrap();
        if current
            .as_ref()
            .is_some_and(|socket| Arc::ptr_eq(socket, old))
        {
            *current = None;
            self.retired.notify_one();
        }
    }

    // Only the receive worker establishes replacements, so at most one association is opened.
    async fn reconnect(&self) -> Arc<dyn DatagramSocket> {
        loop {
            self.backoff.wait().await;
            match open_relay(&self.context.context(), self.peer).await {
                Ok(socket) => {
                    self.backoff.record(true);
                    *self.socket.write().unwrap() = Some(socket.clone());
                    return socket;
                }
                Err(error) => {
                    self.backoff.record(false);
                    tracing::debug!(peer = %self.peer, %error, "WireGuard upstream reconnect failed");
                }
            }
        }
    }
}

impl DatagramSocket for NamedRelay {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if let Some(socket) = self.socket()
                && socket.send_to(payload, target).await.is_err()
            {
                self.retire(&socket);
            }
            // A packet lost during recovery must not stop GotaTun's device send loop.
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            loop {
                let socket = match self.socket() {
                    Some(socket) => socket,
                    None => self.reconnect().await,
                };
                tokio::select! {
                    biased;
                    () = self.retired.notified() => {},
                    received = socket.recv_from(buffer) => match received {
                        Ok(received) => return Ok(received),
                        Err(_) => self.retire(&socket),
                    },
                }
            }
        })
    }
}

type Received = io::Result<(Packet, SocketAddr)>;
type Incoming = (u64, Received);

pub(super) struct Receiver {
    transport: Transport,
    input: mpsc::Receiver<Incoming>,
}

impl Receiver {
    pub(super) async fn receive(&mut self) -> Received {
        while let Some((generation, received)) = self.input.recv().await {
            if self.transport.current()?.generation == generation {
                return received;
            }
        }
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

impl UdpRecv for Receiver {
    type RecvManyBuf = ();

    async fn recv_from(&mut self, _: &mut PacketBufPool) -> Received {
        self.receive().await
    }
}

async fn receive(
    socket: Arc<dyn DatagramSocket>,
    out: mpsc::Sender<Incoming>,
    generation: u64,
    endpoint: Option<SocketAddr>,
    clear_reserved: bool,
) {
    let mut buffer = vec![0; 65_535];
    loop {
        match socket.recv_from(&mut buffer).await {
            Ok((size, source)) if endpoint.is_none_or(|endpoint| endpoint == source) => {
                if clear_reserved {
                    let Some(field) = buffer[..size].get_mut(1..4) else {
                        continue;
                    };
                    field.fill(0);
                }
                if out
                    .send((generation, Ok((Packet::copy_from(&buffer[..size]), source))))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Ok(_) => {}
            Err(error) => {
                let _ = out.send((generation, Err(error))).await;
                break;
            }
        }
    }
}
