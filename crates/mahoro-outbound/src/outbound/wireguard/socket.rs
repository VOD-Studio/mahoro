//! WireGuard UDP transport over Mahoro's direct or named upstream dialer.

use std::future::pending;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use gotatun::packet::{Packet, PacketBufPool};
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use mahoro_common::backoff::Backoff;
use mahoro_net::dialer::DialOptions;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::adapter::{DatagramSocket, DialContext, PooledDialContext};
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

pub(super) struct Transport {
    context: PooledDialContext,
    endpoints: Vec<(SocketAddr, [u8; 3])>,
    options: DialOptions,
    backoff: Arc<BindBackoff>,
}

impl Transport {
    pub(super) fn new(
        context: &DialContext,
        endpoints: Vec<(SocketAddr, [u8; 3])>,
        options: DialOptions,
        backoff: Arc<BindBackoff>,
    ) -> Self {
        Self {
            context: PooledDialContext::new(context),
            endpoints,
            options,
            backoff,
        }
    }

    async fn open(&self, local: SocketAddr) -> io::Result<(Sender, Receiver)> {
        let context = self.context.context();
        let endpoints: Vec<_> = self
            .endpoints
            .iter()
            .copied()
            .filter(|(peer, _)| peer.is_ipv4() == local.is_ipv4())
            .collect();
        let endpoints: Arc<[(SocketAddr, [u8; 3])]> = endpoints.into();
        if endpoints.is_empty() {
            return Ok((
                Sender {
                    direct: None,
                    relays: Arc::from([]),
                    endpoints,
                    local: None,
                },
                Receiver {
                    input: None,
                    _workers: JoinSet::new(),
                },
            ));
        }
        let (tx, rx) = mpsc::channel(QUEUE);
        let mut workers = JoinSet::new();
        let mut sender = Sender {
            direct: None,
            relays: Arc::from([]),
            endpoints,
            local: None,
        };
        let mut relays = Vec::new();
        if context.has_upstream_proxy() {
            for &(endpoint, _) in sender.endpoints.iter() {
                let socket = context
                    .dial_datagram_via_proxy(endpoint)
                    .await?
                    .ok_or_else(|| {
                        io::Error::other("WireGuard upstream did not open a UDP relay")
                    })?;
                let socket = Arc::<dyn DatagramSocket>::from(socket);
                workers.spawn(receive(socket.clone(), tx.clone(), Some(endpoint)));
                relays.push((endpoint, socket));
            }
            sender.relays = relays.into();
        } else {
            let socket = context.dialer.bind_udp(local, Some(&self.options))?;
            sender.local = Some(socket.local_addr()?);
            let socket = Arc::new(DirectDatagram {
                socket,
                dual_stack: false,
                _registration: None,
            });
            let peer = (self.endpoints.len() == 1).then_some(sender.endpoints[0].0);
            workers.spawn(receive(socket.clone(), tx, peer));
            sender.direct = Some(socket);
        }
        Ok((
            sender,
            Receiver {
                input: Some(rx),
                _workers: workers,
            },
        ))
    }
}

type Sides = ((Sender, Receiver), (Sender, Receiver));

impl UdpTransportFactory for Transport {
    type SendV4 = Sender;
    type SendV6 = Sender;
    type RecvV4 = Receiver;
    type RecvV6 = Receiver;

    async fn bind(&mut self, params: &UdpTransportFactoryParams) -> io::Result<Sides> {
        self.backoff.wait().await;
        let result = async {
            let v4 = self
                .open(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    params.port,
                ))
                .await?;
            let v6 = self
                .open(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    params.port,
                ))
                .await?;
            Ok((v4, v6))
        }
        .await;
        self.backoff.record(result.is_ok());
        result
    }
}

#[derive(Clone)]
pub(super) struct Sender {
    direct: Option<Arc<DirectDatagram>>,
    relays: Arc<[(SocketAddr, Arc<dyn DatagramSocket>)]>,
    endpoints: Arc<[(SocketAddr, [u8; 3])]>,
    local: Option<SocketAddr>,
}

impl UdpSend for Sender {
    type SendManyBuf = ();

    async fn send_to(&self, mut packet: Packet, destination: SocketAddr) -> io::Result<()> {
        if let Some((_, reserved)) = self.endpoints.iter().find(|(peer, _)| *peer == destination)
            && let Some(field) = packet.get_mut(1..4)
        {
            field.copy_from_slice(reserved);
        }
        if let Some(socket) = &self.direct {
            socket.send_to(&packet, destination).await?;
        } else {
            let (_, socket) = self
                .relays
                .iter()
                .find(|(peer, _)| *peer == destination)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "WireGuard relay has no route to peer",
                    )
                })?;
            socket.send_to(&packet, destination).await?;
        }
        Ok(())
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(self.local)
    }
}

type Incoming = io::Result<(Packet, SocketAddr)>;

pub(super) struct Receiver {
    input: Option<mpsc::Receiver<Incoming>>,
    _workers: JoinSet<()>,
}

impl UdpRecv for Receiver {
    type RecvManyBuf = ();

    async fn recv_from(&mut self, _: &mut PacketBufPool) -> Incoming {
        match &mut self.input {
            Some(input) => input
                .recv()
                .await
                .unwrap_or_else(|| Err(io::ErrorKind::BrokenPipe.into())),
            None => pending().await,
        }
    }
}

async fn receive(
    socket: Arc<dyn DatagramSocket>,
    out: mpsc::Sender<Incoming>,
    endpoint: Option<SocketAddr>,
) {
    let mut buffer = vec![0; 65_535];
    loop {
        match socket.recv_from(&mut buffer).await {
            Ok((size, source)) if endpoint.is_none_or(|endpoint| endpoint == source) => {
                let Some(field) = buffer[..size].get_mut(1..4) else {
                    continue;
                };
                field.fill(0);
                if out
                    .send(Ok((Packet::copy_from(&buffer[..size]), source)))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Ok(_) => {}
            Err(error) => {
                let _ = out.send(Err(error)).await;
                break;
            }
        }
    }
}
