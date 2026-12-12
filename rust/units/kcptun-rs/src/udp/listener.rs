use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, OnceLock};

use tokio::net::UdpSocket;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{AbortHandle, Id, JoinError, JoinHandle, JoinSet};

use super::{KcpStream, PacketIo, UdpStreamOptions, copy_error};
use crate::carrier::PacketSession;
use crate::fec::{Packet, Shard};
use crate::packet::{MAX_UDP_MTU, PacketEnvelope};
use crate::wire::Segment;

const ACCEPT_BACKLOG: usize = 128;
const DATAGRAM_BACKLOG: usize = 128;

/// Dispatches KCP sessions on one owned UDP socket.
pub struct KcpListener {
    local: SocketAddr,
    accepted: mpsc::Receiver<(KcpStream, SocketAddr)>,
    stop: Option<oneshot::Sender<()>>,
    driver: JoinHandle<()>,
    terminal: Arc<OnceLock<Arc<io::Error>>>,
}

impl KcpListener {
    /// Start a bounded listener on an unconnected Tokio UDP socket.
    /// The factory configures each new conversation using the listener envelope.
    pub fn start(
        socket: UdpSocket,
        envelope: PacketEnvelope,
        max_sessions: NonZeroUsize,
        options: UdpStreamOptions,
        make_session: impl Fn(u32, PacketEnvelope) -> io::Result<PacketSession> + Send + 'static,
    ) -> io::Result<Self> {
        if socket.peer_addr().is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "KCP listener requires an unconnected UDP socket",
            ));
        }
        options.validate()?;
        let local = socket.local_addr()?;
        let runtime = Handle::try_current().map_err(io::Error::other)?;
        let (accept, accepted) = mpsc::channel(ACCEPT_BACKLOG);
        let (stop, stopped) = oneshot::channel();
        let terminal = Arc::new(OnceLock::new());
        let driver_terminal = terminal.clone();
        let driver = runtime.spawn(async move {
            let mut dispatcher = Dispatcher {
                socket: Arc::new(socket),
                envelope,
                options,
                max_sessions,
                make_session,
                routes: HashMap::new(),
                drivers: JoinSet::new(),
            };
            if let Err(error) = dispatcher.run(&accept, stopped).await {
                let _ = driver_terminal.set(Arc::new(error));
            }
            dispatcher.drivers.shutdown().await;
        });
        Ok(Self {
            local,
            accepted,
            stop: Some(stop),
            driver,
            terminal,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Receive the next carrier and its remote UDP address. Cancellation leaves it queued.
    pub async fn accept(&mut self) -> io::Result<(KcpStream, SocketAddr)> {
        self.accepted.recv().await.ok_or_else(|| {
            self.terminal
                .get()
                .map_or_else(|| io::ErrorKind::BrokenPipe.into(), copy_error)
        })
    }

    /// Stop accepting, close accepted carriers, and wait for the UDP socket to be released.
    pub async fn close(mut self) -> io::Result<()> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        (&mut self.driver).await.map_err(io::Error::other)?;
        self.terminal
            .get()
            .map_or(Ok(()), |error| Err(copy_error(error)))
    }
}

impl Drop for KcpListener {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

struct Route {
    conversation: u32,
    datagrams: mpsc::Sender<Vec<u8>>,
    driver: AbortHandle,
}

struct Dispatcher<MakeSession> {
    socket: Arc<UdpSocket>,
    envelope: PacketEnvelope,
    options: UdpStreamOptions,
    max_sessions: NonZeroUsize,
    make_session: MakeSession,
    routes: HashMap<SocketAddr, Route>,
    drivers: JoinSet<()>,
}

impl<MakeSession> Dispatcher<MakeSession>
where
    MakeSession: Fn(u32, PacketEnvelope) -> io::Result<PacketSession>,
{
    async fn run(
        &mut self,
        accepted: &mpsc::Sender<(KcpStream, SocketAddr)>,
        mut stopped: oneshot::Receiver<()>,
    ) -> io::Result<()> {
        let mut wire = [0; MAX_UDP_MTU as usize + 1];
        let mut decrypted = Vec::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut stopped => return Ok(()),
                completed = self.drivers.join_next_with_id(), if !self.drivers.is_empty() => {
                    if let Some(completed) = completed {
                        self.remove_completed(completed);
                    }
                }
                received = self.socket.recv_from(&mut wire) => {
                    let (size, peer) = received?;
                    if size <= MAX_UDP_MTU as usize
                        && let Some(datagram) = self.envelope.decode(&wire[..size], &mut decrypted)
                        && let Some(packet) = packet_route(datagram)
                    {
                        self.dispatch(peer, packet, datagram, accepted).await?;
                    }
                }
            }
        }
    }

    async fn dispatch(
        &mut self,
        peer: SocketAddr,
        packet: PacketRoute,
        datagram: &[u8],
        accepted: &mpsc::Sender<(KcpStream, SocketAddr)>,
    ) -> io::Result<()> {
        if let Some(route) = self.routes.get(&peer) {
            match packet {
                PacketRoute::Parity => {
                    queue_datagram(&route.datagrams, datagram);
                    return Ok(());
                }
                PacketRoute::Conversation { id, .. } if id == route.conversation => {
                    queue_datagram(&route.datagrams, datagram);
                    return Ok(());
                }
                PacketRoute::Conversation { sequence: 0, .. } => {
                    let replaced = route.driver.id();
                    route.driver.abort();
                    // Finish the old carrier before the same address can send on a new one.
                    while let Some(completed) = self.drivers.join_next_with_id().await {
                        if self.remove_completed(completed) == replaced {
                            break;
                        }
                    }
                }
                PacketRoute::Conversation { .. } => return Ok(()),
            }
        }

        let PacketRoute::Conversation { id, .. } = packet else {
            return Ok(());
        };
        if self.drivers.len() >= self.max_sessions.get() {
            return Ok(());
        }
        let Ok(accept) = accepted.try_reserve() else {
            return Ok(());
        };
        let session = (self.make_session)(id, self.envelope.clone())?;
        let (incoming, datagrams) = mpsc::channel(DATAGRAM_BACKLOG);
        queue_datagram(&incoming, datagram);
        let endpoint = PacketIo::Accepted {
            socket: self.socket.clone(),
            peer,
            datagrams,
        };
        let stream = KcpStream::attach(endpoint, session, self.options, Some(&mut self.drivers));
        self.routes.insert(
            peer,
            Route {
                conversation: id,
                datagrams: incoming,
                driver: stream.driver.clone(),
            },
        );
        accept.send((stream, peer));
        Ok(())
    }

    fn remove_completed(&mut self, completed: Result<(Id, ()), JoinError>) -> Id {
        let id = completed.map_or_else(|error| error.id(), |(id, ())| id);
        self.routes.retain(|_, route| route.driver.id() != id);
        id
    }
}

fn queue_datagram(channel: &mpsc::Sender<Vec<u8>>, datagram: &[u8]) {
    if let Ok(permit) = channel.try_reserve() {
        permit.send(datagram.to_vec());
    }
}

#[derive(Clone, Copy)]
enum PacketRoute {
    Conversation { id: u32, sequence: u32 },
    Parity,
}

fn packet_route(mut datagram: &[u8]) -> Option<PacketRoute> {
    if let Some(packet) = Packet::decode(datagram) {
        match packet.shard {
            Shard::Data(data) => datagram = data,
            Shard::Parity(_) => return Some(PacketRoute::Parity),
        }
    }
    let segment = Segment::decode(&mut datagram)?;
    Some(PacketRoute::Conversation {
        id: segment.conversation,
        sequence: segment.sequence,
    })
}
