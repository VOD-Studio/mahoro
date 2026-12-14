//! Shared reliable-packet transport. A single reader owns the UDP socket and
//! routes authenticated frames to bounded, independently driven sessions.

mod congestion;
mod flow;
mod worker;

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::{Arc, Weak};

use tokio::io::{AsyncWriteExt, DuplexStream, duplex};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::{JoinError, JoinSet};
use tokio::time::{Instant, timeout};

use super::client::{Open, decode_reply, random_session_id};
use super::multiplex::{CARRIER_QUEUE, REAP_INTERVAL, SOCKS_SUCCESS};
use super::{
    CLOSE_TIMEOUT, HANDSHAKE_TIMEOUT, MAX_DATA, MultiplexClient, MultiplexSession, SessionRequest,
    SingleSessionClient, SingleSessionListener, current_minute, decode_request,
};
use crate::tcp_carrier::INITIAL_HEADER_LEN;
use crate::traffic::TrafficPattern;
use crate::udp_header::HeaderCodec;
use flow::{Flow, Frame};
use worker::{Worker, read_socks};

const MAX_DATAGRAM: usize = 1500;
const SESSION_QUEUE: usize = 256;

/// A bound local socket or a datagram association through a dialer proxy.
/// There is exactly one pending receive per carrier.
pub trait PacketIo: Send + Sync + 'static {
    fn send_to(
        &self,
        bytes: &[u8],
        peer: SocketAddr,
    ) -> impl Future<Output = io::Result<usize>> + Send;
    fn recv_from(
        &self,
        bytes: &mut [u8],
    ) -> impl Future<Output = io::Result<(usize, SocketAddr)>> + Send;
}

impl PacketIo for UdpSocket {
    async fn send_to(&self, bytes: &[u8], peer: SocketAddr) -> io::Result<usize> {
        UdpSocket::send_to(self, bytes, peer).await
    }

    async fn recv_from(&self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        UdpSocket::recv_from(self, bytes).await
    }
}

async fn send(socket: &impl PacketIo, peer: SocketAddr, wire: &[u8]) -> io::Result<()> {
    if socket.send_to(wire, peer).await? != wire.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

impl SingleSessionClient {
    /// Multiplex application streams over a reliable Mieru packet carrier.
    /// The supplied transport may be shared within this carrier only.
    pub fn multiplexed_packets<IO: PacketIo>(
        &self,
        socket: IO,
        peer: SocketAddr,
    ) -> io::Result<(
        MultiplexClient,
        impl Future<Output = io::Result<()>> + Send + use<IO>,
    )> {
        let codec = Arc::new(HeaderCodec::new(
            &self.username,
            &self.password,
            current_minute()?,
        )?);
        let (opens, mut requests) = mpsc::channel(CARRIER_QUEUE);
        let profile = self.profile.clone();
        Ok((MultiplexClient { opens }, async move {
            let socket = Arc::new(socket);
            let mut registry = Registry::default();
            let mut buffer = [0; MAX_DATAGRAM + 1];
            loop {
                let (n, sender) = {
                    let mut next = pin!(socket.recv_from(&mut buffer));
                    loop {
                        tokio::select! {
                            packet = &mut next => break packet?,
                            requested = requests.recv() => {
                                let Some(open) = requested else { registry.shutdown().await; return Ok(()) };
                                if open.result.is_closed() {
                                    continue;
                                }
                                let mut id = random_session_id()?;
                                while registry.in_use(id) {
                                    id = random_session_id()?;
                                }
                                let Open {request, mut result} = open;
                                let worker = registry.register(socket.clone(), peer, codec.clone(), profile.clone(), id, Some(request));
                                registry.tasks.spawn(async move {
                                    let (mut stream, wire) = duplex(MAX_DATA * 2);
                                    let open = async move {
                                        let reply = tokio::select! {
                                            _ = result.closed() => return,
                                            reply = read_socks(&mut stream, decode_reply) => reply,
                                        };
                                        let _ = result.send(reply.map(|bound_address| MultiplexSession {bound_address, stream}));
                                    };
                                    tokio::join!(worker.run(wire), open);
                                    id
                                });
                            }
                            Some(finished) = registry.tasks.join_next(), if !registry.tasks.is_empty() => {
                                registry.finish(finished)?;
                            }
                        }
                    }
                };
                if sender != peer || !(INITIAL_HEADER_LEN..=MAX_DATAGRAM).contains(&n) {
                    continue;
                }
                let minute = current_minute()?;
                let Ok(packet) = codec.decode_packet(&buffer[..n], minute) else {
                    continue;
                };
                let frame = Frame::from(packet);
                registry
                    .dispatch(socket.as_ref(), peer, &codec, &profile, frame, minute)
                    .await;
            }
        }))
    }
}

impl SingleSessionListener {
    /// Serve authenticated CONNECT and UDP ASSOCIATE sessions on a bound
    /// packet socket. Each new session gets its actual peer address.
    pub async fn serve_packet_sessions<IO, Serve, Served>(
        &self,
        socket: IO,
        serve: Serve,
    ) -> io::Result<()>
    where
        IO: PacketIo,
        Serve: Fn(SocketAddr, Arc<str>, SessionRequest, DuplexStream) -> Served
            + Send
            + Sync
            + 'static,
        Served: Future<Output = io::Result<()>> + Send + 'static,
    {
        self.serve_packet_sessions_until(socket, std::future::pending(), serve)
            .await
    }

    /// On shutdown, release every task's socket reference before the caller
    /// rebinds this endpoint for a replacement listener.
    pub async fn serve_packet_sessions_until<IO, Serve, Served>(
        &self,
        socket: IO,
        shutdown: impl Future<Output = ()>,
        serve: Serve,
    ) -> io::Result<()>
    where
        IO: PacketIo,
        Serve: Fn(SocketAddr, Arc<str>, SessionRequest, DuplexStream) -> Served
            + Send
            + Sync
            + 'static,
        Served: Future<Output = io::Result<()>> + Send + 'static,
    {
        let mut shutdown = pin!(shutdown);
        let serve = Arc::new(serve);
        let socket = Arc::new(socket);
        let mut registry = Registry::default();
        let mut buffer = [0; MAX_DATAGRAM + 1];
        loop {
            let (n, peer) = {
                let mut next = pin!(socket.recv_from(&mut buffer));
                loop {
                    tokio::select! {
                        _ = &mut shutdown => {
                            registry.shutdown().await;
                            return Ok(());
                        }
                        packet = &mut next => break packet?,
                        Some(finished) = registry.tasks.join_next(), if !registry.tasks.is_empty() => {
                            registry.finish(finished)?;
                        }
                    }
                }
            };
            if !(INITIAL_HEADER_LEN..=MAX_DATAGRAM).contains(&n) {
                continue;
            }
            let minute = current_minute()?;
            let Some((codec, frame)) = registry.authenticate(self, &buffer[..n], minute, peer)
            else {
                continue;
            };
            let id = frame.id();
            if !frame.opens() || id == 0 || registry.in_use(id) {
                registry
                    .dispatch(socket.as_ref(), peer, &codec, &self.profile, frame, minute)
                    .await;
                continue;
            }
            let username: Arc<str> = Arc::from(codec.username());
            let mut worker =
                registry.register(socket.clone(), peer, codec, self.profile.clone(), id, None);
            worker.flow.input(frame, Instant::now())?;
            let serve = serve.clone();
            registry.tasks.spawn(async move {
                let (mut stream, wire) = duplex(MAX_DATA * 2);
                let mut handler = pin!(async move {
                    let request =
                        timeout(HANDSHAKE_TIMEOUT, read_socks(&mut stream, decode_request))
                            .await??;
                    stream.write_all(SOCKS_SUCCESS).await?;
                    serve(peer, username, request, stream).await
                });
                let mut pump = pin!(worker.run(wire));
                tokio::select! {
                    _ = &mut handler => pump.await,
                    _ = &mut pump => { let _ = timeout(CLOSE_TIMEOUT, &mut handler).await; }
                }
                id
            });
        }
    }
}

#[derive(Default)]
struct Registry {
    sessions: HashMap<u32, Handle>,
    retired: HashMap<u32, Instant>,
    reap: Option<Instant>,
    peers: HashMap<SocketAddr, Vec<Weak<HeaderCodec>>>,
    tasks: JoinSet<u32>,
}

struct Handle {
    peer: SocketAddr,
    codec: Arc<HeaderCodec>,
    incoming: mpsc::Sender<Frame>,
}

impl Registry {
    async fn shutdown(&mut self) {
        // Closing the dispatch queues lets each worker send its close control
        // while the bound socket is still available. Bound slow handlers so a
        // reload can always rebind the same port.
        self.sessions.clear();
        let drain = async { while self.tasks.join_next().await.is_some() {} };
        let _ = timeout(CLOSE_TIMEOUT, drain).await;
        self.tasks.shutdown().await;
    }

    fn in_use(&mut self, id: u32) -> bool {
        let now = Instant::now();
        if self.reap.is_none_or(|at| now >= at) {
            self.retired.retain(|_, expires| *expires > now);
            self.reap = Some(now + REAP_INTERVAL);
        }
        self.sessions.contains_key(&id) || self.retired.get(&id).is_some_and(|at| *at > now)
    }

    fn register<IO: PacketIo>(
        &mut self,
        socket: Arc<IO>,
        peer: SocketAddr,
        codec: Arc<HeaderCodec>,
        profile: Arc<TrafficPattern>,
        id: u32,
        request: Option<Vec<u8>>,
    ) -> Worker<IO> {
        let (incoming, queue) = mpsc::channel(SESSION_QUEUE);
        self.sessions.insert(
            id,
            Handle {
                peer,
                codec: codec.clone(),
                incoming,
            },
        );
        if request.is_none() {
            let keys = self.peers.entry(peer).or_default();
            if !keys.iter().any(|old| old.as_ptr() == Arc::as_ptr(&codec)) {
                keys.push(Arc::downgrade(&codec));
            }
        }
        let flow = Flow::new(id, profile.clone(), request, Instant::now());
        Worker {
            socket,
            peer,
            codec,
            profile,
            flow,
            incoming: queue,
        }
    }

    fn finish(&mut self, result: Result<u32, JoinError>) -> io::Result<()> {
        let id = result.map_err(io::Error::other)?;
        let Some(handle) = self.sessions.remove(&id) else {
            return Ok(());
        };
        self.retired.insert(id, Instant::now() + REAP_INTERVAL);
        let peer = handle.peer;
        drop(handle);
        if let Some(keys) = self.peers.get_mut(&peer) {
            keys.retain(|key| key.strong_count() != 0);
            if keys.is_empty() {
                self.peers.remove(&peer);
            }
        }
        Ok(())
    }

    fn authenticate(
        &self,
        listener: &SingleSessionListener,
        input: &[u8],
        minute: u32,
        peer: SocketAddr,
    ) -> Option<(Arc<HeaderCodec>, Frame)> {
        // Keep the accepted key for long-lived sessions, even after rotation.
        let known = self
            .peers
            .get(&peer)
            .into_iter()
            .flatten()
            .filter_map(Weak::upgrade)
            .find_map(|codec| {
                let packet = codec.decode_packet(input, minute).ok()?;
                Some((codec, packet))
            });
        let (codec, packet) = match known {
            Some(known) => known,
            None => {
                let codec = listener
                    .authenticate(input, minute, |header| {
                        Ok(Arc::new(HeaderCodec::with_cipher(
                            header.username,
                            header.cipher.clone(),
                        )))
                    })
                    .ok()?;
                let packet = codec.decode_packet(input, minute).ok()?;
                (codec, packet)
            }
        };
        if !listener.replay.packet.lock().ok()?.reserve(
            packet.header.replay_prefix,
            peer,
            std::time::Instant::now(),
        ) {
            return None;
        }
        Some((codec, packet.into()))
    }

    async fn dispatch<IO: PacketIo>(
        &self,
        socket: &IO,
        peer: SocketAddr,
        codec: &Arc<HeaderCodec>,
        profile: &TrafficPattern,
        frame: Frame,
        minute: u32,
    ) {
        if let Some(handle) = self.sessions.get(&frame.id()) {
            if handle.peer == peer && Arc::ptr_eq(&handle.codec, codec) {
                // Overflow on one bounded input queue acts like packet loss.
                // Blocking here could stall all siblings on this socket.
                let _ = handle.incoming.try_send(frame);
            }
        } else if let Some(metadata) = frame.unknown_reply(minute)
            && let Ok(wire) = codec.encode_profiled(metadata, &[], profile, false)
        {
            let _ = send(socket, peer, &wire).await;
        }
    }
}
