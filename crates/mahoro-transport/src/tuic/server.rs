//! TUIC v4 and v5 server (`transport/tuic/server.go`).
//!
//! One QUIC endpoint can accept v4 tokens, v5 UUID users, or both, dispatching each stream and
//! datagram by its version byte. Connections enter 0.5-RTT immediately so early streams and
//! packets can be queued behind authentication.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quinn_jls::congestion::ControllerSwitch;
use quinn_jls::crypto::ServerConfig as CryptoConfig;
use quinn_jls::{
    Connection, Endpoint, EndpointConfig, RecvStream, Runtime, SendDatagramError, SendStream,
    ServerConfig, TokioRuntime, TransportConfig, VarInt,
};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot, watch};
use tokio::task::JoinSet;

use crate::quic_socket;
use crate::shadowquic::{CongestionOptions, configure_receive_windows};
use crate::socks5::SocksAddr;

use super::types::{
    AssocId, Failure, QuicStream, closed_error, lock, send_datagram, send_uni_wait,
};
use super::{UdpRelayMode, v4, v5};

/// Maximum incoming bidirectional and unidirectional streams (`listener/tuic/server.go`).
const SERVER_MAX_INCOMING_STREAMS: u32 = u32::MAX;
/// Fallback handshake idle timeout used before starting the authentication timer.
const HANDSHAKE_TIMEOUT_CAP: Duration = Duration::from_secs(10);
/// Per-association incoming UDP queue depth.
const UDP_ASSOCIATION_QUEUE: usize = 128;

/// Computes `(max_udp_relay_packet_size, max_datagram_frame_size)` matching `listener/tuic/server.go`.
#[must_use]
pub fn datagram_limits(configured_packet_size: usize) -> (usize, usize) {
    let packet_size = if configured_packet_size == 0 {
        1500
    } else {
        configured_packet_size
    };
    let frame_size = packet_size.saturating_add(v5::PACKET_OVERHEAD).min(1400);
    (frame_size.saturating_sub(v5::PACKET_OVERHEAD), frame_size)
}

#[derive(Clone, Debug)]
pub struct ServerOptions {
    /// BLAKE3-hashed TUIC v4 tokens (`v4::token`).
    pub tokens: Vec<[u8; 32]>,
    /// TUIC v5 users mapped from raw UUID bytes to password.
    pub users: HashMap<[u8; 16], String>,
    pub congestion: Option<CongestionOptions>,
    pub max_idle_time: Duration,
    pub authentication_timeout: Duration,
    /// Maximum UDP relay payload size before fragmentation (v5 caps further at [`v5::MAX_FRAG_SIZE`]).
    pub max_udp_relay_packet_size: usize,
    /// QUIC `max_datagram_frame_size` transport parameter.
    pub max_datagram_frame_size: usize,
}

impl Default for ServerOptions {
    fn default() -> Self {
        let (max_udp_relay_packet_size, max_datagram_frame_size) = datagram_limits(1500);
        Self {
            tokens: Vec::new(),
            users: HashMap::new(),
            congestion: None,
            max_idle_time: Duration::from_secs(15),
            authentication_timeout: Duration::from_secs(1),
            max_udp_relay_packet_size,
            max_datagram_frame_size,
        }
    }
}

struct Policy {
    tokens: Arc<[[u8; 32]]>,
    users: Arc<HashMap<[u8; 16], String>>,
    congestion: Option<CongestionOptions>,
    max_idle_time: Duration,
    authentication_timeout: Duration,
    max_udp_v4: usize,
    max_udp_v5: usize,
}

/// Listening TUIC QUIC server (`tuic.Server`).
pub struct Server {
    endpoint: Option<Endpoint>,
    socket_released: oneshot::Receiver<()>,
    policy: Arc<Policy>,
    config: Arc<ServerConfig>,
}

/// An accepted QUIC offer waiting to be driven by [`Incoming::run`].
pub struct Incoming {
    offer: quinn_jls::Incoming,
    policy: Arc<Policy>,
    config: Arc<ServerConfig>,
}

/// An authenticated proxied TCP stream from a TUIC v4 or v5 client.
pub struct TcpRequest {
    pub peer: SocketAddr,
    pub local_ip: Option<IpAddr>,
    /// Lowercase hyphenated UUID for v5, empty string for v4.
    pub user: Arc<str>,
    pub target: SocksAddr,
    send: SendStream,
    recv: RecvStream,
    respond_v4: bool,
}

impl TcpRequest {
    /// The dispatcher already read the version byte. v4 always reads a port and expects a reply.
    async fn read(
        mut send: SendStream,
        mut recv: RecvStream,
        connection: &Connection,
        auth: &AuthGate,
        respond_v4: bool,
    ) -> Option<Request> {
        let mut kind = [0u8; 1];
        if recv.read_exact(&mut kind).await.is_ok()
            && kind[0] == v5::CONNECT
            && let Ok(address) = v5::Address::read_stream(&mut recv, !respond_v4).await
            && let Some(user) = auth.wait().await
            && let Some(target) = address.to_socks_addr()
        {
            return Some(Request::Tcp(Self {
                peer: connection.remote_address(),
                local_ip: connection.local_ip(),
                user,
                target,
                send,
                recv,
                respond_v4,
            }));
        }
        close_stream(&mut send, &mut recv);
        None
    }

    /// Accepts the stream, sending a v4 `Response(SUCCEED)` frame first when required.
    pub async fn accept(mut self) -> io::Result<QuicStream> {
        if self.respond_v4 {
            let reply = v4::response(v4::RESPONSE_SUCCEED);
            self.send
                .write_all(&reply)
                .await
                .map_err(io::Error::other)?;
        }
        Ok(QuicStream::server(self.send, self.recv, self.peer))
    }

    /// Rejects the stream, sending a v4 `Response(FAILED)` frame when required and closing it.
    pub async fn reject(mut self) {
        if self.respond_v4 {
            let reply = v4::response(v4::RESPONSE_FAILED);
            let _ = self.send.write_all(&reply).await;
        }
        close_stream(&mut self.send, &mut self.recv);
    }
}

/// An authenticated UDP association from a TUIC v4 or v5 client.
pub struct UdpRequest {
    pub peer: SocketAddr,
    pub local_ip: Option<IpAddr>,
    /// Lowercase hyphenated UUID for v5, empty string for v4.
    pub user: Arc<str>,
    pub association: ServerAssociation,
}

/// Requests produced by a TUIC server connection.
pub enum Request {
    Tcp(TcpRequest),
    Udp(UdpRequest),
}

impl Server {
    pub fn bind(
        socket: UdpSocket,
        tls: Arc<dyn CryptoConfig>,
        options: ServerOptions,
    ) -> io::Result<Self> {
        let mut transport = TransportConfig::default();
        let max_streams = VarInt::from_u32(SERVER_MAX_INCOMING_STREAMS);
        transport
            .max_idle_timeout(Some(
                options.max_idle_time.try_into().map_err(io::Error::other)?,
            ))
            .max_concurrent_bidi_streams(max_streams)
            .max_concurrent_uni_streams(max_streams)
            .max_datagram_frame_size(
                VarInt::try_from(options.max_datagram_frame_size).map_err(io::Error::other)?,
            );
        configure_receive_windows(&mut transport, VarInt::from_u32(0), VarInt::from_u32(0));

        let mut config = ServerConfig::with_crypto(tls);
        config.transport_config(Arc::new(transport));
        let config = Arc::new(config);

        let runtime = Arc::new(TokioRuntime);
        let (socket, socket_released) =
            quic_socket::track_release(runtime.wrap_udp_socket(socket.into_std()?)?);
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some((*config).clone()),
            socket,
            runtime,
        )?;
        let policy = Arc::new(Policy {
            tokens: Arc::from(options.tokens),
            users: Arc::new(options.users),
            congestion: options.congestion,
            max_idle_time: options.max_idle_time,
            authentication_timeout: options.authentication_timeout,
            max_udp_v4: options.max_udp_relay_packet_size,
            max_udp_v5: options.max_udp_relay_packet_size.min(v5::MAX_FRAG_SIZE),
        });
        Ok(Self {
            endpoint: Some(endpoint),
            socket_released,
            policy,
            config,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint
            .as_ref()
            .ok_or_else(closed_error)?
            .local_addr()
    }

    pub async fn accept(&self) -> Option<Incoming> {
        Some(Incoming {
            offer: self.endpoint.as_ref()?.accept().await?,
            policy: self.policy.clone(),
            config: self.config.clone(),
        })
    }

    pub async fn close(&self) {
        if let Some(endpoint) = &self.endpoint {
            endpoint.close(0u32.into(), b"listener closed");
            endpoint.wait_idle().await;
        }
    }

    /// Closes the listener and waits until the UDP port can be bound again.
    pub async fn close_and_release(mut self) {
        self.close().await;
        drop(self.endpoint.take());
        let _ = (&mut self.socket_released).await;
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(endpoint) = &self.endpoint {
            endpoint.close(0u32.into(), b"listener closed");
        }
    }
}

impl Incoming {
    /// Drives one accepted QUIC connection until it closes or authentication fails.
    pub async fn run(self, requests: mpsc::Sender<Request>) {
        let control = ControllerSwitch::default();
        let mut config = self.config.as_ref().clone();
        let mut transport = config.transport.as_ref().clone();
        transport.congestion_controller_switch(control.clone());
        config.transport_config(Arc::new(transport));
        let Ok(connecting) = self.offer.accept_with(Arc::new(config)) else {
            return;
        };
        let connection = match connecting.into_0rtt() {
            Ok(connection) => connection,
            Err(connecting) => match connecting.await {
                Ok(connection) => connection,
                Err(_) => return,
            },
        };
        if let Some(congestion) = self.policy.congestion {
            congestion.select(&control);
        }

        let v4_handler = (!self.policy.tokens.is_empty()).then(|| {
            Arc::new(v4::server::Handler::new(
                self.policy.tokens.clone(),
                self.policy.max_udp_v4,
            ))
        });
        let v5_handler = (!self.policy.users.is_empty()).then(|| {
            Arc::new(v5::server::Handler::new(
                self.policy.users.clone(),
                self.policy.max_udp_v5,
            ))
        });

        let mut tasks = JoinSet::new();

        // Authentication timeout starts after the QUIC handshake finishes (or its idle timeout).
        {
            let connection = connection.clone();
            let v4_handler = v4_handler.clone();
            let v5_handler = v5_handler.clone();
            let handshake_limit = self.policy.max_idle_time.min(HANDSHAKE_TIMEOUT_CAP);
            let auth_timeout = self.policy.authentication_timeout;
            tasks.spawn(async move {
                if let Ok(Err(_)) =
                    tokio::time::timeout(handshake_limit, connection.authenticated()).await
                {
                    return;
                }
                tokio::time::sleep(auth_timeout).await;
                let ok = v4_handler.as_ref().is_some_and(|h| h.auth.is_ok())
                    || v5_handler.as_ref().is_some_and(|h| h.auth.is_ok());
                if !ok {
                    if let Some(handler) = &v4_handler {
                        handler.handle_timeout(&connection);
                    }
                    if let Some(handler) = &v5_handler {
                        handler.handle_timeout(&connection);
                    }
                }
            });
        }

        let bi_loop = {
            let connection = connection.clone();
            let v4_handler = v4_handler.clone();
            let v5_handler = v5_handler.clone();
            let requests = requests.clone();
            async move {
                let mut streams = JoinSet::new();
                while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    while streams.try_join_next().is_some() {}
                    let connection = connection.clone();
                    let v4_handler = v4_handler.clone();
                    let v5_handler = v5_handler.clone();
                    let requests = requests.clone();
                    streams.spawn(async move {
                        let mut version = [0u8; 1];
                        if recv.read_exact(&mut version).await.is_err() {
                            close_stream(&mut send, &mut recv);
                            return;
                        }
                        let auth = match version[0] {
                            v4::VERSION => v4_handler.as_ref().map(|h| &h.auth),
                            v5::VERSION => v5_handler.as_ref().map(|h| &h.auth),
                            _ => None,
                        };
                        let Some(auth) = auth else {
                            close_stream(&mut send, &mut recv);
                            return;
                        };
                        if let Some(request) = TcpRequest::read(
                            send,
                            recv,
                            &connection,
                            auth,
                            version[0] == v4::VERSION,
                        )
                        .await
                        {
                            let _ = requests.send(request).await;
                        }
                    });
                }
                streams.shutdown().await;
            }
        };

        let uni_loop = {
            let connection = connection.clone();
            let v4_handler = v4_handler.clone();
            let v5_handler = v5_handler.clone();
            let requests = requests.clone();
            async move {
                let mut streams = JoinSet::new();
                while let Ok(mut recv) = connection.accept_uni().await {
                    while streams.try_join_next().is_some() {}
                    let connection = connection.clone();
                    let v4_handler = v4_handler.clone();
                    let v5_handler = v5_handler.clone();
                    let requests = requests.clone();
                    streams.spawn(async move {
                        let mut version = [0u8; 1];
                        if recv.read_exact(&mut version).await.is_ok() {
                            match version[0] {
                                v4::VERSION => {
                                    if let Some(handler) = v4_handler {
                                        handler
                                            .handle_uni_stream(&mut recv, &connection, &requests)
                                            .await;
                                    }
                                }
                                v5::VERSION => {
                                    if let Some(handler) = v5_handler {
                                        handler
                                            .handle_uni_stream(&mut recv, &connection, &requests)
                                            .await;
                                    }
                                }
                                _ => {}
                            }
                        }
                        let _ = recv.stop(VarInt::from_u32(0));
                    });
                }
                streams.shutdown().await;
            }
        };

        let datagram_loop = {
            let connection = connection.clone();
            let v4_handler = v4_handler.clone();
            let v5_handler = v5_handler.clone();
            let requests = requests.clone();
            async move {
                let mut pending = JoinSet::new();
                while let Ok(message) = connection.read_datagram().await {
                    while pending.try_join_next().is_some() {}
                    let Some(&version) = message.first() else {
                        continue;
                    };
                    match version {
                        v4::VERSION => {
                            if let Some(handler) = &v4_handler {
                                if let Some(request) =
                                    handler.handle_datagram_fast(&message, &connection)
                                {
                                    let _ = requests.send(request).await;
                                } else if handler.auth.is_pending() {
                                    let handler = handler.clone();
                                    let connection = connection.clone();
                                    let requests = requests.clone();
                                    pending.spawn(async move {
                                        handler
                                            .handle_datagram(&message, &connection, &requests)
                                            .await;
                                    });
                                }
                            }
                        }
                        v5::VERSION => {
                            if let Some(handler) = &v5_handler {
                                if let Some(request) =
                                    handler.handle_datagram_fast(&message, &connection)
                                {
                                    let _ = requests.send(request).await;
                                } else if handler.auth.is_pending() {
                                    let handler = handler.clone();
                                    let connection = connection.clone();
                                    let requests = requests.clone();
                                    pending.spawn(async move {
                                        handler
                                            .handle_datagram(&message, &connection, &requests)
                                            .await;
                                    });
                                }
                            }
                        }
                        _ => {}
                    }
                }
                pending.shutdown().await;
            }
        };

        tokio::join!(bi_loop, uni_loop, datagram_loop);
        tasks.shutdown().await;
        if let Some(handler) = v4_handler {
            handler.close_all();
        }
        if let Some(handler) = v5_handler {
            handler.close_all();
        }
    }
}

/// Each protocol has its own authentication gate and UDP map, even on a mixed connection.
pub(super) struct Handler<C, K, D> {
    pub(super) credentials: C,
    pub(super) auth: AuthGate,
    max_udp_relay_packet_size: usize,
    udp_inputs: Arc<Mutex<HashMap<K, AssocSlot<D>>>>,
}

struct AssocSlot<D> {
    write_closed: Arc<AtomicBool>,
    defragger: D,
    // A v5 slot can hold fragments before the first complete packet opens the queue.
    active: Option<ActiveAssoc>,
}

struct ActiveAssoc {
    sender: mpsc::Sender<(SocksAddr, Vec<u8>)>,
    mode: Arc<AtomicU8>,
}

impl<C, K: AssocId, D: Default + Send + 'static> Handler<C, K, D> {
    fn new(credentials: C, max_udp_relay_packet_size: usize) -> Self {
        Self {
            credentials,
            max_udp_relay_packet_size,
            auth: AuthGate::new(),
            udp_inputs: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn handle_timeout(&self, connection: &Connection) {
        if self.auth.settle(None) {
            connection.close(
                VarInt::from_u32(v5::AUTHENTICATION_TIMEOUT),
                b"AuthenticationTimeout",
            );
        }
    }

    fn close_all(&self) {
        self.auth.reject_if_pending();
        for (_, slot) in lock(&self.udp_inputs).drain() {
            slot.write_closed.store(true, Ordering::SeqCst);
        }
    }

    pub(super) fn dissociate(&self, id: K) {
        if let Some(slot) = lock(&self.udp_inputs).remove(&id) {
            slot.write_closed.store(true, Ordering::SeqCst);
        }
    }

    /// Queue one whole payload. Only the first packet of a new queue produces a request.
    pub(super) fn deliver(
        &self,
        id: K,
        version: AssocVersion,
        mode: UdpRelayMode,
        user: Arc<str>,
        connection: &Connection,
        assemble: impl FnOnce(&mut D) -> Option<(SocksAddr, Vec<u8>)>,
    ) -> Option<Request> {
        let mut map = lock(&self.udp_inputs);
        let slot = map.entry(id).or_insert_with(|| AssocSlot {
            write_closed: Arc::new(AtomicBool::new(false)),
            defragger: D::default(),
            active: None,
        });
        if slot.write_closed.load(Ordering::SeqCst) {
            return None;
        }
        let packet = assemble(&mut slot.defragger)?;
        if let Some(active) = &slot.active {
            if !active.sender.is_closed() {
                active.mode.store(encode_mode(mode), Ordering::Relaxed);
                let _ = active.sender.try_send(packet);
                return None;
            }
            // v4 replaces a closed slot; v5 retains the slot with its partial packets.
            if matches!(version, AssocVersion::V4(_)) {
                slot.write_closed = Arc::new(AtomicBool::new(false));
            }
        }
        let (sender, receiver) = mpsc::channel(UDP_ASSOCIATION_QUEUE);
        let _ = sender.try_send(packet);
        let mode = Arc::new(AtomicU8::new(encode_mode(mode)));
        slot.active = Some(ActiveAssoc {
            sender,
            mode: mode.clone(),
        });
        let write_closed = slot.write_closed.clone();
        drop(map);

        let inputs = self.udp_inputs.clone();
        let marker = write_closed.clone();
        let on_drop = Box::new(move || {
            let mut map = lock(&inputs);
            if map
                .get(&id)
                .is_some_and(|slot| Arc::ptr_eq(&slot.write_closed, &marker))
            {
                map.remove(&id);
            }
        });
        Some(Request::Udp(UdpRequest {
            peer: connection.remote_address(),
            local_ip: connection.local_ip(),
            user,
            association: ServerAssociation {
                version,
                connection: connection.clone(),
                mode,
                max_udp_relay_packet_size: self.max_udp_relay_packet_size,
                write_closed,
                incoming: AsyncMutex::new(receiver),
                on_drop: Some(on_drop),
            },
        }))
    }
}

/// Server-side UDP association multiplexed over a TUIC v4 or v5 QUIC connection.
pub struct ServerAssociation {
    version: AssocVersion,
    connection: Connection,
    mode: Arc<AtomicU8>,
    max_udp_relay_packet_size: usize,
    write_closed: Arc<AtomicBool>,
    incoming: AsyncMutex<mpsc::Receiver<(SocksAddr, Vec<u8>)>>,
    on_drop: Option<Box<dyn FnOnce() + Send + Sync>>,
}

#[derive(Clone, Copy)]
pub(crate) enum AssocVersion {
    V4(u32),
    V5(u16),
}

impl ServerAssociation {
    /// Receives the next reassembled UDP payload and target address from the client.
    pub async fn recv_from(&self) -> io::Result<(Vec<u8>, SocksAddr)> {
        let (target, payload) = self
            .incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(closed_error)?;
        Ok((payload, target))
    }

    /// Sends one UDP reply back to the client using the association's current relay mode.
    pub async fn send_to(&self, payload: &[u8], source: &SocksAddr) -> io::Result<usize> {
        if self.write_closed.load(Ordering::SeqCst) {
            return Err(closed_error());
        }
        let mode = decode_mode(self.mode.load(Ordering::Relaxed));
        let address = v5::Address::from_socks_addr(source);
        match self.version {
            AssocVersion::V4(assoc_id) => {
                if mode == UdpRelayMode::Native && payload.len() > self.max_udp_relay_packet_size {
                    return Err(io::Error::other(SendDatagramError::TooLarge));
                }
                let packet = v4::Packet::new(assoc_id, address, payload.to_vec());
                match mode {
                    UdpRelayMode::Quic => {
                        send_uni_wait(&self.connection, &packet.to_bytes())
                            .await
                            .map_err(Failure::into_io)?;
                    }
                    UdpRelayMode::Native => {
                        send_datagram(&self.connection, packet.to_bytes())
                            .await
                            .map_err(Failure::into_io)?;
                    }
                }
            }
            AssocVersion::V5(assoc_id) => {
                if payload.len() > usize::from(u16::MAX) {
                    return Err(io::Error::other(SendDatagramError::TooLarge));
                }
                let packet = v5::Packet::new(
                    assoc_id,
                    rand::random::<u32>() as u16,
                    address,
                    payload.to_vec(),
                );
                match mode {
                    UdpRelayMode::Quic => {
                        send_uni_wait(&self.connection, &packet.to_bytes())
                            .await
                            .map_err(Failure::into_io)?;
                    }
                    UdpRelayMode::Native => {
                        v5::frag::send_native(
                            &self.connection,
                            &packet,
                            self.max_udp_relay_packet_size,
                        )
                        .await
                        .map_err(Failure::into_io)?;
                    }
                }
            }
        }
        Ok(payload.len())
    }
}

impl Drop for ServerAssociation {
    fn drop(&mut self) {
        if let Some(on_drop) = self.on_drop.take() {
            on_drop();
        }
    }
}

fn close_stream(send: &mut SendStream, recv: &mut RecvStream) {
    let _ = send.finish();
    let _ = recv.stop(VarInt::from_u32(0));
}

const fn encode_mode(mode: UdpRelayMode) -> u8 {
    match mode {
        UdpRelayMode::Quic => 0,
        UdpRelayMode::Native => 1,
    }
}

const fn decode_mode(raw: u8) -> UdpRelayMode {
    match raw {
        0 => UdpRelayMode::Quic,
        _ => UdpRelayMode::Native,
    }
}

#[derive(Clone, Debug)]
enum AuthState {
    Pending,
    Accepted(Arc<str>),
    Rejected,
}

/// One-shot authentication gate shared by all tasks serving a QUIC connection (`authOnce` + `authCh`).
pub(crate) struct AuthGate {
    state: watch::Sender<AuthState>,
    settled: AtomicBool,
}

impl AuthGate {
    pub(crate) fn new() -> Self {
        let (state, _) = watch::channel(AuthState::Pending);
        Self {
            state,
            settled: AtomicBool::new(false),
        }
    }

    pub(crate) fn is_ok(&self) -> bool {
        matches!(&*self.state.borrow(), AuthState::Accepted(_))
    }

    pub(crate) fn is_pending(&self) -> bool {
        !self.settled.load(Ordering::SeqCst)
    }

    pub(crate) fn current_user(&self) -> Option<Arc<str>> {
        match &*self.state.borrow() {
            AuthState::Accepted(user) => Some(user.clone()),
            AuthState::Pending | AuthState::Rejected => None,
        }
    }

    /// Resolves authentication once. Returns `true` if this call settled the gate.
    pub(crate) fn settle(&self, user: Option<Arc<str>>) -> bool {
        if self.settled.swap(true, Ordering::SeqCst) {
            return false;
        }
        let next = match user {
            Some(user) => AuthState::Accepted(user),
            None => AuthState::Rejected,
        };
        self.state.send_replace(next);
        true
    }

    pub(super) fn authenticate(&self, user: Option<Arc<str>>, connection: &Connection) {
        let failed = user.is_none();
        if self.settle(user) && failed {
            connection.close(
                VarInt::from_u32(v5::AUTHENTICATION_FAILED),
                b"AuthenticationFailed",
            );
        }
    }

    fn reject_if_pending(&self) {
        self.settle(None);
    }

    /// Waits until authentication settles, returning the authenticated username if accepted.
    pub(crate) async fn wait(&self) -> Option<Arc<str>> {
        let mut rx = self.state.subscribe();
        loop {
            match &*rx.borrow_and_update() {
                AuthState::Pending => {}
                AuthState::Accepted(user) => return Some(user.clone()),
                AuthState::Rejected => return None,
            }
            if rx.changed().await.is_err() {
                return None;
            }
        }
    }
}

#[cfg(test)]
mod tests;
