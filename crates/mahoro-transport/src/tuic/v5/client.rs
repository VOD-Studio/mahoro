//! TUIC v5 client (`transport/tuic/v5/client.go` and `packet.go`).
//!
//! The client keeps one QUIC connection until a connection error. quic-go's connection errors all
//! unwrap to `net.ErrClosed`, which is a `net.Error`, so any close, including the server's, makes
//! the next request dial again. Stream errors and the stream limit keep the connection.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::FutureExt;
use quinn_jls::{
    Connection, ConnectionError, Endpoint, ReadError, RecvStream, SendDatagramError, SendStream,
    VarInt, WriteError,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, mpsc};

use super::frag::{Defragger, fragments};
use super::{
    Address, PACKET, PACKET_OVERHEAD, PROTOCOL_ERROR, Packet, authenticate, command_head, connect,
    dissociate,
};
use crate::tuic::UdpRelayMode;

/// Streams and associations stop counting this long after they close (`C.DefaultTCPTimeout`).
const RELEASE_DELAY: Duration = Duration::from_secs(5);
const CLIENT_CLOSED: &str = "tuic: client closed";

#[derive(Clone, Debug)]
pub struct ClientOptions {
    pub uuid: [u8; 16],
    pub password: String,
    pub udp_relay_mode: UdpRelayMode,
    pub max_udp_relay_packet_size: usize,
    pub max_open_streams: i64,
}

/// A connected QUIC client and the endpoint that drives it.
pub struct Dialed {
    pub endpoint: Endpoint,
    pub connection: Connection,
}

/// `types.TooManyOpenStreams`: the pool retries on a new client.
#[derive(Debug)]
pub struct TooManyOpenStreams;

impl fmt::Display for TooManyOpenStreams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("tuic: too many open streams")
    }
}

impl std::error::Error for TooManyOpenStreams {}

#[must_use]
pub fn is_too_many_open_streams(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<TooManyOpenStreams>())
}

struct Conn {
    _endpoint: Endpoint,
    connection: Connection,
}

/// Why an operation failed, keeping connection errors for the reconnect check.
enum Failure {
    Connection(ConnectionError),
    TooLarge,
    Other(io::Error),
}

impl Failure {
    fn write(error: WriteError) -> Self {
        match error {
            WriteError::ConnectionLost(error) => Self::Connection(error),
            error => Self::Other(io::Error::other(error)),
        }
    }

    fn datagram(error: SendDatagramError) -> Self {
        match error {
            SendDatagramError::ConnectionLost(error) => Self::Connection(error),
            SendDatagramError::TooLarge => Self::TooLarge,
            error => Self::Other(io::Error::other(error)),
        }
    }

    fn into_io(self) -> io::Error {
        match self {
            Self::Connection(error) => io::Error::other(error),
            Self::TooLarge => io::Error::other(SendDatagramError::TooLarge),
            Self::Other(error) => error,
        }
    }
}

/// quic-go's `OpenStream` fails at once when the peer's stream limit is reached.
fn open_bi_now(connection: &Connection) -> Result<(SendStream, RecvStream), Failure> {
    match connection.open_bi().now_or_never() {
        Some(Ok(pair)) => Ok(pair),
        Some(Err(error)) => Err(Failure::Connection(error)),
        None => Err(Failure::Other(io::Error::other("too many open streams"))),
    }
}

fn open_uni_now(connection: &Connection) -> Result<SendStream, Failure> {
    match connection.open_uni().now_or_never() {
        Some(Ok(stream)) => Ok(stream),
        Some(Err(error)) => Err(Failure::Connection(error)),
        None => Err(Failure::Other(io::Error::other("too many open streams"))),
    }
}

async fn send_uni(connection: &Connection, payload: &[u8]) -> Result<(), Failure> {
    let mut stream = open_uni_now(connection)?;
    stream.write_all(payload).await.map_err(Failure::write)?;
    let _ = stream.finish();
    Ok(())
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One TUIC v5 client (`v5.Client`). Dropping the last handle closes its connection, as the
/// reference finalizer does; open streams and associations keep it alive.
#[derive(Clone)]
pub struct Client(Arc<Handle>);

struct Handle(Arc<Inner>);

impl Drop for Handle {
    fn drop(&mut self) {
        let inner = self.0.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move { inner.force_close(None, CLIENT_CLOSED).await });
        }
    }
}

struct Inner {
    options: Arc<ClientOptions>,
    udp: bool,
    conn: AsyncMutex<Option<Arc<Conn>>>,
    open_streams: AtomicI64,
    closed: AtomicBool,
    inputs: Mutex<HashMap<u16, mpsc::UnboundedSender<Vec<u8>>>>,
    last_visited: Mutex<Instant>,
}

impl Client {
    #[must_use]
    pub fn new(options: Arc<ClientOptions>, udp: bool) -> Self {
        Self(Arc::new(Handle(Arc::new(Inner {
            options,
            udp,
            conn: AsyncMutex::new(None),
            open_streams: AtomicI64::new(0),
            closed: AtomicBool::new(false),
            inputs: Mutex::new(HashMap::new()),
            last_visited: Mutex::new(Instant::now()),
        }))))
    }

    #[must_use]
    pub fn open_streams(&self) -> i64 {
        self.0.0.open_streams.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn last_visited(&self) -> Instant {
        *lock(&self.0.0.last_visited)
    }

    pub fn set_last_visited(&self, at: Instant) {
        *lock(&self.0.0.last_visited) = at;
    }

    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// `Close`: closes now when idle, otherwise after the last stream is released.
    pub async fn close(&self) {
        let inner = &self.0.0;
        inner.closed.store(true, Ordering::SeqCst);
        if inner.open_streams.load(Ordering::SeqCst) == 0 {
            inner.force_close(None, CLIENT_CLOSED).await;
        }
    }

    /// Opens a stream and writes the `Connect` command. The server sends no reply.
    pub async fn open_tcp<D, F>(&self, target: &Address, dial: &D) -> io::Result<TcpStream>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        let inner = &self.0.0;
        let conn = inner.connection(dial).await?;
        inner.reserve()?;
        let (send, recv) = match open_bi_now(&conn.connection) {
            Ok(pair) => pair,
            Err(failure) => {
                inner.open_streams.fetch_sub(1, Ordering::SeqCst);
                return Err(inner.settle(&conn, failure).await);
            }
        };
        let mut stream = TcpStream {
            send,
            recv,
            remote: conn.connection.remote_address(),
            closed: false,
            _client: self.0.clone(),
            release: Some((inner.clone(), conn.clone())),
        };
        if let Err(error) = stream.send.write_all(&connect(target)).await {
            drop(stream);
            return Err(inner.settle(&conn, Failure::write(error)).await);
        }
        Ok(stream)
    }

    /// Starts a UDP association with an unused random ID.
    pub async fn associate<D, F>(&self, dial: &D) -> io::Result<Association>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        let inner = &self.0.0;
        let conn = inner.connection(dial).await?;
        inner.reserve()?;
        let (sender, receiver) = mpsc::unbounded_channel();
        let assoc_id = {
            let mut inputs = lock(&inner.inputs);
            loop {
                let id = rand::random_range(0..0xffff_u16);
                if let std::collections::hash_map::Entry::Vacant(entry) = inputs.entry(id) {
                    entry.insert(sender);
                    break id;
                }
            }
        };
        Ok(Association {
            inner: inner.clone(),
            _client: self.0.clone(),
            conn,
            assoc_id,
            input: AsyncMutex::new(Input {
                receiver: Some(receiver),
                buffer: Vec::new(),
                defragger: Defragger::default(),
            }),
            closed: AtomicBool::new(false),
        })
    }
}

impl Inner {
    async fn connection<D, F>(self: &Arc<Self>, dial: &D) -> io::Result<Arc<Conn>>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        let mut slot = self.conn.lock().await;
        if let Some(conn) = slot.as_ref() {
            return Ok(conn.clone());
        }
        let dialed = dial().await?;
        let conn = Arc::new(Conn {
            _endpoint: dialed.endpoint,
            connection: dialed.connection,
        });
        tokio::spawn(authenticate_task(self.clone(), conn.clone()));
        if self.udp && self.options.udp_relay_mode == UdpRelayMode::Quic {
            tokio::spawn(uni_streams(self.clone(), conn.clone()));
        }
        // Datagrams are always read: TUIC v5 servers may send heartbeats there.
        tokio::spawn(datagrams(self.clone(), conn.clone()));
        *slot = Some(conn.clone());
        self.open_streams.store(0, Ordering::SeqCst);
        Ok(conn)
    }

    fn reserve(&self) -> io::Result<()> {
        if self.open_streams.fetch_add(1, Ordering::SeqCst) + 1 >= self.options.max_open_streams {
            self.open_streams.fetch_sub(1, Ordering::SeqCst);
            return Err(io::Error::other(TooManyOpenStreams));
        }
        Ok(())
    }

    /// `deferQuicConn`: any connection error replaces the connection.
    async fn settle(&self, conn: &Arc<Conn>, failure: Failure) -> io::Error {
        if let Failure::Connection(error) = &failure {
            self.force_close(Some(conn.clone()), &error.to_string())
                .await;
        }
        failure.into_io()
    }

    async fn force_close(&self, target: Option<Arc<Conn>>, reason: &str) {
        let mut slot = self.conn.lock().await;
        let target = target.or_else(|| slot.clone());
        if let Some(conn) = &target
            && slot
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, conn))
        {
            *slot = None;
        }
        // Closing an already closed quic-go connection changes nothing, so keep the peer's reason.
        if let Some(conn) = target
            && conn.connection.close_reason().is_none()
        {
            conn.connection
                .close(VarInt::from_u32(PROTOCOL_ERROR), reason.as_bytes());
        }
        // Dropping the senders ends every association's reads, including newer ones.
        lock(&self.inputs).clear();
    }

    fn release(self: &Arc<Self>, conn: Arc<Conn>) {
        let inner = self.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                tokio::time::sleep(RELEASE_DELAY).await;
                if inner.open_streams.fetch_sub(1, Ordering::SeqCst) == 1
                    && inner.closed.load(Ordering::SeqCst)
                {
                    inner.force_close(Some(conn), CLIENT_CLOSED).await;
                }
            });
        }
    }

    fn deliver(&self, assoc_id: u16, bytes: Vec<u8>) {
        if let Some(sender) = lock(&self.inputs).get(&assoc_id) {
            let _ = sender.send(bytes);
        }
    }
}

async fn authenticate_task(inner: Arc<Inner>, conn: Arc<Conn>) {
    let mut token = [0; 32];
    let result = match conn.connection.export_keying_material(
        &mut token,
        &inner.options.uuid,
        inner.options.password.as_bytes(),
    ) {
        Ok(()) => send_uni(&conn.connection, &authenticate(inner.options.uuid, token)).await,
        Err(_) => Err(Failure::Other(io::Error::other("export keying material"))),
    };
    if let Err(failure) = result {
        inner.settle(&conn, failure).await;
    }
}

async fn datagrams(inner: Arc<Inner>, conn: Arc<Conn>) {
    loop {
        let message = match conn.connection.read_datagram().await {
            Ok(message) => message,
            Err(error) => {
                inner.settle(&conn, Failure::Connection(error)).await;
                return;
            }
        };
        if !matches!(command_head(&message), Ok((_, PACKET))) {
            continue;
        }
        if let Ok((packet, _)) = Packet::decode(&message)
            && inner.udp
            && inner.options.udp_relay_mode == UdpRelayMode::Native
        {
            // The whole datagram goes to the association's byte stream, trailing bytes included.
            inner.deliver(packet.assoc_id, message.to_vec());
        }
    }
}

async fn uni_streams(inner: Arc<Inner>, conn: Arc<Conn>) {
    loop {
        match conn.connection.accept_uni().await {
            Ok(stream) => {
                tokio::spawn(read_uni(inner.clone(), conn.clone(), stream));
            }
            Err(error) => {
                inner.settle(&conn, Failure::Connection(error)).await;
                return;
            }
        }
    }
}

/// Reads one packet command from a unidirectional stream, then stops it.
async fn read_uni(inner: Arc<Inner>, conn: Arc<Conn>, mut stream: RecvStream) {
    let mut buffer = Vec::new();
    loop {
        match Packet::decode(&buffer) {
            Ok((packet, _)) => {
                inner.deliver(packet.assoc_id, packet.to_bytes());
                break;
            }
            Err(error) if error.is_incomplete() => {
                match stream.read_chunk(usize::MAX, true).await {
                    Ok(Some(chunk)) => buffer.extend_from_slice(&chunk.bytes),
                    Ok(None) => break,
                    Err(ReadError::ConnectionLost(error)) => {
                        inner.settle(&conn, Failure::Connection(error)).await;
                        break;
                    }
                    Err(_) => break,
                }
            }
            Err(_) => break,
        }
    }
    let _ = stream.stop(VarInt::from_u32(0));
}

/// A proxied TCP stream. The reference stream has no `CloseWrite`, so its relay closes it fully
/// instead: shutting down finishes the stream and stops reading with code 0, as dropping it does.
pub struct TcpStream {
    send: SendStream,
    recv: RecvStream,
    remote: SocketAddr,
    closed: bool,
    _client: Arc<Handle>,
    release: Option<(Arc<Inner>, Arc<Conn>)>,
}

impl TcpStream {
    /// The server's UDP address.
    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.remote
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        if let Some((inner, conn)) = self.release.take() {
            inner.release(conn);
        }
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if stream.closed {
            // quic-go reports a read after `CancelRead` as a local stream error.
            return Poll::Ready(Err(io::Error::other(format!(
                "stream {} canceled by local with error code 0",
                VarInt::from(stream.recv.id()).into_inner()
            ))));
        }
        Pin::new(&mut stream.recv).poll_read(cx, buffer)
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.get_mut().send), cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        let _ = stream.send.finish();
        let _ = stream.recv.stop(VarInt::from_u32(0));
        stream.closed = true;
        Poll::Ready(Ok(()))
    }
}

/// A UDP association (`quicStreamPacketConn`). Received packets travel through a byte stream, as
/// the reference pipe does, before they are decoded and reassembled.
pub struct Association {
    inner: Arc<Inner>,
    _client: Arc<Handle>,
    conn: Arc<Conn>,
    assoc_id: u16,
    input: AsyncMutex<Input>,
    closed: AtomicBool,
}

struct Input {
    receiver: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
    buffer: Vec<u8>,
    defragger: Defragger,
}

fn closed_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "use of closed network connection",
    )
}

impl Association {
    #[must_use]
    pub fn id(&self) -> u16 {
        self.assoc_id
    }

    /// The server's UDP address.
    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.conn.connection.remote_address()
    }

    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        if payload.len() > 0xffff {
            return Err(io::Error::other(format!(
                "DATAGRAM frame too large (max: {} bytes)",
                0xffff
            )));
        }
        if self.closed.load(Ordering::SeqCst) {
            return Err(closed_error());
        }
        let packet = Packet::new(
            self.assoc_id,
            rand::random::<u32>() as u16,
            Address::from_socket_addr(target),
            payload.to_vec(),
        );
        let result = match self.inner.options.udp_relay_mode {
            UdpRelayMode::Quic => send_uni(&self.conn.connection, &packet.to_bytes()).await,
            UdpRelayMode::Native => self.send_native(&packet).await,
        };
        match result {
            Ok(()) => Ok(payload.len()),
            Err(failure) => Err(self.inner.settle(&self.conn, failure).await),
        }
    }

    async fn send_native(&self, packet: &Packet) -> Result<(), Failure> {
        let limit = self.inner.options.max_udp_relay_packet_size;
        let result = if packet.data.len() > limit {
            self.send_fragments(packet, limit).await
        } else {
            self.send_datagram(packet.to_bytes()).await
        };
        match result {
            Err(Failure::TooLarge) => {
                let size = self.conn.connection.max_datagram_size().unwrap_or_default();
                self.send_fragments(packet, size.saturating_sub(PACKET_OVERHEAD))
                    .await
            }
            result => result,
        }
    }

    async fn send_fragments(&self, packet: &Packet, frag_size: usize) -> Result<(), Failure> {
        let datagrams = fragments(packet, frag_size).ok_or_else(|| {
            Failure::Other(io::Error::other("TUIC fragment size must be positive"))
        })?;
        for datagram in datagrams {
            self.send_datagram(datagram).await?;
        }
        Ok(())
    }

    async fn send_datagram(&self, datagram: Vec<u8>) -> Result<(), Failure> {
        self.conn
            .connection
            .send_datagram_wait(Bytes::from(datagram))
            .await
            .map_err(Failure::datagram)
    }

    /// Returns the next whole packet's payload and source address.
    pub async fn recv_from(&self) -> io::Result<(Vec<u8>, Address)> {
        let mut input = self.input.lock().await;
        let input = &mut *input;
        loop {
            match Packet::decode(&input.buffer) {
                Ok((packet, used)) => {
                    input.buffer.drain(..used);
                    if let Some(whole) = input.defragger.feed(packet) {
                        return Ok((whole.data, whole.address));
                    }
                }
                Err(error) if error.is_incomplete() => {
                    let receiver = input.receiver.as_mut().ok_or_else(closed_error)?;
                    let chunk = receiver.recv().await.ok_or_else(closed_error)?;
                    input.buffer.extend_from_slice(&chunk);
                }
                Err(error) => {
                    // The command head was consumed before the type check failed.
                    input.buffer.drain(..2);
                    return Err(io::Error::new(io::ErrorKind::InvalidData, error));
                }
            }
        }
    }

    /// Sends `Dissociate` once; the association stops counting five seconds later.
    pub async fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            dissociate_task(self.inner.clone(), self.conn.clone(), self.assoc_id).await;
        }
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        if !self.closed.swap(true, Ordering::SeqCst)
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(dissociate_task(
                self.inner.clone(),
                self.conn.clone(),
                self.assoc_id,
            ));
        }
    }
}

async fn dissociate_task(inner: Arc<Inner>, conn: Arc<Conn>, assoc_id: u16) {
    lock(&inner.inputs).remove(&assoc_id);
    if let Err(failure) = send_uni(&conn.connection, &dissociate(assoc_id)).await {
        inner.settle(&conn, failure).await;
    }
    inner.release(conn);
}

#[cfg(test)]
mod tests;
