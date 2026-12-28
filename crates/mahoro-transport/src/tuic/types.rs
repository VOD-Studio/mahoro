//! Client parts shared by TUIC v4 and v5 (`transport/tuic/types` and the code both clients repeat).
//!
//! A client keeps one QUIC connection until a connection error. quic-go's connection errors all
//! unwrap to `net.ErrClosed`, which is a `net.Error`, so any close, including the server's, makes
//! the next request dial again. Stream errors and the stream limit keep the connection.

use mahoro_common::atomic::AtomicI64;
use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::hash::Hash;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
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

use super::{v4, v5};

/// Streams and associations stop counting this long after they close (`C.DefaultTCPTimeout`).
const RELEASE_DELAY: Duration = Duration::from_secs(5);
const CLIENT_CLOSED: &str = "tuic: client closed";
/// `ProtocolError`, the same in both versions.
const PROTOCOL_ERROR: u32 = 0xffff_fff0;

/// Both directions queue whole deliveries, never bytes of a partially admitted packet.
pub(super) const UDP_ASSOCIATION_QUEUE: usize = 128;

/// A single writer per association, serialized by the connection's routing table. Reserve one
/// extra slot for an ordered loss marker so a full queue never stalls other associations.
pub(super) struct PacketSender<T> {
    sender: mpsc::Sender<Option<T>>,
    gap: bool,
}

pub(super) struct PacketReceiver<T>(mpsc::Receiver<Option<T>>);

impl<T> PacketSender<T> {
    pub(super) fn channel() -> (Self, PacketReceiver<T>) {
        let (sender, receiver) = mpsc::channel(UDP_ASSOCIATION_QUEUE + 1);
        (Self { sender, gap: false }, PacketReceiver(receiver))
    }

    pub(super) fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    pub(super) fn deliver(&mut self, packet: T) {
        let Ok(permit) = self.sender.try_reserve() else {
            // Either closed, or the loss marker already occupies the final slot.
            return;
        };
        if self.sender.capacity() == 0 {
            if !self.gap {
                permit.send(None);
                self.gap = true;
            }
        } else {
            permit.send(Some(packet));
            self.gap = false;
        }
    }
}

impl<T> PacketReceiver<T> {
    pub(super) async fn recv(&mut self) -> io::Result<T> {
        match self.0.recv().await {
            Some(Some(packet)) => Ok(packet),
            Some(None) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "tuic: UDP receive queue overflow",
            )),
            None => Err(closed_error()),
        }
    }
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

pub(crate) struct Conn<K> {
    _endpoint: Endpoint,
    pub(crate) connection: Connection,
    runtime: tokio::runtime::Handle,
    // A closing association keeps its ID reserved until its delayed release.
    inputs: Mutex<HashMap<K, Option<PacketSender<Bytes>>>>,
}

/// Keep the slot locked through reservation and any synchronous rollback, never through I/O.
pub(super) type Connected<'a, K> = tokio::sync::MappedMutexGuard<'a, Arc<Conn<K>>>;

/// Why an operation failed, keeping connection errors for the reconnect check.
pub(crate) enum Failure {
    Connection(ConnectionError),
    TooLarge,
    Other(io::Error),
}

impl Failure {
    pub(crate) fn write(error: WriteError) -> Self {
        match error {
            WriteError::ConnectionLost(error) => Self::Connection(error),
            error => Self::Other(io::Error::other(error)),
        }
    }

    pub(crate) fn datagram(error: SendDatagramError) -> Self {
        match error {
            SendDatagramError::ConnectionLost(error) => Self::Connection(error),
            SendDatagramError::TooLarge => Self::TooLarge,
            error => Self::Other(io::Error::other(error)),
        }
    }

    pub(crate) fn into_io(self) -> io::Error {
        match self {
            Self::Connection(error) => io::Error::other(error),
            Self::TooLarge => io::Error::other(SendDatagramError::TooLarge),
            Self::Other(error) => error,
        }
    }
}

/// quic-go's `OpenStream` fails at once when the peer's stream limit is reached.
pub(crate) fn open_bi_now(connection: &Connection) -> Result<(SendStream, RecvStream), Failure> {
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

pub(super) async fn send_datagram(
    connection: &Connection,
    datagram: Vec<u8>,
) -> Result<(), Failure> {
    connection
        .send_datagram_wait(Bytes::from(datagram))
        .await
        .map_err(Failure::datagram)
}

/// Sends one command on its own unidirectional stream, waiting for peer stream credits.
pub(crate) async fn send_uni_wait(connection: &Connection, payload: &[u8]) -> Result<(), Failure> {
    let mut stream = connection.open_uni().await.map_err(Failure::Connection)?;
    stream.write_all(payload).await.map_err(Failure::write)?;
    let _ = stream.finish();
    Ok(())
}

/// Sends one command on its own unidirectional stream.
pub(crate) async fn send_uni(connection: &Connection, payload: &[u8]) -> Result<(), Failure> {
    let mut stream = open_uni_now(connection)?;
    stream.write_all(payload).await.map_err(Failure::write)?;
    let _ = stream.finish();
    Ok(())
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn closed_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "use of closed network connection",
    )
}

/// An association ID: `u16` in v5, `u32` in v4.
pub(crate) trait AssocId: Copy + Eq + Hash + Send + Sync + 'static {
    const CAPACITY: u64;
    fn next(self) -> Self;
    fn dissociate(self) -> Vec<u8>;
}

impl AssocId for u16 {
    // The v5 client excludes 0xffff.
    const CAPACITY: u64 = u16::MAX as u64;

    fn next(self) -> Self {
        (self + 1) % u16::MAX
    }

    fn dissociate(self) -> Vec<u8> {
        v5::dissociate(self)
    }
}

impl AssocId for u32 {
    const CAPACITY: u64 = u32::MAX as u64 + 1;

    fn next(self) -> Self {
        self.wrapping_add(1)
    }

    fn dissociate(self) -> Vec<u8> {
        v4::dissociate(self)
    }
}

/// One client's connection state (`clientImpl`). Only the pool reads the count without
/// holding `conn`; all mutations belong to the connection in that slot.
pub(crate) struct Session<K: AssocId> {
    max_open_streams: i64,
    conn: AsyncMutex<Option<Arc<Conn<K>>>>,
    open_streams: AtomicI64,
    closed: AtomicBool,
    last_visited: Mutex<Instant>,
}

impl<K: AssocId> Session<K> {
    pub(crate) fn new(max_open_streams: i64) -> Self {
        Self {
            max_open_streams,
            conn: AsyncMutex::new(None),
            open_streams: AtomicI64::new(0),
            closed: AtomicBool::new(false),
            last_visited: Mutex::new(Instant::now()),
        }
    }

    pub(crate) fn open_streams(&self) -> i64 {
        self.open_streams.load(Ordering::SeqCst)
    }

    pub(crate) fn last_visited(&self) -> Instant {
        *lock(&self.last_visited)
    }

    pub(crate) fn set_last_visited(&self, at: Instant) {
        *lock(&self.last_visited) = at;
    }

    /// `getQuicConn`: reserve on the current connection, dialing and starting it if necessary.
    pub(super) async fn connection<D, F>(
        &self,
        dial: &D,
        start: impl FnOnce(&Arc<Conn<K>>),
    ) -> io::Result<Connected<'_, K>>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        let mut slot = self.conn.lock().await;
        if slot.is_none() {
            let dialed = dial().await?;
            let conn = Arc::new(Conn {
                _endpoint: dialed.endpoint,
                connection: dialed.connection,
                runtime: tokio::runtime::Handle::current(),
                inputs: Mutex::new(HashMap::new()),
            });
            start(&conn);
            *slot = Some(conn);
        }
        let count = self.open_streams() + 1;
        if count >= self.max_open_streams {
            return Err(io::Error::other(TooManyOpenStreams));
        }
        self.open_streams.store(count, Ordering::SeqCst);
        Ok(tokio::sync::MutexGuard::map(slot, |slot| {
            slot.as_mut().unwrap()
        }))
    }

    /// `deferQuicConn`: any connection error replaces the connection.
    pub(crate) async fn settle(&self, conn: &Arc<Conn<K>>, failure: Failure) -> io::Error {
        if let Failure::Connection(error) = &failure {
            let mut slot = self.conn.lock().await;
            if slot
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, conn))
            {
                self.force_close(&mut slot, &error.to_string());
            }
        }
        failure.into_io()
    }

    fn force_close(&self, slot: &mut Option<Arc<Conn<K>>>, reason: &str) {
        let Some(conn) = slot.take() else { return };
        self.open_streams.store(0, Ordering::SeqCst);
        // Closing an already closed quic-go connection changes nothing, so keep the peer's reason.
        if conn.connection.close_reason().is_none() {
            conn.connection
                .close(VarInt::from_u32(PROTOCOL_ERROR), reason.as_bytes());
        }
        lock(&conn.inputs).clear();
    }

    /// `Close`: closes now when idle, otherwise after the last stream is released.
    pub(crate) async fn close(&self) {
        let mut slot = self.conn.lock().await;
        self.closed.store(true, Ordering::SeqCst);
        if self.open_streams() == 0 {
            self.force_close(&mut slot, CLIENT_CLOSED);
        }
    }

    fn release(self: &Arc<Self>, conn: Arc<Conn<K>>, association: Option<K>) {
        let session = self.clone();
        let runtime = conn.runtime.clone();
        runtime.spawn(async move {
            tokio::time::sleep(RELEASE_DELAY).await;
            let mut slot = session.conn.lock().await;
            if !slot
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &conn))
            {
                return;
            }
            if let Some(id) = association {
                lock(&conn.inputs).remove(&id);
            }
            if session.open_streams.fetch_sub(1, Ordering::SeqCst) == 1
                && session.closed.load(Ordering::SeqCst)
            {
                session.force_close(&mut slot, CLIENT_CLOSED);
            }
        });
    }

    pub(super) fn authenticate(
        self: &Arc<Self>,
        conn: &Arc<Conn<K>>,
        command: impl FnOnce(&Connection) -> Result<Vec<u8>, Failure> + Send + 'static,
    ) {
        let session = self.clone();
        let conn = conn.clone();
        tokio::spawn(async move {
            let result = match command(&conn.connection) {
                Ok(bytes) => send_uni(&conn.connection, &bytes).await,
                Err(failure) => Err(failure),
            };
            if let Err(failure) = result {
                session.settle(&conn, failure).await;
            }
        });
    }

    /// Native relay forwards the whole datagram, including bytes after the first packet.
    pub(super) async fn datagrams(
        self: Arc<Self>,
        conn: Arc<Conn<K>>,
        destination: impl Fn(&[u8]) -> Option<K>,
    ) {
        loop {
            match conn.connection.read_datagram().await {
                Ok(message) => {
                    if let Some(id) = destination(&message) {
                        conn.deliver(id, message);
                    }
                }
                Err(error) => {
                    self.settle(&conn, Failure::Connection(error)).await;
                    return;
                }
            }
        }
    }

    /// QUIC relay re-encodes exactly one packet per stream, discarding trailing bytes.
    pub(super) async fn uni_streams(
        self: Arc<Self>,
        conn: Arc<Conn<K>>,
        decode: impl Fn(&[u8]) -> Frame<K> + Copy + Send + 'static,
    ) {
        loop {
            let mut stream = match conn.connection.accept_uni().await {
                Ok(stream) => stream,
                Err(error) => {
                    self.settle(&conn, Failure::Connection(error)).await;
                    return;
                }
            };
            let session = self.clone();
            let conn = conn.clone();
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                loop {
                    match decode(&buffer) {
                        Frame::Packet(id, bytes) => {
                            conn.deliver(id, bytes.into());
                            break;
                        }
                        Frame::Invalid => break,
                        Frame::Incomplete => match stream.read_chunk(usize::MAX, true).await {
                            Ok(Some(chunk)) => buffer.extend_from_slice(&chunk.bytes),
                            Err(ReadError::ConnectionLost(error)) => {
                                session.settle(&conn, Failure::Connection(error)).await;
                                break;
                            }
                            Ok(None) | Err(_) => break,
                        },
                    }
                }
                let _ = stream.stop(VarInt::from_u32(0));
            });
        }
    }

    #[cfg(test)]
    pub(crate) async fn connected(&self) -> bool {
        self.conn.lock().await.is_some()
    }
}

impl<K: AssocId> Conn<K> {
    /// Start at one random ID and probe distinct IDs. With N occupied slots, at most N+1
    /// probes are needed; a full ID space fails immediately without allocating a queue.
    fn register(&self, mut id: K) -> Option<(K, PacketReceiver<Bytes>)> {
        let mut inputs = lock(&self.inputs);
        if inputs.len() as u64 >= K::CAPACITY {
            return None;
        }
        for _ in 0..=inputs.len() {
            if let std::collections::hash_map::Entry::Vacant(entry) = inputs.entry(id) {
                let (sender, receiver) = PacketSender::channel();
                entry.insert(Some(sender));
                return Some((id, receiver));
            }
            id = id.next();
        }
        None
    }

    pub(super) fn deliver(&self, id: K, bytes: Bytes) {
        if let Some(Some(sender)) = lock(&self.inputs).get_mut(&id) {
            sender.deliver(bytes);
        }
    }
}

pub(super) enum Frame<K> {
    Packet(K, Vec<u8>),
    Incomplete,
    Invalid,
}

/// Keeps a client alive. Dropping the last handle closes its connection, as the reference
/// finalizer does; open streams and associations hold one.
pub(crate) struct Handle<K: AssocId>(pub(crate) Arc<Session<K>>);

impl<K: AssocId> Handle<K> {
    pub(super) fn new(max_open_streams: i64) -> Arc<Self> {
        Arc::new(Self(Arc::new(Session::new(max_open_streams))))
    }

    pub(super) async fn open_tcp(
        self: &Arc<Self>,
        slot: Connected<'_, K>,
        connect: impl FnOnce() -> Vec<u8>,
    ) -> io::Result<QuicStream> {
        let session = &self.0;
        let conn = Arc::clone(&slot);
        let (send, recv) = match open_bi_now(&conn.connection) {
            Ok(pair) => pair,
            Err(failure) => {
                session.open_streams.fetch_sub(1, Ordering::SeqCst);
                drop(slot);
                return Err(session.settle(&conn, failure).await);
            }
        };
        drop(slot);
        let mut stream = QuicStream::new(send, recv, &conn, self);
        if let Err(error) = stream.send.write_all(&connect()).await {
            drop(stream);
            return Err(session.settle(&conn, Failure::write(error)).await);
        }
        Ok(stream)
    }
}

impl<K: AssocId> Drop for Handle<K> {
    fn drop(&mut self) {
        let session = self.0.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let mut slot = session.conn.lock().await;
                session.force_close(&mut slot, CLIENT_CLOSED);
            });
        }
    }
}

/// An association keeps the client alive, but its background cleanup must not.
pub(super) struct UdpAssociation<K: AssocId, D = ()> {
    client: Arc<Handle<K>>,
    pub(super) conn: Arc<Conn<K>>,
    pub(super) id: K,
    pub(super) input: AsyncMutex<Input<D>>,
    closed: AtomicBool,
}

pub(super) struct Input<D> {
    receiver: PacketReceiver<Bytes>,
    buffer: Vec<u8>,
    pub(super) defragger: D,
}

impl<D: Default> Input<D> {
    /// The reference pipe is a byte stream; partial packets span deliveries.
    pub(super) async fn read<P, E>(
        &mut self,
        decode: impl Fn(&[u8]) -> Result<(P, usize), E>,
        incomplete: impl Fn(E) -> bool,
    ) -> io::Result<P>
    where
        E: Copy + std::error::Error + Send + Sync + 'static,
    {
        loop {
            if self.receiver.0.is_closed() {
                return Err(closed_error());
            }
            match decode(&self.buffer) {
                Ok((packet, used)) => {
                    self.buffer.drain(..used);
                    return Ok(packet);
                }
                Err(error) if incomplete(error) => {
                    match self.receiver.recv().await {
                        Ok(chunk) => self.buffer.extend_from_slice(&chunk),
                        Err(error) => {
                            // A missing delivery breaks both the byte stream and any v5 fragment bags.
                            self.buffer.clear();
                            self.defragger = D::default();
                            return Err(error);
                        }
                    }
                }
                Err(error) => {
                    // The command head was consumed before the type check failed.
                    self.buffer.drain(..2);
                    return Err(io::Error::new(io::ErrorKind::InvalidData, error));
                }
            }
        }
    }
}

impl<K: AssocId, D> UdpAssociation<K, D> {
    pub(super) fn new(client: &Arc<Handle<K>>, slot: Connected<'_, K>, first: K) -> io::Result<Self>
    where
        D: Default,
    {
        let Some((id, receiver)) = slot.register(first) else {
            client.0.open_streams.fetch_sub(1, Ordering::SeqCst);
            return Err(io::Error::other(TooManyOpenStreams));
        };
        Ok(Self {
            client: client.clone(),
            conn: Arc::clone(&slot),
            id,
            input: AsyncMutex::new(Input {
                receiver,
                buffer: Vec::new(),
                defragger: D::default(),
            }),
            closed: AtomicBool::new(false),
        })
    }

    pub(super) fn connection(&self) -> io::Result<&Connection> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(closed_error());
        }
        Ok(&self.conn.connection)
    }

    pub(super) async fn settle(&self, failure: Failure) -> io::Error {
        self.client.0.settle(&self.conn, failure).await
    }

    fn begin_close(&self) -> Option<Dissociate<K>> {
        if self.closed.swap(true, Ordering::SeqCst) {
            return None;
        }
        if let Some(sender) = lock(&self.conn.inputs).get_mut(&self.id) {
            *sender = None;
        }
        Some(Dissociate {
            session: self.client.0.clone(),
            conn: self.conn.clone(),
            id: self.id,
        })
    }

    pub(super) async fn close(&self) {
        if let Some(command) = self.begin_close() {
            command.send().await;
        }
    }
}

impl<K: AssocId, D> Drop for UdpAssociation<K, D> {
    fn drop(&mut self) {
        if let Some(command) = self.begin_close() {
            // Unlike an explicit close, a detached write has no caller left to cancel it.
            // A peer withholding stream credit must not pin the ID and client indefinitely.
            self.conn.runtime.spawn(async move {
                let _ = tokio::time::timeout(RELEASE_DELAY, command.send()).await;
            });
        }
    }
}

/// The first closer owns the release even if sending or settling the command is cancelled.
struct Dissociate<K: AssocId> {
    session: Arc<Session<K>>,
    conn: Arc<Conn<K>>,
    id: K,
}

impl<K: AssocId> Dissociate<K> {
    async fn send(self) {
        if let Err(failure) = send_uni(&self.conn.connection, &self.id.dissociate()).await {
            self.session.settle(&self.conn, failure).await;
        }
    }
}

impl<K: AssocId> Drop for Dissociate<K> {
    fn drop(&mut self) {
        self.session.release(self.conn.clone(), Some(self.id));
    }
}

type Release = Box<dyn FnOnce() + Send + Sync>;

/// A proxied TCP stream (`quicStreamConn`). The reference stream has no `CloseWrite`, so its relay
/// closes it fully instead: shutting down finishes the stream and stops reading with code 0, as
/// dropping it does.
pub struct QuicStream {
    pub(crate) send: SendStream,
    recv: RecvStream,
    remote: SocketAddr,
    closed: bool,
    _client: Option<Arc<dyn Any + Send + Sync>>,
    release: Option<Release>,
}

impl QuicStream {
    pub(crate) fn new<K: AssocId>(
        send: SendStream,
        recv: RecvStream,
        conn: &Arc<Conn<K>>,
        client: &Arc<Handle<K>>,
    ) -> Self {
        let session = client.0.clone();
        let release = conn.clone();
        Self {
            send,
            recv,
            remote: conn.connection.remote_address(),
            closed: false,
            _client: Some(client.clone()),
            release: Some(Box::new(move || session.release(release, None))),
        }
    }

    pub(crate) fn server(send: SendStream, recv: RecvStream, remote: SocketAddr) -> Self {
        Self {
            send,
            recv,
            remote,
            closed: false,
            _client: None,
            release: None,
        }
    }

    /// The server's UDP address.
    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.remote
    }

    /// `Close`: finishes the stream and stops reading with code 0.
    pub(crate) fn close(&mut self) {
        let _ = self.send.finish();
        let _ = self.recv.stop(VarInt::from_u32(0));
        self.closed = true;
    }
}

impl Drop for QuicStream {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            release();
        }
    }
}

impl AsyncRead for QuicStream {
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

impl AsyncWrite for QuicStream {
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
        self.get_mut().close();
        Poll::Ready(Ok(()))
    }
}
