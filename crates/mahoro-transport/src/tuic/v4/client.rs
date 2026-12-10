//! TUIC v4 client (`transport/tuic/v4/client.go` and `packet.go`).
//!
//! Connection handling shared with v5 is in [`crate::tuic::types`]. A v4 server answers each
//! `Connect` with a `Response`: the client waits for it, up to the request timeout, before it
//! returns the stream, or with fast open returns at once and lets the first read wait instead.
//! Only UDP clients read the server's datagrams or unidirectional streams, so a TCP client sees a
//! closed connection only when it next opens a stream.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn_jls::{ReadError, RecvStream, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::time::Sleep;

use super::{Address, Packet, RESPONSE_FAILED, authenticate, connect, decode_response, dissociate};
use crate::tuic::UdpRelayMode;
use crate::tuic::types::{
    Conn, Dialed, Failure, Handle, QuicStream, Session, closed_error, open_bi_now, send_uni,
};

#[derive(Clone, Debug)]
pub struct ClientOptions {
    /// The token's hash from [`super::token`].
    pub token: [u8; 32],
    pub udp_relay_mode: UdpRelayMode,
    /// How long to wait for a `Response`; `None` waits without a limit.
    pub request_timeout: Option<Duration>,
    /// Larger native packets are refused. The reference does not floor it, so it may be negative.
    pub max_udp_relay_packet_size: i64,
    pub fast_open: bool,
    pub max_open_streams: i64,
}

#[derive(Clone)]
struct Inner {
    options: Arc<ClientOptions>,
    udp: bool,
    session: Arc<Session<u32>>,
}

/// One TUIC v4 client (`v4.Client`). Dropping the last clone closes its connection, as the
/// reference finalizer does; open streams and associations keep it alive.
#[derive(Clone)]
pub struct Client {
    inner: Inner,
    handle: Arc<Handle<u32>>,
}

impl Client {
    #[must_use]
    pub fn new(options: Arc<ClientOptions>, udp: bool) -> Self {
        let session = Arc::new(Session::new(options.max_open_streams));
        Self {
            handle: Arc::new(Handle(session.clone())),
            inner: Inner {
                options,
                udp,
                session,
            },
        }
    }

    #[must_use]
    pub fn open_streams(&self) -> i64 {
        self.inner.session.open_streams()
    }

    #[must_use]
    pub fn last_visited(&self) -> Instant {
        self.inner.session.last_visited()
    }

    pub fn set_last_visited(&self, at: Instant) {
        self.inner.session.set_last_visited(at);
    }

    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.handle, &other.handle)
    }

    /// `Close`: closes now when idle, otherwise after the last stream is released.
    pub async fn close(&self) {
        self.inner.session.close().await;
    }

    /// Opens a stream, writes the `Connect` command and waits for the server's `Response`, unless
    /// fast open leaves that to the first read. A failed response does not replace the connection.
    pub async fn open_tcp<D, F>(&self, target: &Address, dial: &D) -> io::Result<TcpStream>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        let session = &self.inner.session;
        let conn = self.inner.connection(dial).await?;
        session.reserve()?;
        let (send, recv) = match open_bi_now(&conn.connection) {
            Ok(pair) => pair,
            Err(failure) => {
                session.unreserve();
                return Err(session.settle(&conn, failure).await);
            }
        };
        let mut stream = QuicStream::new(send, recv, &conn, &self.handle);
        if let Err(error) = stream.send.write_all(&connect(target)).await {
            drop(stream);
            return Err(session.settle(&conn, Failure::write(error)).await);
        }
        let mut stream = TcpStream {
            stream,
            response: Response::Pending {
                timeout: self.inner.options.request_timeout,
                deadline: None,
                head: [0; 3],
                read: 0,
            },
        };
        if !self.inner.options.fast_open {
            std::future::poll_fn(|cx| stream.poll_response(cx)).await?;
        }
        Ok(stream)
    }

    /// Starts a UDP association with an unused random ID.
    pub async fn associate<D, F>(&self, dial: &D) -> io::Result<Association>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        let conn = self.inner.connection(dial).await?;
        self.inner.session.reserve()?;
        let (assoc_id, receiver) = self.inner.session.register(rand::random::<u32>);
        Ok(Association {
            inner: self.inner.clone(),
            _client: self.handle.clone(),
            conn,
            assoc_id,
            input: AsyncMutex::new(Input {
                receiver,
                buffer: Vec::new(),
            }),
            closed: AtomicBool::new(false),
        })
    }

    #[cfg(test)]
    async fn connected(&self) -> bool {
        self.inner.session.connected().await
    }
}

impl Inner {
    async fn connection<D, F>(&self, dial: &D) -> io::Result<Arc<Conn>>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        self.session
            .connection(dial, |conn| {
                tokio::spawn(authenticate_task(self.clone(), conn.clone()));
                if self.udp {
                    match self.options.udp_relay_mode {
                        UdpRelayMode::Quic => tokio::spawn(uni_streams(self.clone(), conn.clone())),
                        UdpRelayMode::Native => tokio::spawn(datagrams(self.clone(), conn.clone())),
                    };
                }
            })
            .await
    }
}

async fn authenticate_task(inner: Inner, conn: Arc<Conn>) {
    if let Err(failure) = send_uni(&conn.connection, &authenticate(inner.options.token)).await {
        inner.session.settle(&conn, failure).await;
    }
}

/// Native relay: each packet datagram goes whole to its association, trailing bytes included.
async fn datagrams(inner: Inner, conn: Arc<Conn>) {
    loop {
        let message = match conn.connection.read_datagram().await {
            Ok(message) => message,
            Err(error) => {
                inner
                    .session
                    .settle(&conn, Failure::Connection(error))
                    .await;
                return;
            }
        };
        if let Ok((packet, _)) = Packet::decode(&message) {
            inner.session.deliver(packet.assoc_id, message.to_vec());
        }
    }
}

async fn uni_streams(inner: Inner, conn: Arc<Conn>) {
    loop {
        match conn.connection.accept_uni().await {
            Ok(stream) => {
                tokio::spawn(read_uni(inner.clone(), conn.clone(), stream));
            }
            Err(error) => {
                inner
                    .session
                    .settle(&conn, Failure::Connection(error))
                    .await;
                return;
            }
        }
    }
}

/// QUIC relay: reads one packet command from a unidirectional stream, forwards it re-encoded and
/// stops the stream.
async fn read_uni(inner: Inner, conn: Arc<Conn>, mut stream: RecvStream) {
    let mut buffer = Vec::new();
    loop {
        match Packet::decode(&buffer) {
            Ok((packet, _)) => {
                inner.session.deliver(packet.assoc_id, packet.to_bytes());
                break;
            }
            Err(error) if error.is_incomplete() => {
                match stream.read_chunk(usize::MAX, true).await {
                    Ok(Some(chunk)) => buffer.extend_from_slice(&chunk.bytes),
                    Ok(None) => break,
                    Err(ReadError::ConnectionLost(error)) => {
                        inner
                            .session
                            .settle(&conn, Failure::Connection(error))
                            .await;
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

/// The `Response` a stream still has to read, or why reading it failed.
enum Response {
    Pending {
        timeout: Option<Duration>,
        deadline: Option<Pin<Box<Sleep>>>,
        head: [u8; 3],
        read: usize,
    },
    /// The first read gets the error itself, later ones a copy.
    Failed {
        kind: io::ErrorKind,
        message: String,
        error: Option<io::Error>,
    },
    Done,
}

/// A proxied TCP stream (`quicStreamConn` behind `earlyConn`). Reads wait for the `Response`
/// first; a failed one closes the stream and fails every read after it.
pub struct TcpStream {
    stream: QuicStream,
    response: Response,
}

impl TcpStream {
    /// The server's UDP address.
    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.stream.remote_address()
    }

    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Response::Pending {
            timeout,
            deadline,
            head,
            read,
        } = &mut self.response
        {
            let error = match decode_response(&head[..*read]) {
                Ok((RESPONSE_FAILED, _)) => io::Error::other("connect failed"),
                Ok(_) => {
                    self.response = Response::Done;
                    break;
                }
                Err(error) if error.is_incomplete() => {
                    // `SetReadDeadline` when the response starts being read.
                    if deadline.is_none()
                        && let Some(timeout) = timeout
                    {
                        *deadline = Some(Box::pin(tokio::time::sleep(*timeout)));
                    }
                    let mut buffer = ReadBuf::new(&mut head[*read..]);
                    match Pin::new(&mut self.stream).poll_read(cx, &mut buffer) {
                        Poll::Ready(Ok(())) if buffer.filled().is_empty() => {
                            io::Error::new(io::ErrorKind::UnexpectedEof, "EOF")
                        }
                        Poll::Ready(Ok(())) => {
                            *read += buffer.filled().len();
                            continue;
                        }
                        Poll::Ready(Err(error)) => error,
                        Poll::Pending => {
                            let expired = deadline
                                .as_mut()
                                .is_some_and(|deadline| deadline.as_mut().poll(cx).is_ready());
                            if !expired {
                                return Poll::Pending;
                            }
                            io::Error::new(io::ErrorKind::TimedOut, "deadline exceeded")
                        }
                    }
                }
                Err(error) => io::Error::new(io::ErrorKind::InvalidData, error),
            };
            self.stream.close();
            self.response = Response::Failed {
                kind: error.kind(),
                message: error.to_string(),
                error: Some(error),
            };
        }
        match &mut self.response {
            Response::Failed {
                kind,
                message,
                error,
            } => Poll::Ready(Err(error
                .take()
                .unwrap_or_else(|| io::Error::new(*kind, message.clone())))),
            _ => Poll::Ready(Ok(())),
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
        ready!(stream.poll_response(cx))?;
        Pin::new(&mut stream.stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

/// A UDP association (`quicStreamPacketConn`). Received packets travel through a byte stream, as
/// the reference pipe does, before they are decoded.
pub struct Association {
    inner: Inner,
    _client: Arc<Handle<u32>>,
    conn: Arc<Conn>,
    assoc_id: u32,
    input: AsyncMutex<Input>,
    closed: AtomicBool,
}

struct Input {
    receiver: mpsc::UnboundedReceiver<Vec<u8>>,
    buffer: Vec<u8>,
}

impl Association {
    #[must_use]
    pub fn id(&self) -> u32 {
        self.assoc_id
    }

    /// The server's UDP address.
    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.conn.connection.remote_address()
    }

    /// Sends one packet. v4 does not fragment, so native packets above the limit are refused.
    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        let options = &self.inner.options;
        if options.udp_relay_mode != UdpRelayMode::Quic
            && payload.len() as i64 > options.max_udp_relay_packet_size
        {
            return Err(io::Error::other(format!(
                "DATAGRAM frame too large (maximum: {} bytes)",
                options.max_udp_relay_packet_size
            )));
        }
        if self.closed.load(Ordering::SeqCst) {
            return Err(closed_error());
        }
        let packet = Packet::new(
            self.assoc_id,
            Address::from_socket_addr(target),
            payload.to_vec(),
        )
        .to_bytes();
        let result = match options.udp_relay_mode {
            UdpRelayMode::Quic => send_uni(&self.conn.connection, &packet).await,
            UdpRelayMode::Native => self
                .conn
                .connection
                .send_datagram_wait(Bytes::from(packet))
                .await
                .map_err(Failure::datagram),
        };
        match result {
            Ok(()) => Ok(payload.len()),
            Err(failure) => Err(self.inner.session.settle(&self.conn, failure).await),
        }
    }

    /// Returns the next packet's payload and source address.
    pub async fn recv_from(&self) -> io::Result<(Vec<u8>, Address)> {
        let mut input = self.input.lock().await;
        let input = &mut *input;
        loop {
            match Packet::decode(&input.buffer) {
                Ok((packet, used)) => {
                    input.buffer.drain(..used);
                    return Ok((packet.data, packet.address));
                }
                Err(error) if error.is_incomplete() => {
                    let chunk = input.receiver.recv().await.ok_or_else(closed_error)?;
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

async fn dissociate_task(inner: Inner, conn: Arc<Conn>, assoc_id: u32) {
    inner.session.unregister(assoc_id);
    if let Err(failure) = send_uni(&conn.connection, &dissociate(assoc_id)).await {
        inner.session.settle(&conn, failure).await;
    }
    inner.session.release(conn);
}

#[cfg(test)]
mod tests;
