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
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

#[cfg(test)]
use quinn_jls::{ReadError, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

use super::{
    Address, DecodeError, Packet, RESPONSE_FAILED, authenticate, connect, decode_response,
};
use crate::tuic::UdpRelayMode;
use crate::tuic::types::{
    Connected, Dialed, Frame, Handle, QuicStream, UdpAssociation, send_datagram, send_uni,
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

/// One TUIC v4 client (`v4.Client`). Dropping the last clone closes its connection, as the
/// reference finalizer does; open streams and associations keep it alive.
#[derive(Clone)]
pub struct Client {
    options: Arc<ClientOptions>,
    udp: bool,
    handle: Arc<Handle<u32>>,
}

impl Client {
    #[must_use]
    pub fn new(options: Arc<ClientOptions>, udp: bool) -> Self {
        Self {
            handle: Handle::new(options.max_open_streams),
            options,
            udp,
        }
    }

    #[must_use]
    pub fn open_streams(&self) -> i64 {
        self.handle.0.open_streams()
    }

    #[must_use]
    pub fn last_visited(&self) -> Instant {
        self.handle.0.last_visited()
    }

    pub fn set_last_visited(&self, at: Instant) {
        self.handle.0.set_last_visited(at);
    }

    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.handle, &other.handle)
    }

    /// `Close`: closes now when idle, otherwise after the last stream is released.
    pub async fn close(&self) {
        self.handle.0.close().await;
    }

    /// Opens a stream, writes the `Connect` command and waits for the server's `Response`, unless
    /// fast open leaves that to the first read. A failed response does not replace the connection.
    pub async fn open_tcp<D, F>(&self, target: &Address, dial: &D) -> io::Result<TcpStream>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        let conn = self.connection(dial).await?;
        let stream = self.handle.open_tcp(conn, || connect(target)).await?;
        let mut stream = TcpStream {
            stream,
            response: Response::Pending {
                timeout: self.options.request_timeout,
                deadline: None,
                head: [0; 3],
                read: 0,
            },
        };
        if !self.options.fast_open {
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
        let conn = self.connection(dial).await?;
        Ok(Association {
            state: UdpAssociation::new(&self.handle, conn, rand::random())?,
            options: self.options.clone(),
        })
    }

    #[cfg(test)]
    async fn connected(&self) -> bool {
        self.handle.0.connected().await
    }

    async fn connection<D, F>(&self, dial: &D) -> io::Result<Connected<'_, u32>>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        let session = &self.handle.0;
        session
            .connection(dial, |conn| {
                let token = self.options.token;
                session.authenticate(conn, move |_| Ok(authenticate(token)));
                if self.udp {
                    match self.options.udp_relay_mode {
                        UdpRelayMode::Quic => {
                            tokio::spawn(session.clone().uni_streams(conn.clone(), decode_frame))
                        }
                        UdpRelayMode::Native => {
                            tokio::spawn(session.clone().datagrams(conn.clone(), |message| {
                                Some(Packet::decode(message).ok()?.0.assoc_id)
                            }))
                        }
                    };
                }
            })
            .await
    }
}

fn decode_frame(buffer: &[u8]) -> Frame<u32> {
    match Packet::decode(buffer) {
        Ok((packet, _)) => Frame::Packet(packet.assoc_id, packet.to_bytes()),
        Err(error) if error.is_incomplete() => Frame::Incomplete,
        Err(_) => Frame::Invalid,
    }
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
    options: Arc<ClientOptions>,
    state: UdpAssociation<u32>,
}

impl Association {
    #[must_use]
    pub fn id(&self) -> u32 {
        self.state.id
    }

    /// The server's UDP address.
    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.state.conn.connection.remote_address()
    }

    /// Sends one packet. v4 does not fragment, so native packets above the limit are refused.
    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        let options = &self.options;
        if options.udp_relay_mode != UdpRelayMode::Quic
            && payload.len() as i64 > options.max_udp_relay_packet_size
        {
            return Err(io::Error::other(format!(
                "DATAGRAM frame too large (maximum: {} bytes)",
                options.max_udp_relay_packet_size
            )));
        }
        let connection = self.state.connection()?;
        let packet = Packet::new(
            self.state.id,
            Address::from_socket_addr(target),
            payload.to_vec(),
        )
        .to_bytes();
        let result = match options.udp_relay_mode {
            UdpRelayMode::Quic => send_uni(connection, &packet).await,
            UdpRelayMode::Native => send_datagram(connection, packet).await,
        };
        match result {
            Ok(()) => Ok(payload.len()),
            Err(failure) => Err(self.state.settle(failure).await),
        }
    }

    /// Returns the next packet's payload and source address.
    /// `WouldBlock` marks packet loss after the association's receive queue filled.
    pub async fn recv_from(&self) -> io::Result<(Vec<u8>, Address)> {
        let packet = self
            .state
            .input
            .lock()
            .await
            .read(Packet::decode, DecodeError::is_incomplete)
            .await?;
        Ok((packet.data, packet.address))
    }

    /// Sends `Dissociate` once; the association stops counting five seconds later.
    pub async fn close(&self) {
        self.state.close().await;
    }
}

#[cfg(test)]
mod tests;
