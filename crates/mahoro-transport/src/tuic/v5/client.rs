//! TUIC v5 client (`transport/tuic/v5/client.go` and `packet.go`).
//!
//! Connection handling shared with v4 is in [`crate::tuic::types`]. A v5 server sends no reply to
//! `Connect`, and every client reads the server's datagrams.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use bytes::Bytes;
use quinn_jls::{ReadError, RecvStream, VarInt};
use tokio::sync::{Mutex as AsyncMutex, mpsc};

use super::frag::{Defragger, fragments};
use super::{
    Address, PACKET, PACKET_OVERHEAD, Packet, authenticate, command_head, connect, dissociate,
};
use crate::tuic::UdpRelayMode;
pub use crate::tuic::types::QuicStream as TcpStream;
use crate::tuic::types::{
    Conn, Dialed, Failure, Handle, QuicStream, Session, closed_error, open_bi_now, send_uni,
};

#[derive(Clone, Debug)]
pub struct ClientOptions {
    pub uuid: [u8; 16],
    pub password: String,
    pub udp_relay_mode: UdpRelayMode,
    pub max_udp_relay_packet_size: usize,
    pub max_open_streams: i64,
}

#[derive(Clone)]
struct Inner {
    options: Arc<ClientOptions>,
    udp: bool,
    session: Arc<Session<u16>>,
}

/// One TUIC v5 client (`v5.Client`). Dropping the last clone closes its connection, as the
/// reference finalizer does; open streams and associations keep it alive.
#[derive(Clone)]
pub struct Client {
    inner: Inner,
    handle: Arc<Handle<u16>>,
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

    /// Opens a stream and writes the `Connect` command. The server sends no reply.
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
        let (assoc_id, receiver) = self
            .inner
            .session
            .register(|| rand::random_range(0..0xffff_u16));
        Ok(Association {
            inner: self.inner.clone(),
            _client: self.handle.clone(),
            conn,
            assoc_id,
            input: AsyncMutex::new(Input {
                receiver,
                buffer: Vec::new(),
                defragger: Defragger::default(),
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
                if self.udp && self.options.udp_relay_mode == UdpRelayMode::Quic {
                    tokio::spawn(uni_streams(self.clone(), conn.clone()));
                }
                // Datagrams are always read: TUIC v5 servers may send heartbeats there.
                tokio::spawn(datagrams(self.clone(), conn.clone()));
            })
            .await
    }
}

async fn authenticate_task(inner: Inner, conn: Arc<Conn>) {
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
        inner.session.settle(&conn, failure).await;
    }
}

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
        if !matches!(command_head(&message), Ok((_, PACKET))) {
            continue;
        }
        if let Ok((packet, _)) = Packet::decode(&message)
            && inner.udp
            && inner.options.udp_relay_mode == UdpRelayMode::Native
        {
            // The whole datagram goes to the association's byte stream, trailing bytes included.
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

/// Reads one packet command from a unidirectional stream, then stops it.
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

/// A UDP association (`quicStreamPacketConn`). Received packets travel through a byte stream, as
/// the reference pipe does, before they are decoded and reassembled.
pub struct Association {
    inner: Inner,
    _client: Arc<Handle<u16>>,
    conn: Arc<Conn>,
    assoc_id: u16,
    input: AsyncMutex<Input>,
    closed: AtomicBool,
}

struct Input {
    receiver: mpsc::UnboundedReceiver<Vec<u8>>,
    buffer: Vec<u8>,
    defragger: Defragger,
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
            Err(failure) => Err(self.inner.session.settle(&self.conn, failure).await),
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

async fn dissociate_task(inner: Inner, conn: Arc<Conn>, assoc_id: u16) {
    inner.session.unregister(assoc_id);
    if let Err(failure) = send_uni(&conn.connection, &dissociate(assoc_id)).await {
        inner.session.settle(&conn, failure).await;
    }
    inner.session.release(conn);
}

#[cfg(test)]
mod tests;
