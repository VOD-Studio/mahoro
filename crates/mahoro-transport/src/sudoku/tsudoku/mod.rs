//! Sudoku v2 (`tsudoku`) transport: ASCII handshake, packed stream, `tsumux`
//! multiplexer, `httpht` CDN tunnel, and obfuscated native UDP (QUIC).

pub mod codec;
pub mod grid;
pub mod httpht;
pub mod mux;
pub mod probe;
pub mod quic;
pub mod session;

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::UdpSocket;
use tokio::sync::Mutex as AsyncMutex;

use crate::sing_mux::MuxStream as TransportStream;
use crate::socks5::SocksAddr;

pub use codec::Layout;
pub use mux::{
    KIND_DATAGRAM, KIND_EXPOSE, KIND_STREAM, MAX_DATAGRAM, MuxAcceptor, MuxSession, MuxStream,
};
pub use probe::{
    FallbackTarget, ProbeStream, fallback_address, fallback_http_handler, is_http, parse_fallback,
};
pub use quic::{QuicAccepted, QuicClientConn, QuicDatagrams, QuicStreamConn, serve_udp};
pub use session::{MAX_PACKET, Packets, Uid};

/// Boxed async dialer returning a stream for a new Sudoku v2 TCP or `httpht` session.
pub type StreamDialFuture =
    Pin<Box<dyn Future<Output = io::Result<Box<dyn TransportStream>>> + Send>>;
pub type StreamDialFn = Arc<dyn Fn() -> StreamDialFuture + Send + Sync>;

/// Boxed async dialer returning `(udp_socket, server_addr)` for native UDP.
pub type UdpDialFuture = Pin<Box<dyn Future<Output = io::Result<(UdpSocket, SocketAddr)>> + Send>>;
pub type UdpDialFn = Arc<dyn Fn() -> UdpDialFuture + Send + Sync>;

/// A UDP association over either `tsumux` (UDP-over-TCP) or native UDP (QUIC).
pub enum Datagrams {
    Mux(MuxStream),
    Quic(QuicDatagrams),
}

impl Datagrams {
    pub async fn read_datagram(&self) -> io::Result<Vec<u8>> {
        match self {
            Self::Mux(s) => s.read_datagram().await,
            Self::Quic(s) => s.read_datagram().await,
        }
    }

    pub fn write_datagram(&self, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Mux(s) => s.write_datagram(payload),
            Self::Quic(s) => s.write_datagram(payload),
        }
    }

    pub fn close(&mut self) {
        match self {
            Self::Mux(s) => s.close(),
            Self::Quic(s) => s.close(),
        }
    }
}

/// Encodes `(target, payload)` as a single Sudoku v2 datagram (`socks5_addr || payload`),
/// returning `None` if it exceeds `MAX_DATAGRAM`.
pub fn encode_datagram(target: &SocksAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let mut msg = Vec::with_capacity(32 + payload.len());
    target.encode(&mut msg).ok()?;
    if msg.len() + payload.len() > MAX_DATAGRAM {
        return None;
    }
    msg.extend_from_slice(payload);
    Some(msg)
}

/// Decodes a Sudoku v2 datagram into `(target, payload_slice)`.
pub fn decode_datagram(msg: &[u8]) -> Option<(SocksAddr, &[u8])> {
    let (addr, consumed) = SocksAddr::decode_slice(msg).ok()?;
    Some((addr, &msg[consumed..]))
}

/// Pooled Sudoku v2 client managing `conns` `tsumux` sessions and one shared QUIC connection.
pub struct Client {
    hs: Arc<session::Client>,
    slots: Vec<AsyncMutex<Option<MuxSession>>>,
    next: AtomicUsize,
    quic: AsyncMutex<Option<Arc<QuicClientConn>>>,
    closed: AtomicBool,
}

impl Client {
    pub fn new(hs: session::Client, conns: usize) -> Self {
        let count = conns.max(1);
        let slots = (0..count).map(|_| AsyncMutex::new(None)).collect();
        Self {
            hs: Arc::new(hs),
            slots,
            next: AtomicUsize::new(0),
            quic: AsyncMutex::new(None),
            closed: AtomicBool::new(false),
        }
    }

    /// Opens a TCP stream over a pooled `tsumux` session (TCP-over-TCP or `httpht`).
    pub async fn dial_tcp(&self, target: &SocksAddr, dial: &StreamDialFn) -> io::Result<MuxStream> {
        let mut addr = Vec::with_capacity(32);
        target.encode(&mut addr)?;
        self.open_mux(KIND_STREAM, &addr, dial).await
    }

    /// Opens a UDP association over a pooled `tsumux` session (UDP-over-TCP or `httpht`).
    pub async fn listen_udp(&self, dial: &StreamDialFn) -> io::Result<Datagrams> {
        self.open_mux(KIND_DATAGRAM, &[], dial)
            .await
            .map(Datagrams::Mux)
    }

    /// Opens a TCP stream over native UDP (QUIC).
    pub async fn dial_quic_tcp(
        &self,
        target: &SocksAddr,
        dial_udp: &UdpDialFn,
    ) -> io::Result<QuicStreamConn> {
        let mut addr = Vec::with_capacity(32);
        target.encode(&mut addr)?;
        let qc = self.quic_conn(dial_udp).await?;
        qc.open_tcp(&addr).await
    }

    /// Opens a UDP association over native UDP (QUIC).
    pub async fn listen_quic_udp(&self, dial_udp: &UdpDialFn) -> io::Result<Datagrams> {
        let qc = self.quic_conn(dial_udp).await?;
        qc.open_udp().await.map(Datagrams::Quic)
    }

    async fn open_mux(&self, kind: u8, addr: &[u8], dial: &StreamDialFn) -> io::Result<MuxStream> {
        let idx = self.next.fetch_add(1, Ordering::Relaxed) % self.slots.len();
        let sess = self.slot_session(idx, None, dial).await?;
        match sess.open(kind, addr) {
            Ok(stream) => Ok(stream),
            Err(_) => {
                let fresh = self.slot_session(idx, Some(&sess), dial).await?;
                fresh.open(kind, addr)
            }
        }
    }

    async fn slot_session(
        &self,
        idx: usize,
        old: Option<&MuxSession>,
        dial: &StreamDialFn,
    ) -> io::Result<MuxSession> {
        let mut slot = self.slots[idx].lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "sudoku: client closed",
            ));
        }
        if let Some(existing) = slot.as_ref() {
            let is_old = old.is_some_and(|o| existing.same_session(o));
            if !existing.is_closed() && !is_old {
                return Ok(existing.clone());
            }
        }
        let raw = dial().await?;
        let conn = self.hs.handshake(raw)?;
        let session = MuxSession::client(conn);
        *slot = Some(session.clone());
        Ok(session)
    }

    async fn quic_conn(&self, dial_udp: &UdpDialFn) -> io::Result<Arc<QuicClientConn>> {
        let mut slot = self.quic.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "sudoku: client closed",
            ));
        }
        if let Some(existing) = slot.as_ref().filter(|qc| qc.is_alive()) {
            return Ok(existing.clone());
        }
        let (udp, server) = dial_udp().await?;
        let qc = QuicClientConn::dial(&self.hs, udp, server).await?;
        *slot = Some(qc.clone());
        Ok(qc)
    }

    pub async fn close(&self) {
        self.closed.store(true, Ordering::Release);
        for slot in &self.slots {
            if let Some(sess) = slot.lock().await.take() {
                sess.close();
            }
        }
        if let Some(qc) = self.quic.lock().await.take() {
            qc.close();
        }
    }
}

/// Registered Sudoku v2 user entry on the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub credential: String,
    pub name: String,
}

/// Server-side Sudoku v2 handshake & session state shared by TCP, `httpht`, and native UDP.
pub struct Server {
    hs: Arc<session::Server>,
    users: Arc<HashMap<Uid, String>>,
    server_public_key: String,
}

/// Outcome of accepting a raw TCP connection on a Sudoku v2 server.
pub enum AcceptedConn<IO> {
    /// Authenticated `tsumux` session with the resolved user name.
    Session { acceptor: MuxAcceptor, user: String },
    /// Rejected probe bytes with the underlying carrier for HTTP/fallback replay.
    Rejected {
        error: io::Error,
        io: IO,
        sent: Vec<u8>,
    },
}

impl Server {
    pub fn new(private_key: &str, users: &[User], padding_rate: f64) -> io::Result<Self> {
        let mut creds = Vec::with_capacity(users.len());
        let mut names = HashMap::with_capacity(users.len());
        for user in users {
            let uid = session::credential_uid(&user.credential)?;
            creds.push(user.credential.clone());
            let display = if user.name.is_empty() {
                hex::encode(uid)
            } else {
                user.name.clone()
            };
            names.insert(uid, display);
        }
        let server_public_key = session::public_key(private_key)?;
        let hs = session::Server::new(private_key, &creds, padding_rate)?;
        Ok(Self {
            hs: Arc::new(hs),
            users: Arc::new(names),
            server_public_key,
        })
    }

    pub fn server_public_key(&self) -> &str {
        &self.server_public_key
    }

    pub fn session_server(&self) -> &Arc<session::Server> {
        &self.hs
    }

    pub fn user_names(&self) -> &Arc<HashMap<Uid, String>> {
        &self.users
    }

    /// Runs the probed Sudoku v2 handshake on `io`. On success returns a `MuxAcceptor`
    /// and the authenticated user name; on failure returns the raw `io` and recorded bytes.
    pub async fn accept_stream<IO>(&self, io: IO) -> AcceptedConn<IO>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let probe = ProbeStream::new(io);
        match self.hs.handshake_probe(probe).await {
            Ok((conn, uid)) => {
                let user = self.users.get(&uid).cloned().unwrap_or_default();
                let (_sess, acceptor) = MuxSession::server(conn);
                AcceptedConn::Session { acceptor, user }
            }
            Err((error, io, sent)) => AcceptedConn::Rejected { error, io, sent },
        }
    }

    /// Serves native UDP (obfuscated QUIC) on `udp`.
    pub async fn serve_udp<F, Fut>(&self, udp: UdpSocket, on_stream: F) -> io::Result<()>
    where
        F: Fn(QuicAccepted) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        serve_udp(udp, self.hs.clone(), self.users.clone(), on_stream).await
    }
}

#[cfg(test)]
mod tests;
