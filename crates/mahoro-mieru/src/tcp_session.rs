//! Ordinary sessions on authenticated TCP carriers.

mod client;
mod multiplex;
mod packet;
pub use packet::PacketIo;
mod replay;
#[cfg(test)]
mod tests;
pub mod udp;

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use tokio::io::{self as async_io, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::time::timeout;

use crate::tcp_carrier::{
    AcceptedRecord, AuthenticatedHeader, INITIAL_HEADER_LEN, Record, RecordReader, RecordWriter,
    ServerCredential, ServerKeys, authentication_error,
};
use crate::tcp_metadata::{DataDirection, SegmentKind, SessionControl, TcpMetadata};
use crate::traffic::TrafficPattern;
use crate::{append_socks_message, decode_socks_header};
pub use client::{
    ClientSession, EarlySession, MultiplexClient, MultiplexSession, SingleSessionClient,
};
pub use multiplex::SessionStream;
use replay::{PREFIX_LEN, ReplayWindow};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_DATA: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectTarget {
    Socket(SocketAddr),
    Domain { name: String, port: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionRequest {
    Connect(ConnectTarget),
    /// Each datagram carries its own destination. The initial bind hint is advisory.
    AssociateUdp,
}

/// Owns configured accounts and initial-record admission. Reuse across
/// carriers to share the replay window. Use `accept` for one logical session
/// or `serve_multiplexed` to serve ordinary CONNECT sessions on a carrier.
pub struct SingleSessionListener {
    accounts: Vec<ServerCredential>,
    admission: Mutex<Admission>,
    replay: ServerReplay,
    mandatory_hint: bool,
    profile: Arc<TrafficPattern>,
}

struct Admission {
    epoch: u32,
    keys: Vec<ServerKeys>,
}

/// Initial-record replay state that can outlive a listener configuration.
#[derive(Clone, Default)]
pub struct ServerReplay {
    tcp: Arc<Mutex<ReplayWindow>>,
    packet: Arc<Mutex<replay::PacketReplay>>,
}

/// An authenticated CONNECT request and its one logical session.
pub struct ConnectSession<IO> {
    io: IO,
    username: Box<str>,
    target: ConnectTarget,
    initial_data: Vec<u8>,
    receive: Receive,
    send: Transmit,
}

impl SingleSessionListener {
    pub fn new(username: &str, password: &[u8]) -> io::Result<Self> {
        Self::from_accounts([(username, password)])
    }

    /// Creates a listener for distinct username and password pairs. The
    /// default peer username hint orders key trials before optional fallback.
    pub fn from_accounts<'a>(
        accounts: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    ) -> io::Result<Self> {
        Self::with_replay(accounts, ServerReplay::default())
    }

    pub fn with_replay<'a>(
        accounts: impl IntoIterator<Item = (&'a str, &'a [u8])>,
        replay: ServerReplay,
    ) -> io::Result<Self> {
        let mut accounts = accounts
            .into_iter()
            .map(|(username, password)| ServerCredential::new(username, password))
            .collect::<io::Result<Vec<_>>>()?;
        accounts.sort_unstable_by(|a, b| a.username().cmp(b.username()));
        if accounts.is_empty()
            || accounts
                .windows(2)
                .any(|pair| pair[0].username() == pair[1].username())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Mieru listener requires distinct configured accounts",
            ));
        }
        let minute = current_minute()?;
        let keys = accounts
            .iter()
            .map(|account| account.keys(minute))
            .collect();
        Ok(Self {
            accounts,
            admission: Mutex::new(Admission {
                epoch: minute.div_ceil(2),
                keys,
            }),
            replay,
            mandatory_hint: false,
            profile: Arc::default(),
        })
    }

    /// Restrict first-record key trials to accounts matching the nonce hint.
    /// A matching hint never replaces authentication of the header and payload.
    #[must_use]
    pub fn with_mandatory_hint(mut self, mandatory: bool) -> Self {
        self.mandatory_hint = mandatory;
        self
    }

    /// Set the wire profile used for multiplexed carriers.
    #[must_use]
    pub fn with_traffic_pattern(mut self, profile: TrafficPattern) -> Self {
        self.profile = Arc::new(profile);
        self
    }

    pub async fn accept<IO>(&self, mut io: IO) -> io::Result<ConnectSession<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        timeout(HANDSHAKE_TIMEOUT, async {
            let mut receive_buffer = Vec::new();
            let (username, first) = read_until(&mut io, &mut receive_buffer, |input, minute| {
                self.admit_first(input, minute)
            })
            .await?;
            receive_buffer.drain(..first.record.consumed);
            let id = first.record.metadata.session_id;
            let mut receive = Receive {
                id,
                sequence: 1,
                direction: DataDirection::ClientToServer,
                cipher: first.reader,
                buffer: receive_buffer,
            };
            let mut send = Transmit {
                id,
                sequence: 0,
                direction: DataDirection::ServerToClient,
                cipher: first.writer,
                buffer: Vec::new(),
            };
            send.control(&mut io, SessionControl::OpenResponse).await?;

            let mut request = first.record.payload;
            let (target, consumed) = loop {
                if let Some(decoded) = decode_target(&request)? {
                    break decoded;
                }
                match receive.next(&mut io).await? {
                    Event::Data(payload) => request.extend_from_slice(&payload),
                    Event::Control(control, _) => {
                        if control == SessionControl::CloseRequest {
                            send.control(&mut io, SessionControl::CloseResponse).await?;
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "Mieru CONNECT",
                        ));
                    }
                }
            };
            request.drain(..consumed);
            Ok(ConnectSession {
                io,
                username,
                target,
                initial_data: request,
                receive,
                send,
            })
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Mieru CONNECT handshake"))?
    }

    fn authenticate<T>(
        &self,
        input: &[u8],
        minute: u32,
        decode: impl FnOnce(AuthenticatedHeader<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut admission = self
            .admission
            .lock()
            .map_err(|_| io::Error::other("Mieru admission state unavailable"))?;
        let epoch = minute.div_ceil(2);
        if admission.epoch != epoch {
            admission.keys = self
                .accounts
                .iter()
                .map(|account| account.keys(minute))
                .collect();
            admission.epoch = epoch;
        }
        let header = [true, false]
            .into_iter()
            .take_while(|hinted| *hinted || !self.mandatory_hint)
            .find_map(|hinted| {
                admission
                    .keys
                    .iter()
                    .filter(|keys| keys.matches_hint(input) == hinted)
                    .find_map(|keys| keys.authenticate_header(input))
            })
            .ok_or_else(authentication_error)?;
        decode(header)
    }

    fn admit_first(
        &self,
        input: &[u8],
        minute: u32,
    ) -> io::Result<Option<(Box<str>, AcceptedRecord)>> {
        if input.len() < INITIAL_HEADER_LEN {
            return Ok(None);
        }
        let Some(first) = self.authenticate(input, minute, |header| header.decode(minute))? else {
            return Ok(None);
        };
        if first.record.metadata.session_id == 0
            || first.record.metadata.sequence != 0
            || first.record.metadata.kind != control_kind(SessionControl::OpenRequest)
        {
            return Err(invalid_session());
        }
        let prefix = *input
            .first_chunk::<PREFIX_LEN>()
            .ok_or_else(invalid_session)?;
        self.replay
            .tcp
            .lock()
            .map_err(|_| io::Error::other("Mieru replay state unavailable"))?
            .reserve(prefix, Instant::now())?;
        Ok(Some((first.username().into(), first)))
    }
}

impl<IO> ConnectSession<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn target(&self) -> &ConnectTarget {
        &self.target
    }

    /// Replies with Mihomo's bound address, then passes the target to the
    /// caller's connector. A failed route closes the session.
    pub async fn relay<UP, Dial, Dialed>(mut self, connect: Dial) -> io::Result<()>
    where
        UP: AsyncRead + AsyncWrite + Unpin,
        Dial: FnOnce(ConnectTarget) -> Dialed,
        Dialed: Future<Output = io::Result<UP>>,
    {
        let mut reply = Vec::with_capacity(10);
        append_socks_message(&mut reply, 0, &[1, 0, 0, 0, 0, 0, 0]);
        self.send.data(&mut self.io, &reply).await?;
        let upstream = match connect(self.target).await {
            Ok(upstream) => upstream,
            Err(error) => {
                let close = async {
                    self.send
                        .control(&mut self.io, SessionControl::CloseRequest)
                        .await?;
                    if self.receive.finish_close(&mut self.io).await? {
                        self.send
                            .control(&mut self.io, SessionControl::CloseResponse)
                            .await?;
                    }
                    linger_before_shutdown(&mut self.io).await;
                    self.io.shutdown().await
                };
                let _ = timeout(CLOSE_TIMEOUT * 2, close).await;
                return Err(error);
            }
        };

        relay_session(
            self.io,
            upstream,
            self.initial_data,
            self.receive,
            self.send,
        )
        .await
    }
}

async fn relay_session(
    carrier: impl AsyncRead + AsyncWrite + Unpin,
    local: impl AsyncRead + AsyncWrite + Unpin,
    initial_data: Vec<u8>,
    mut receive: Receive,
    mut send: Transmit,
) -> io::Result<()> {
    let (mut from_peer, mut to_peer) = async_io::split(carrier);
    let (mut from_local, mut to_local) = async_io::split(local);
    let (peer_closing, mut peer_closed) = oneshot::channel();
    let (local_closing, mut local_closed) = oneshot::channel();

    let forward_to_local = async {
        let acknowledge = tokio::select! {
            biased;
            signal = &mut local_closed => {
                signal.is_ok() && receive.finish_close(&mut from_peer).await?
            }
            result = receive.forward(&mut from_peer, &mut to_local, &initial_data) => {
                result?;
                true
            }
        };
        let _ = peer_closing.send(acknowledge);
        Ok::<_, io::Error>(())
    };
    let forward_to_peer = async {
        let mut data = vec![0; MAX_DATA];
        let (acknowledge, initiated_close) = loop {
            tokio::select! {
                biased;
                signal = &mut peer_closed => {
                    break (signal.unwrap_or(false), false);
                }
                bytes = from_local.read(&mut data) => {
                    let bytes = bytes?;
                    if bytes == 0 {
                        let _ = local_closing.send(());
                        send.control(&mut to_peer, SessionControl::CloseRequest).await?;
                        break (peer_closed.await.unwrap_or(false), true);
                    }
                    send.data(&mut to_peer, &data[..bytes]).await?;
                }
            }
        };
        if acknowledge {
            send.control(&mut to_peer, SessionControl::CloseResponse)
                .await?;
        }
        Ok(initiated_close)
    };
    let ((), initiated_close) = tokio::try_join!(forward_to_local, forward_to_peer)?;
    if initiated_close {
        linger_before_shutdown(&mut from_peer).await;
    }
    to_peer.shutdown().await
}

async fn linger_before_shutdown(peer: &mut (impl AsyncRead + Unpin)) {
    // Give the peer a bounded opportunity to finish its logical close
    // while the underlying TCP connection is still open.
    let _ = timeout(CLOSE_TIMEOUT, peer.read(&mut [0])).await;
}

struct Receive {
    id: u32,
    sequence: u32,
    direction: DataDirection,
    cipher: RecordReader,
    buffer: Vec<u8>,
}

enum Event {
    Data(Vec<u8>),
    Control(SessionControl, u8),
}

impl Receive {
    async fn record(&mut self, io: &mut (impl AsyncRead + Unpin)) -> io::Result<Record> {
        let record = self.buffered_record(io).await?;
        self.buffer.drain(..record.consumed);
        Ok(record)
    }

    async fn buffered_record(&mut self, io: &mut (impl AsyncRead + Unpin)) -> io::Result<Record> {
        let record: Record = read_until(io, &mut self.buffer, |input, minute| {
            self.cipher.decode(input, minute)
        })
        .await?;
        if record.metadata.session_id != self.id || record.metadata.sequence != self.sequence {
            return Err(invalid_session());
        }
        self.sequence = self.sequence.wrapping_add(1);
        Ok(record)
    }

    async fn next(&mut self, io: &mut (impl AsyncRead + Unpin)) -> io::Result<Event> {
        let record = self.record(io).await?;
        match record.metadata.kind {
            SegmentKind::Data {
                direction,
                fragment: 0,
                ..
            } if direction == self.direction => Ok(Event::Data(record.payload)),
            SegmentKind::Session {
                control: control @ (SessionControl::CloseRequest | SessionControl::CloseResponse),
                status,
            } if record.payload.is_empty() => Ok(Event::Control(control, status)),
            _ => Err(invalid_session()),
        }
    }

    async fn forward(
        &mut self,
        peer: &mut (impl AsyncRead + Unpin),
        local: &mut (impl AsyncWrite + Unpin),
        initial: &[u8],
    ) -> io::Result<()> {
        local.write_all(initial).await?;
        loop {
            match self.next(peer).await? {
                Event::Data(payload) => local.write_all(&payload).await?,
                Event::Control(SessionControl::CloseRequest, _) => return Ok(()),
                Event::Control(_, _) => return Err(invalid_session()),
            }
        }
    }

    async fn finish_close(&mut self, peer: &mut (impl AsyncRead + Unpin)) -> io::Result<bool> {
        let finish = async {
            loop {
                match self.next(peer).await {
                    Ok(Event::Data(_) | Event::Control(SessionControl::CloseResponse, _)) => {}
                    Ok(Event::Control(_, _)) => return Ok(true),
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
                    Err(error) => return Err(error),
                }
            }
        };
        match timeout(CLOSE_TIMEOUT, finish).await {
            Ok(result) => result,
            Err(_) => Ok(false),
        }
    }
}

struct Transmit {
    id: u32,
    sequence: u32,
    direction: DataDirection,
    cipher: RecordWriter,
    buffer: Vec<u8>,
}

impl Transmit {
    async fn control(
        &mut self,
        io: &mut (impl AsyncWrite + Unpin),
        control: SessionControl,
    ) -> io::Result<()> {
        self.write(io, control_kind(control), b"").await
    }

    async fn data(&mut self, io: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> io::Result<()> {
        self.write(
            io,
            SegmentKind::Data {
                direction: self.direction,
                acknowledged_before: 0,
                receive_window: 4096,
                fragment: 0,
                prefix_padding: 0,
            },
            data,
        )
        .await
    }

    async fn write(
        &mut self,
        io: &mut (impl AsyncWrite + Unpin),
        kind: SegmentKind,
        payload: &[u8],
    ) -> io::Result<()> {
        let metadata = TcpMetadata {
            minute: current_minute()?,
            session_id: self.id,
            sequence: self.sequence,
            payload_len: u16::try_from(payload.len()).map_err(io::Error::other)?,
            suffix_padding: 0,
            kind,
        };
        self.buffer.clear();
        self.cipher
            .append(&mut self.buffer, &metadata, payload, b"", b"")?;
        io.write_all(&self.buffer).await?;
        self.sequence = self.sequence.wrapping_add(1);
        Ok(())
    }
}

fn control_kind(control: SessionControl) -> SegmentKind {
    SegmentKind::Session { control, status: 0 }
}

async fn read_until<T>(
    io: &mut (impl AsyncRead + Unpin),
    buffer: &mut Vec<u8>,
    mut decode: impl FnMut(&[u8], u32) -> io::Result<Option<T>>,
) -> io::Result<T> {
    let mut incoming = [0; 4096];
    loop {
        if let Some(decoded) = decode(buffer, current_minute()?)? {
            return Ok(decoded);
        }
        let bytes = io.read(&mut incoming).await?;
        if bytes == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Mieru record"));
        }
        buffer.extend_from_slice(&incoming[..bytes]);
    }
}

fn decode_target(input: &[u8]) -> io::Result<Option<(ConnectTarget, usize)>> {
    let Some((1, address)) = decode_socks_header(input)? else {
        return if input.len() < 3 {
            Ok(None)
        } else {
            Err(invalid_session())
        };
    };
    Ok(decode_address(address)?.map(|(target, used)| (target, used + 3)))
}

fn decode_request(input: &[u8]) -> io::Result<Option<(SessionRequest, usize)>> {
    let Some((command, address)) = decode_socks_header(input)? else {
        return Ok(None);
    };
    if !matches!(command, 1 | 3) {
        return Err(invalid_session());
    }
    Ok(decode_address(address)?.map(|(target, used)| {
        let request = if command == 1 {
            SessionRequest::Connect(target)
        } else {
            SessionRequest::AssociateUdp
        };
        (request, used + 3)
    }))
}

fn encode_address(address: &mut Vec<u8>, target: &ConnectTarget) -> io::Result<()> {
    let port = match target {
        ConnectTarget::Socket(socket) => {
            match socket.ip().to_canonical() {
                IpAddr::V4(address_v4) => {
                    address.push(1);
                    address.extend_from_slice(&address_v4.octets());
                }
                IpAddr::V6(address_v6) => {
                    address.push(4);
                    address.extend_from_slice(&address_v6.octets());
                }
            }
            socket.port()
        }
        ConnectTarget::Domain { name, port } => {
            let len = u8::try_from(name.len())
                .ok()
                .filter(|&len| len != 0)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid Mieru SOCKS hostname length",
                    )
                })?;
            address.extend_from_slice(&[3, len]);
            address.extend_from_slice(name.as_bytes());
            *port
        }
    };
    address.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

fn decode_address(address: &[u8]) -> io::Result<Option<(ConnectTarget, usize)>> {
    let Some((&family, address)) = address.split_first() else {
        return Ok(None);
    };
    let (host, used) = match family {
        1 => {
            let Some(bytes) = address.first_chunk::<4>() else {
                return Ok(None);
            };
            (ConnectTarget::Socket((Ipv4Addr::from(*bytes), 0).into()), 4)
        }
        4 => {
            let Some(bytes) = address.first_chunk::<16>() else {
                return Ok(None);
            };
            (
                ConnectTarget::Socket((Ipv6Addr::from(*bytes), 0).into()),
                16,
            )
        }
        3 => {
            let Some((&len, domain)) = address.split_first() else {
                return Ok(None);
            };
            let Some(bytes) = domain.get(..usize::from(len)) else {
                return Ok(None);
            };
            let name = std::str::from_utf8(bytes).map_err(|_| invalid_session())?;
            (
                ConnectTarget::Domain {
                    name: name.into(),
                    port: 0,
                },
                1 + usize::from(len),
            )
        }
        _ => return Err(invalid_session()),
    };
    let Some(port) = address[used..].first_chunk::<2>() else {
        return Ok(None);
    };
    let port = u16::from_be_bytes(*port);
    let target = match host {
        ConnectTarget::Socket(mut address) => {
            address.set_port(port);
            ConnectTarget::Socket(address)
        }
        ConnectTarget::Domain { name, .. } => ConnectTarget::Domain { name, port },
    };
    Ok(Some((target, 3 + used)))
}

fn current_minute() -> io::Result<u32> {
    let elapsed = SystemTime::UNIX_EPOCH.elapsed().map_err(io::Error::other)?;
    u32::try_from(elapsed.as_secs() / 60).map_err(io::Error::other)
}

fn invalid_session() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid ordinary Mieru TCP session",
    )
}
