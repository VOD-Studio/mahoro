mod multiplex;

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;
use zeroize::Zeroizing;

use super::replay::{PREFIX_LEN, ReplayWindow};
use super::{
    ConnectTarget, Event, HANDSHAKE_TIMEOUT, Receive, Transmit, control_kind, current_minute,
    decode_address, encode_address, invalid_session, relay_session,
};
use crate::tcp_carrier;
use crate::tcp_metadata::{DataDirection, SegmentKind, SessionControl};
use crate::traffic::TrafficPattern;
use crate::{append_socks_message, decode_socks_header};
pub(super) use multiplex::Open;
pub use multiplex::{EarlySession, MultiplexClient, MultiplexSession};

/// Client credentials and replay admission for one account. Reuse across
/// connected TCP carriers to share admission for the first server record.
pub struct SingleSessionClient {
    pub(super) username: Box<str>,
    pub(super) password: Zeroizing<Vec<u8>>,
    responses: Arc<Mutex<ReplayWindow>>,
    pub(super) profile: Arc<TrafficPattern>,
}

/// An ordinary authenticated TCP CONNECT with a successful SOCKS response.
pub struct ClientSession<IO> {
    io: IO,
    bound_address: ConnectTarget,
    initial_data: Vec<u8>,
    receive: Receive,
    send: Transmit,
}

impl SingleSessionClient {
    pub fn new(username: &str, password: &[u8]) -> io::Result<Self> {
        tcp_carrier::validate_credentials(username, password)?;
        Ok(Self {
            username: username.into(),
            password: Zeroizing::new(password.to_vec()),
            responses: Arc::new(Mutex::new(ReplayWindow::default())),
            profile: Arc::default(),
        })
    }

    /// Set the wire profile used for multiplexed carriers.
    #[must_use]
    pub fn with_traffic_pattern(mut self, profile: TrafficPattern) -> Self {
        self.profile = Arc::new(profile);
        self
    }

    /// Opens one session on an already connected carrier.
    pub async fn connect<IO>(
        &self,
        mut io: IO,
        target: &ConnectTarget,
    ) -> io::Result<ClientSession<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let id = random_session_id()?;
        let (reader, writer) =
            tcp_carrier::client(&self.username, &self.password, current_minute()?)?;
        let mut receive = Receive {
            id,
            sequence: 0,
            direction: DataDirection::ServerToClient,
            cipher: reader,
            buffer: Vec::new(),
        };
        let mut send = Transmit {
            id,
            sequence: 0,
            direction: DataDirection::ClientToServer,
            cipher: writer,
            buffer: Vec::new(),
        };
        let request = encode_request(1, target)?;
        timeout(HANDSHAKE_TIMEOUT, async {
            send.write(&mut io, control_kind(SessionControl::OpenRequest), &request)
                .await?;
            let open = receive.buffered_record(&mut io).await?;
            let prefix = *receive
                .buffer
                .first_chunk::<PREFIX_LEN>()
                .ok_or_else(invalid_session)?;
            match open.metadata.kind {
                SegmentKind::Session {
                    control: SessionControl::OpenResponse,
                    status,
                } => {
                    self.admit_response(prefix)?;
                    if status != 0 {
                        return Err(session_closed(status));
                    }
                }
                SegmentKind::Session {
                    control: SessionControl::CloseRequest,
                    status,
                } if open.payload.is_empty() => {
                    self.admit_response(prefix)?;
                    send.control(&mut io, SessionControl::CloseResponse).await?;
                    return Err(session_closed(status));
                }
                _ => return Err(invalid_session()),
            }
            receive.buffer.drain(..open.consumed);
            let mut reply = open.payload;
            let (bound_address, consumed) = loop {
                if let Some(decoded) = decode_reply(&reply)? {
                    break decoded;
                }
                match receive.next(&mut io).await? {
                    Event::Data(payload) => reply.extend_from_slice(&payload),
                    Event::Control(SessionControl::CloseRequest, status) => {
                        send.control(&mut io, SessionControl::CloseResponse).await?;
                        return Err(session_closed(status));
                    }
                    Event::Control(_, _) => return Err(invalid_session()),
                }
            };
            reply.drain(..consumed);
            Ok(ClientSession {
                io,
                bound_address,
                initial_data: reply,
                receive,
                send,
            })
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Mieru CONNECT handshake"))?
    }

    fn admit_response(&self, prefix: [u8; PREFIX_LEN]) -> io::Result<()> {
        reserve_response(&self.responses, prefix)
    }
}

fn reserve_response(responses: &Mutex<ReplayWindow>, prefix: [u8; PREFIX_LEN]) -> io::Result<()> {
    responses
        .lock()
        .map_err(|_| io::Error::other("Mieru admission state unavailable"))?
        .reserve(prefix, Instant::now())
}

impl<IO> ClientSession<IO>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    pub fn bound_address(&self) -> &ConnectTarget {
        &self.bound_address
    }

    /// Forwards data and orderly closure to a connected local application.
    pub async fn relay(self, application: impl AsyncRead + AsyncWrite + Unpin) -> io::Result<()> {
        relay_session(
            self.io,
            application,
            self.initial_data,
            self.receive,
            self.send,
        )
        .await
    }
}

pub(super) fn random_session_id() -> io::Result<u32> {
    loop {
        let id = getrandom::u32().map_err(|error| io::Error::other(error.to_string()))?;
        if id != 0 {
            return Ok(id);
        }
    }
}

fn encode_request(command: u8, target: &ConnectTarget) -> io::Result<Vec<u8>> {
    let mut address = Vec::with_capacity(19);
    encode_address(&mut address, target)?;
    let mut request = Vec::with_capacity(3 + address.len());
    append_socks_message(&mut request, command, &address);
    Ok(request)
}

pub(super) fn decode_reply(reply: &[u8]) -> io::Result<Option<(ConnectTarget, usize)>> {
    let Some((status, address)) = decode_socks_header(reply)? else {
        return Ok(None);
    };
    let Some((target, used)) = decode_address(address)? else {
        return Ok(None);
    };
    if status != 0 {
        return Err(socks_error(status));
    }
    Ok(Some((target, used + 3)))
}

fn session_closed(status: u8) -> io::Error {
    match status {
        0 => io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "server closed Mieru CONNECT before its SOCKS response",
        ),
        1 => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Mieru server user quota exhausted (session status 1)",
        ),
        status => io::Error::other(format!("Mieru server session status {status}")),
    }
}

fn socks_error(status: u8) -> io::Error {
    let kind = match status {
        2 => io::ErrorKind::PermissionDenied,
        3 => io::ErrorKind::NetworkUnreachable,
        4 => io::ErrorKind::HostUnreachable,
        5 => io::ErrorKind::ConnectionRefused,
        6 => io::ErrorKind::TimedOut,
        7 | 8 => io::ErrorKind::Unsupported,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, format!("server returned socks5 error code {status}"))
}
