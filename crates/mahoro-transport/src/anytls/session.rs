mod pool;
mod stream;

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::io::{self, Cursor};
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use bytes::Bytes;
use mahoro_common::buffer_pool::{PooledBuffer, UDP_RECEIVE_BUFFER_SIZE};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::{CancellationToken, DropGuard};

use super::pipe::{self, Writer};
use super::util::{decode_settings, encode_settings, watch_deadline};
use super::{PaddingScheme, read_authentication};
use crate::socks5::SocksAddr;

pub use pool::{PoolOptions, SessionPool};
pub use stream::Stream;

const SYN: u8 = 1;
const DATA: u8 = 2;
const FIN: u8 = 3;
const SETTINGS: u8 = 4;
const ALERT: u8 = 5;
const PADDING_UPDATE: u8 = 6;
const SYN_ACK: u8 = 7;
const HEART_REQUEST: u8 = 8;
const HEART_RESPONSE: u8 = 9;
const SERVER_SETTINGS: u8 = 10;
const HEADER_LEN: usize = 7;
const MAX_PAYLOAD: usize = u16::MAX as usize;
const OPEN_TIMEOUT: Duration = Duration::from_secs(3);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Holds the scheme learned from a server across sessions of one client.
#[derive(Clone)]
pub struct ClientPadding(Arc<RwLock<Arc<PaddingScheme>>>);

impl ClientPadding {
    pub fn new(scheme: PaddingScheme) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(scheme))))
    }

    #[must_use]
    pub fn current(&self) -> Arc<PaddingScheme> {
        self.0.read().unwrap().clone()
    }
}

/// A client-side carrier that can open multiple logical streams.
#[derive(Clone)]
pub struct ClientSession(Arc<ClientInner>);

struct ClientInner {
    session: Arc<Session>,
    stream_id: AsyncMutex<u32>,
    settings: Vec<u8>,
    _driver: JoinSet<io::Result<()>>,
}

impl ClientSession {
    /// Authenticates on an established carrier. The first open sends client settings.
    pub async fn start(
        io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        password: &[u8],
        padding: ClientPadding,
        metadata: &str,
    ) -> io::Result<Self> {
        Self::start_inner(Box::new(io), password, padding, metadata).await
    }

    async fn start_inner(
        mut io: Box<dyn crate::sing_mux::MuxStream>,
        password: &[u8],
        padding: ClientPadding,
        metadata: &str,
    ) -> io::Result<Self> {
        let scheme = padding.current();
        let settings = encode_settings(&[
            (b"v", b"2"),
            (b"client", metadata.as_bytes()),
            (b"padding-md5", scheme.digest().as_bytes()),
        ]);
        let settings = frame(SETTINGS, 0, &settings)?;
        let auth = scheme.authentication(password)?;
        timeout(WRITE_TIMEOUT, async {
            io.write_all(&auth).await?;
            io.flush().await
        })
        .await??;

        let (session, outgoing) = Session::new();
        let mut driver = JoinSet::new();
        let shared = session.clone();
        driver.spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(io);
            drive(
                &mut reader,
                &mut writer,
                shared,
                outgoing,
                Role::Client(padding),
                None,
            )
            .await
        });
        Ok(Self(Arc::new(ClientInner {
            session,
            stream_id: AsyncMutex::new(0),
            settings,
            _driver: driver,
        })))
    }

    pub async fn open(&self, destination: &SocksAddr) -> io::Result<Stream> {
        let address = destination.to_bytes()?;
        let client = &self.0;
        let mut last_id = client.stream_id.lock().await;
        let id = last_id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("AnyTLS stream IDs exhausted"))?;
        let mut record = if *last_id == 0 {
            client.settings.clone()
        } else {
            Vec::new()
        };
        append_frame(&mut record, SYN, id, &[])?;
        append_frame(&mut record, DATA, id, &address)?;

        let session = &client.session;
        let mut stream = session
            .register(id, Some(client.clone()))
            .ok_or(io::ErrorKind::BrokenPipe)?;
        if id > 1 && session.version.load(Relaxed) >= 2 {
            session.watch_open();
        }
        let result = timeout(WRITE_TIMEOUT, async {
            session.send(Outgoing::Record(record)).await?;
            *last_id = id;
            stream.opened = true;
            session.flush().await
        })
        .await
        .map_err(io::Error::from)
        .and_then(|result| result);
        if let Err(error) = result {
            session.closed.cancel();
            return Err(error);
        }
        Ok(stream)
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.0.session.closed.is_cancelled()
    }

    pub fn close(&self) {
        self.0.session.closed.cancel();
    }
}

/// Authenticates the carrier and runs one handler for each incoming logical stream.
/// Read the SOCKS address from the stream before relaying data and report the dial result.
pub async fn serve<IO, User, Handler, Task>(
    mut io: IO,
    padding: Arc<PaddingScheme>,
    authenticate: impl FnOnce(&[u8; 32]) -> Option<User>,
    handle: Handler,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
    User: Clone + Send,
    Handler: Fn(User, Stream) -> Task + Send,
    Task: Future<Output = ()> + Send + 'static,
{
    let (user, unread) = {
        // Mihomo parses the complete authentication prefix from a single packet-buffer read.
        let mut packet = PooledBuffer::new(UDP_RECEIVE_BUFFER_SIZE);
        let received = io.read(&mut packet).await?;
        let mut unread = &packet[..received];
        let user = read_authentication(&mut unread, authenticate).await?;
        (user, Bytes::copy_from_slice(unread))
    };
    let mut on_open = move |stream| {
        tokio::spawn(handle(user.clone(), stream));
    };
    serve_inner(&mut io, unread, padding, &mut on_open).await
}

async fn serve_inner(
    io: &mut dyn crate::sing_mux::MuxStream,
    unread: Bytes,
    padding: Arc<PaddingScheme>,
    on_open: &mut (dyn FnMut(Stream) + Send),
) -> io::Result<()> {
    let (reader, mut writer) = tokio::io::split(io);
    let mut reader = Cursor::new(unread).chain(reader);
    let (session, outgoing) = Session::new();
    drive(
        &mut reader,
        &mut writer,
        session,
        outgoing,
        Role::Server(padding),
        Some(on_open),
    )
    .await
}

enum Role {
    Client(ClientPadding),
    Server(Arc<PaddingScheme>),
}

enum Outgoing {
    Record(Vec<u8>),
    Flush(oneshot::Sender<()>),
}

struct Peer {
    input: Writer,
    error: Arc<Mutex<Option<String>>>,
    lease: Option<pool::Lease>,
}

struct Session {
    peers: Mutex<HashMap<u32, Peer>>,
    outgoing: mpsc::Sender<Outgoing>,
    version: AtomicU8,
    open_watch: Mutex<Option<DropGuard>>,
    closed: CancellationToken,
}

struct SessionGuard(Arc<Session>);

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0.closed.cancel();
        self.0.peers.lock().unwrap().clear();
    }
}

impl Session {
    fn new() -> (Arc<Self>, mpsc::Receiver<Outgoing>) {
        let (outgoing, receiver) = mpsc::channel(32);
        let session = Self {
            peers: Mutex::default(),
            outgoing,
            version: AtomicU8::new(0),
            open_watch: Mutex::default(),
            closed: CancellationToken::new(),
        };
        (Arc::new(session), receiver)
    }

    fn register(self: &Arc<Self>, id: u32, client: Option<Arc<ClientInner>>) -> Option<Stream> {
        let mut peers = self.peers.lock().unwrap();
        if self.closed.is_cancelled() {
            return None;
        }
        let Entry::Vacant(slot) = peers.entry(id) else {
            return None;
        };
        let (reader, input) = pipe::pipe();
        let error = Arc::new(Mutex::new(None));
        slot.insert(Peer {
            input,
            error: error.clone(),
            lease: None,
        });
        Some(Stream::new(id, self.clone(), reader, error, client))
    }

    fn watch_open(&self) {
        let closed = self.closed.clone();
        // Replacing the guard cancels the previous session-wide watcher.
        let mut watch = self.open_watch.lock().unwrap();
        drop(watch.take());
        *watch = Some(watch_deadline(&self.closed, OPEN_TIMEOUT, move || {
            closed.cancel();
        }));
    }

    async fn send(&self, record: Outgoing) -> io::Result<()> {
        self.outgoing.send(record).await.map_err(broken_pipe)
    }

    async fn flush(&self) -> io::Result<()> {
        let (send, recv) = oneshot::channel();
        self.send(Outgoing::Flush(send)).await?;
        recv.await.map_err(broken_pipe)
    }

    async fn control(&self, command: u8, id: u32, data: &[u8]) -> io::Result<()> {
        let record = frame(command, id, data)?;
        timeout(WRITE_TIMEOUT, async {
            self.send(Outgoing::Record(record)).await?;
            self.flush().await
        })
        .await?
    }
}

async fn drive(
    reader: &mut (dyn AsyncRead + Unpin + Send),
    writer: &mut (dyn AsyncWrite + Unpin + Send),
    session: Arc<Session>,
    outgoing: mpsc::Receiver<Outgoing>,
    role: Role,
    on_open: Option<&mut (dyn FnMut(Stream) + Send)>,
) -> io::Result<()> {
    let session = SessionGuard(session);
    let active = &session.0;
    tokio::select! {
        () = active.closed.cancelled() => Ok(()),
        result = receive(reader, active, &role, on_open) => result,
        result = transmit(writer, outgoing, &role) => result,
    }
}

async fn transmit(
    writer: &mut (dyn AsyncWrite + Unpin + Send),
    mut outgoing: mpsc::Receiver<Outgoing>,
    role: &Role,
) -> io::Result<()> {
    let mut padding = match role {
        Role::Client(padding) => Some(padding),
        Role::Server(_) => None,
    };
    let mut packet = 0;
    while let Some(record) = outgoing.recv().await {
        let data = match record {
            Outgoing::Record(data) => data,
            Outgoing::Flush(done) => {
                let _ = done.send(());
                continue;
            }
        };
        if let Some(active) = padding {
            packet += 1;
            let scheme = active.current();
            if packet < scheme.stop() {
                scheme.write_record(&mut *writer, packet, &data).await?;
                continue;
            }
            padding = None;
        }
        writer.write_all(&data).await?;
        writer.flush().await?;
    }
    Ok(())
}

async fn receive(
    reader: &mut (dyn AsyncRead + Unpin + Send),
    session: &Arc<Session>,
    role: &Role,
    mut on_open: Option<&mut (dyn FnMut(Stream) + Send)>,
) -> io::Result<()> {
    let mut received_settings = false;
    loop {
        let mut header = [0; HEADER_LEN];
        if reader.read(&mut header[..1]).await? == 0 {
            return Ok(());
        }
        reader.read_exact(&mut header[1..]).await?;
        let [command, a, b, c, d, high, low] = header;
        let id = u32::from_be_bytes([a, b, c, d]);
        if command == SYN_ACK && matches!(role, Role::Client(_)) {
            // An ACK stops the timer before the optional error body is read.
            drop(session.open_watch.lock().unwrap().take());
        }
        let mut data = vec![0; usize::from(u16::from_be_bytes([high, low]))];
        reader.read_exact(&mut data).await?;
        match (command, role) {
            (SYN, Role::Server(_)) => {
                if !received_settings {
                    let alert = b"client did not send its settings";
                    session.control(ALERT, 0, alert).await?;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "missing AnyTLS settings",
                    ));
                }
                if let Some(open) = &mut on_open
                    && let Some(stream) = session.register(id, None)
                {
                    open(stream);
                }
            }
            (SETTINGS, Role::Server(padding)) if !data.is_empty() => {
                received_settings = true;
                let (version, digest) = settings(&data);
                if digest != padding.digest().as_bytes() {
                    session.control(PADDING_UPDATE, 0, padding.raw()).await?;
                }
                if let Some(version) = version.filter(|&version| version >= 2) {
                    session.version.store(version as u8, Relaxed);
                    let settings = encode_settings(&[(b"v", b"2")]);
                    session.control(SERVER_SETTINGS, 0, &settings).await?;
                }
            }
            (SERVER_SETTINGS, Role::Client(_)) => {
                if let Some(version) = settings(&data).0 {
                    session.version.store(version as u8, Relaxed);
                }
            }
            (PADDING_UPDATE, Role::Client(padding)) => {
                if let Ok(scheme) = PaddingScheme::parse(&data) {
                    *padding.0.write().unwrap() = Arc::new(scheme);
                }
            }
            (DATA, _) if !data.is_empty() => {
                let input = session
                    .peers
                    .lock()
                    .unwrap()
                    .get(&id)
                    .map(|peer| peer.input.clone());
                if let Some(input) = input {
                    input.deliver(Bytes::from(data)).await;
                }
            }
            (FIN, _) => {
                session.peers.lock().unwrap().remove(&id);
            }
            (SYN_ACK, Role::Client(_)) if !data.is_empty() => {
                let rejected = session.peers.lock().unwrap().remove(&id);
                if let Some(peer) = rejected {
                    *peer.error.lock().unwrap() =
                        Some(format!("remote: {}", String::from_utf8_lossy(&data)));
                    let result = session.control(FIN, id, &[]).await;
                    if result.is_err() {
                        session.closed.cancel();
                    }
                    drop(peer);
                    result?;
                }
            }
            (HEART_REQUEST, _) => session.control(HEART_RESPONSE, id, &[]).await?,
            (ALERT, _) if !data.is_empty() => {
                return Err(io::Error::other(format!(
                    "AnyTLS alert: {}",
                    String::from_utf8_lossy(&data)
                )));
            }
            _ => {}
        }
    }
}

fn settings(data: &[u8]) -> (Option<i64>, &[u8]) {
    let fields = decode_settings(data);
    let version = fields
        .get(b"v".as_slice())
        .and_then(|value| std::str::from_utf8(value).ok())
        .and_then(|value| value.parse().ok());
    let digest = fields
        .get(b"padding-md5".as_slice())
        .copied()
        .unwrap_or(&[]);
    (version, digest)
}

fn frame(command: u8, id: u32, data: &[u8]) -> io::Result<Vec<u8>> {
    let mut record = Vec::with_capacity(HEADER_LEN + data.len());
    append_frame(&mut record, command, id, data)?;
    Ok(record)
}

fn append_frame(record: &mut Vec<u8>, command: u8, id: u32, data: &[u8]) -> io::Result<()> {
    let length = u16::try_from(data.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "AnyTLS frame exceeds 65535 bytes",
        )
    })?;
    record.push(command);
    record.extend_from_slice(&id.to_be_bytes());
    record.extend_from_slice(&length.to_be_bytes());
    record.extend_from_slice(data);
    Ok(())
}

fn broken_pipe(_: impl Sized) -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}
