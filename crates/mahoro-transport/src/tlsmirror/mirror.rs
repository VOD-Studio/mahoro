use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use mahoro_net::dialer::DEFAULT_TCP_TIMEOUT;
use mahoro_tls::client::{TlsClient, TlsClientOptions};
use mahoro_tls::fingerprint;
use tokio::io::{
    self as asynchronous, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
    BufReader, DuplexStream, ReadBuf, ReadHalf, WriteHalf,
};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until, timeout};

use super::enrollment::{HandshakeRandoms, Registration, Registry};
use super::{
    ALERT, APPLICATION_DATA, CHANGE_CIPHER_SPEC, Direction, HANDSHAKE, HandshakeKeys,
    HandshakePrefix, MAX_RECORD_PAYLOAD, OpenedRecord, Receiver, Record, RecordOptions,
    RecordReader, Sender, TrafficGenerator, client_random, has_zero_explicit_nonce,
    peek_first_handshake, server_hello,
};

pub const RECOMMENDED_EXPLICIT_NONCE_SUITES: &[u16] = &[
    156, 157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173,
    49195, 49196, 49197, 49198, 49199, 49200, 49201, 49202, 49290, 49291, 49293, 49316, 49317,
    49318, 49319, 49320, 49321, 49322, 49323, 49324, 49325, 49326, 49327, 52392, 52393, 52394,
    52395, 52396, 52397, 52398,
];

const PIPE_CAPACITY: usize = 65_536;
const QUEUE_CAPACITY: usize = 100;

#[derive(Clone)]
pub struct MirrorConfig {
    pub primary_key: [u8; 32],
    pub explicit_nonce_cipher_suites: Vec<u16>,
    pub padding: bool,
    pub sequence_watermark: bool,
    pub first_write_delay: Duration,
}

impl MirrorConfig {
    pub fn new(primary_key: [u8; 32]) -> Self {
        Self {
            primary_key,
            explicit_nonce_cipher_suites: Vec::new(),
            padding: false,
            sequence_watermark: false,
            first_write_delay: Duration::ZERO,
        }
    }
}

/// The authenticated transport carried alongside the TLS connection.
pub struct MirrorStream {
    application: DuplexStream,
    worker: JoinHandle<io::Result<()>>,
    cover: Option<JoinHandle<()>>,
    progress: Arc<Mutex<WriteProgress>>,
    queued: u64,
    handshake: Arc<Mutex<Handshake>>,
}

impl MirrorStream {
    pub fn handshake_randoms(&self) -> io::Result<HandshakeRandoms> {
        self.handshake
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .randoms()
            .ok_or_else(|| io::Error::other("tlsmirror: handshake randoms are missing"))
    }
}

impl Drop for MirrorStream {
    fn drop(&mut self) {
        if let Some(cover) = self.cover.take() {
            cover.abort();
        }
        self.worker.abort();
    }
}

impl AsyncRead for MirrorStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.application).poll_read(cx, buffer)
    }
}

impl AsyncWrite for MirrorStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let count = std::task::ready!(Pin::new(&mut self.application).poll_write(cx, buffer))?;
        self.queued = self.queued.wrapping_add(count as u64);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut progress = self
            .progress
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if progress.sent == self.queued {
            return Poll::Ready(Ok(()));
        }
        if progress.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        progress.waiter = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.application).poll_shutdown(cx)
    }
}

pub async fn dial<IO>(
    carrier: IO,
    tls_options: &TlsClientOptions,
    server_name: &str,
    config: MirrorConfig,
) -> io::Result<MirrorStream>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    dial_with_traffic(carrier, tls_options, server_name, config, None).await
}

pub async fn dial_with_traffic<IO>(
    carrier: IO,
    tls_options: &TlsClientOptions,
    server_name: &str,
    config: MirrorConfig,
    traffic: Option<Arc<TrafficGenerator>>,
) -> io::Result<MirrorStream>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let sequence_nonces = !config.explicit_nonce_cipher_suites.is_empty();
    let (cover, client_side) = asynchronous::duplex(PIPE_CAPACITY);
    let mut stream = start(
        client_side,
        carrier,
        Direction::ClientToServer,
        config,
        None,
        None,
    );
    let handshake_error =
        |error| io::Error::other(format!("tlsmirror: carrier handshake failed: {error}"));
    if tls_options
        .client_fingerprint
        .as_deref()
        .is_some_and(fingerprint::supported)
    {
        let cover =
            match fingerprint::connect(cover, tls_options, server_name, sequence_nonces).await {
                Ok(cover) => cover,
                Err((error, mut cover)) => {
                    // Keep the read half alive until the relay sends the queued
                    // TLS alert or reaches EOF on this half-closed carrier.
                    let _ = cover.shutdown().await;
                    let _ = timeout(DEFAULT_TCP_TIMEOUT, &mut stream.worker).await;
                    return Err(handshake_error(error));
                }
            };
        let protocol = cover.alpn_protocol().map(<[u8]>::to_vec);
        return attach_cover(stream, cover, protocol, traffic).await;
    }
    let tls = if sequence_nonces {
        TlsClient::new_with_tls12_sequence_nonces(tls_options)
    } else {
        TlsClient::new(tls_options)
    }
    .map_err(|error| {
        io::Error::other(format!("tlsmirror: invalid carrier configuration: {error}"))
    })?;
    let cover = tls
        .connect(cover, server_name)
        .await
        .map_err(handshake_error)?;
    let protocol = cover.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    attach_cover(stream, cover, protocol, traffic).await
}

async fn attach_cover(
    mut stream: MirrorStream,
    mut cover: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    protocol: Option<Vec<u8>>,
    traffic: Option<Arc<TrafficGenerator>>,
) -> io::Result<MirrorStream> {
    if let Some(traffic) = traffic {
        let waits = traffic.waits_for_ready();
        let (ready, readiness) = oneshot::channel();
        stream.cover = Some(tokio::spawn(async move {
            traffic.drive(cover, protocol.as_deref(), ready).await;
        }));
        if waits && readiness.await.is_err() {
            return Err(io::Error::other(
                "tlsmirror: carrier traffic generator exited before ready",
            ));
        }
    } else {
        stream.cover = Some(tokio::spawn(async move {
            let _ = asynchronous::copy(&mut cover, &mut asynchronous::sink()).await;
        }));
    }
    Ok(stream)
}

/// Relays TLS to the configured upstream and accepts after the first authenticated record.
pub async fn accept<Client, Forward>(
    carrier: Client,
    forward: Forward,
    config: MirrorConfig,
) -> io::Result<MirrorStream>
where
    Client: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    Forward: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    accept_inner(carrier, forward, config, None).await
}

/// Relays the TLS carrier and registers its handshake before forwarding the ServerHello.
pub async fn accept_with_enrollment<Client, Forward>(
    carrier: Client,
    forward: Forward,
    config: MirrorConfig,
    registry: Arc<Registry>,
) -> io::Result<MirrorStream>
where
    Client: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    Forward: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    accept_inner(carrier, forward, config, Some(registry)).await
}

async fn accept_inner<Client, Forward>(
    carrier: Client,
    forward: Forward,
    config: MirrorConfig,
    registry: Option<Arc<Registry>>,
) -> io::Result<MirrorStream>
where
    Client: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    Forward: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (activate, ready) = oneshot::channel();
    let mut stream = start(
        carrier,
        forward,
        Direction::ServerToClient,
        config,
        Some(activate),
        registry,
    );
    if ready.await.is_err() {
        return match (&mut stream.worker).await {
            Ok(Err(error)) => Err(error),
            _ => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "tlsmirror: carrier closed before authentication",
            )),
        };
    }
    Ok(stream)
}

fn start<Client, Server>(
    client: Client,
    server: Server,
    outbound: Direction,
    config: MirrorConfig,
    activate: Option<oneshot::Sender<()>>,
    registry: Option<Arc<Registry>>,
) -> MirrorStream
where
    Client: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    Server: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (application, worker) = asynchronous::duplex(PIPE_CAPACITY);
    let progress = Arc::new(Mutex::new(WriteProgress::default()));
    let writer = Writer(Arc::clone(&progress));
    let handshake = Arc::new(Mutex::new(Handshake::default()));
    let worker_handshake = handshake.clone();
    let worker = tokio::spawn(async move {
        let (client_read, client_write) = asynchronous::split(client);
        let (server_read, server_write) = asynchronous::split(server);
        let (app_read, app_write) = asynchronous::split(worker);
        let shared = Session {
            config,
            handshake: worker_handshake,
            activate: Mutex::new(activate),
            writer,
            registry,
            registration: Mutex::new(None),
        };
        let client_outbound = outbound == Direction::ClientToServer;
        let (c2s, s2c) = if client_outbound {
            (Local::Send(app_read), Local::Receive(app_write))
        } else {
            (Local::Receive(app_write), Local::Send(app_read))
        };
        tokio::select! {
            result = drive(client_read, server_write, Direction::ClientToServer, c2s, &shared) => result,
            result = drive(server_read, client_write, Direction::ServerToClient, s2c, &shared) => result,
        }
    });
    MirrorStream {
        application,
        worker,
        cover: None,
        progress,
        queued: 0,
        handshake,
    }
}

#[derive(Default)]
struct WriteProgress {
    sent: u64,
    closed: bool,
    waiter: Option<Waker>,
}

struct Writer(Arc<Mutex<WriteProgress>>);

impl Writer {
    fn sent(&self, count: usize) {
        let waiter = {
            let mut progress = self.0.lock().unwrap_or_else(|error| error.into_inner());
            progress.sent = progress.sent.wrapping_add(count as u64);
            progress.waiter.take()
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        let waiter = {
            let mut progress = self.0.lock().unwrap_or_else(|error| error.into_inner());
            progress.closed = true;
            progress.waiter.take()
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }
}

#[derive(Default)]
struct Handshake {
    client_random: Option<[u8; 32]>,
    server_hello: Option<([u8; 32], bool)>,
}

impl Handshake {
    fn randoms(&self) -> Option<HandshakeRandoms> {
        let (server, _) = self.server_hello?;
        Some(HandshakeRandoms {
            client: self.client_random?,
            server,
        })
    }
}

struct Session {
    config: MirrorConfig,
    handshake: Arc<Mutex<Handshake>>,
    activate: Mutex<Option<oneshot::Sender<()>>>,
    writer: Writer,
    registry: Option<Arc<Registry>>,
    registration: Mutex<Option<Registration>>,
}

impl Session {
    fn capture(&self, direction: Direction, first: &Record) -> io::Result<()> {
        let mut handshake = self
            .handshake
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match direction {
            Direction::ClientToServer => {
                handshake.client_random = Some(client_random(first.payload())?);
            }
            Direction::ServerToClient => {
                let (random, suite) = server_hello(first.payload())?;
                let explicit = self.config.explicit_nonce_cipher_suites.contains(&suite);
                handshake.server_hello = Some((random, explicit));
            }
        }
        if let Some(registry) = &self.registry
            && let Some(randoms) = handshake.randoms()
        {
            *self
                .registration
                .lock()
                .unwrap_or_else(|error| error.into_inner()) =
                registry.register(&self.config.primary_key, randoms);
        }
        Ok(())
    }

    fn explicit_nonce(&self) -> Option<bool> {
        self.handshake
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .server_hello
            .map(|(_, explicit)| explicit)
    }

    fn keys(&self) -> Option<(HandshakeKeys, RecordOptions)> {
        let handshake = self
            .handshake
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let client = handshake.client_random?;
        let (server, explicit_nonce) = handshake.server_hello?;
        let keys = HandshakeKeys::new(&self.config.primary_key, &client, &server);
        let options = RecordOptions {
            explicit_nonce,
            padding: self.config.padding,
            sequence_watermark: self.config.sequence_watermark,
        };
        Some((keys, options))
    }

    fn authenticated(&self) {
        let ready = self
            .activate
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        if let Some(ready) = ready {
            let _ = ready.send(());
        }
    }
}

enum Local {
    Send(ReadHalf<DuplexStream>),
    Receive(WriteHalf<DuplexStream>),
}

enum Frame<IO> {
    Raw(Vec<u8>),
    Cover(Record, bool),
    Passthrough {
        prefix: Vec<u8>,
        input: BufReader<IO>,
    },
}

async fn drive<R, W>(
    input: R,
    output: W,
    direction: Direction,
    local: Local,
    shared: &Session,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (send, receive) = match local {
        Local::Send(send) => (Some(send), None),
        Local::Receive(receive) => (None, Some(receive)),
    };
    let (frames, queue) = mpsc::channel(QUEUE_CAPACITY);
    let read = read_direction(input, frames, direction, receive, shared);
    let write = write_direction(output, queue, direction, send, shared);
    tokio::pin!(read, write);
    tokio::select! {
        result = &mut read => {
            result?;
            write.await
        }
        result = &mut write => result,
    }
}

async fn enqueue<R>(queue: &mpsc::Sender<Frame<R>>, frame: Frame<R>) -> io::Result<()> {
    queue
        .send(frame)
        .await
        .map_err(|_| io::ErrorKind::BrokenPipe.into())
}

async fn capture_first<IO: AsyncRead + Unpin>(
    input: &mut BufReader<IO>,
    queue: &mpsc::Sender<Frame<IO>>,
    direction: Direction,
    shared: &Session,
) -> io::Result<bool> {
    let mut prefix = Vec::new();
    loop {
        let sent = prefix.len();
        let bytes = input.fill_buf().await?;
        if bytes.is_empty() {
            return Ok(false);
        }
        prefix.extend_from_slice(bytes);
        let used = match peek_first_handshake(&prefix) {
            Ok(HandshakePrefix::Need(_)) => bytes.len(),
            Ok(HandshakePrefix::Complete(first)) => {
                if shared.capture(direction, &first).is_err() {
                    return Ok(false);
                }
                let remaining = &first.as_bytes()[sent..];
                enqueue(queue, Frame::Raw(remaining.to_vec())).await?;
                input.consume(remaining.len());
                return Ok(true);
            }
            Err(_) => return Ok(false),
        };
        enqueue(queue, Frame::Raw(prefix[sent..].to_vec())).await?;
        input.consume(used);
    }
}

async fn read_direction<IO: AsyncRead + Unpin>(
    input: IO,
    queue: mpsc::Sender<Frame<IO>>,
    direction: Direction,
    mut application: Option<WriteHalf<DuplexStream>>,
    shared: &Session,
) -> io::Result<()> {
    let mut input = BufReader::with_capacity(PIPE_CAPACITY, input);
    if !capture_first(&mut input, &queue, direction, shared).await? {
        return enqueue(
            &queue,
            Frame::Passthrough {
                prefix: Vec::new(),
                input,
            },
        )
        .await;
    }
    let mut previous_ccs = false;
    let mut reader = RecordReader::default();
    let mut receiver: Option<Receiver> = None;
    loop {
        let mut record = match reader.read(&mut input).await {
            Ok(Some(record)) => record,
            _ => {
                return enqueue(
                    &queue,
                    Frame::Passthrough {
                        prefix: reader.take_partial(),
                        input,
                    },
                )
                .await;
            }
        };
        let kind = record.kind();
        let explicit = shared.explicit_nonce();
        let finished = kind == HANDSHAKE && previous_ccs;
        if (finished && !has_zero_explicit_nonce(record.payload()))
            || (kind == CHANGE_CIPHER_SPEC
                && direction == Direction::ClientToServer
                && explicit.is_none())
        {
            return enqueue(
                &queue,
                Frame::Passthrough {
                    prefix: record.as_bytes().to_vec(),
                    input,
                },
            )
            .await;
        }
        if let Some(application) = &mut application {
            if kind == APPLICATION_DATA
                && receiver.is_none()
                && let Some((keys, options)) = shared.keys()
            {
                receiver = Some(keys.receiver(direction, options));
            }
            if let Some(receiver) = &mut receiver {
                match receiver.open(&mut record)? {
                    OpenedRecord::Forward => {}
                    OpenedRecord::Data(payload) => {
                        shared.authenticated();
                        application.write_all(&payload).await?;
                        continue;
                    }
                    OpenedRecord::Discard => {
                        shared.authenticated();
                        continue;
                    }
                }
            }
        }
        previous_ccs = kind == CHANGE_CIPHER_SPEC && explicit == Some(true);
        enqueue(
            &queue,
            Frame::Cover(record, kind == APPLICATION_DATA || finished),
        )
        .await?;
    }
}

async fn write_direction<R, W: AsyncWrite + Unpin>(
    mut output: W,
    mut frames: mpsc::Receiver<Frame<R>>,
    direction: Direction,
    mut application: Option<ReadHalf<DuplexStream>>,
    shared: &Session,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut sender: Option<Sender> = None;
    let mut buffer = vec![0; MAX_RECORD_PAYLOAD];
    let mut first_delay = Some(shared.config.first_write_delay);
    let mut pending = None;
    loop {
        tokio::select! {
            frame = frames.recv() => match frame {
                Some(Frame::Raw(bytes)) => {
                    output.write_all(&bytes).await?;
                    output.flush().await?;
                }
                Some(Frame::Cover(mut record, ready)) => {
                    if let Some(sender) = &mut sender {
                        sender.forward(&mut record)?;
                    }
                    record.write(&mut output).await?;
                    if record.kind() == ALERT {
                        break;
                    }
                    if ready && sender.is_none() && application.is_some()
                        && let Some((keys, options)) = shared.keys()
                    {
                        sender = Some(keys.sender(direction, record.version(), options));
                    }
                }
                Some(Frame::Passthrough { prefix, mut input }) => {
                    output.write_all(&prefix).await?;
                    output.flush().await?;
                    asynchronous::copy(&mut input, &mut output).await?;
                    break;
                }
                None => break,
            },
            read = read_application(&mut application, sender.as_ref(), &mut buffer), if pending.is_none() => {
                let count = read?;
                if count == 0 {
                    break;
                }
                if let Some(delay) = first_delay.take().filter(|delay| !delay.is_zero()) {
                    pending = Some((count, Instant::now() + delay));
                } else if let Some(sender) = &mut sender {
                    sender.seal(&buffer[..count])?.write(&mut output).await?;
                    shared.writer.sent(count);
                }
            }
            () = wait_pending(pending) => {
                if let (Some((count, _)), Some(sender)) = (pending.take(), &mut sender) {
                    sender.seal(&buffer[..count])?.write(&mut output).await?;
                    shared.writer.sent(count);
                }
            }
        }
    }
    output.shutdown().await
}

async fn read_application(
    application: &mut Option<ReadHalf<DuplexStream>>,
    sender: Option<&Sender>,
    buffer: &mut [u8],
) -> io::Result<usize> {
    match (application, sender) {
        (Some(application), Some(sender)) => {
            application
                .read(&mut buffer[..sender.max_plaintext()])
                .await
        }
        _ => std::future::pending().await,
    }
}

async fn wait_pending(pending: Option<(usize, Instant)>) {
    match pending {
        Some((_, deadline)) => sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}
