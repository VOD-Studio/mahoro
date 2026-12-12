//! Async KCP streams over connected UDP or a shared listener socket.

mod listener;
mod pacing;

pub use listener::KcpListener;

use std::future::{Future, pending};
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::UdpSocket;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until, timeout_at};

use crate::carrier::PacketSession;
use crate::packet::MAX_UDP_MTU;
use crate::wire::HEADER_LEN;

const APPLICATION_BUFFER_SIZE: usize = 64 * 1024;
const STAGING_SIZE: usize = 8 * 1024;

/// Clock settings for a UDP stream.
#[derive(Clone, Copy, Debug)]
pub struct UdpStreamOptions {
    /// How often to flush KCP pending ACKs, probes, and retransmissions.
    pub update_interval: Duration,
    /// Time without a valid peer datagram before the stream returns `TimedOut`.
    pub receive_idle_timeout: Option<Duration>,
    /// Per-session UDP payload bytes per second. Zero disables pacing.
    pub send_rate_bytes_per_second: u32,
}

/// A packet carrier associated with one remote peer. Received packets must come from that peer.
pub trait RoutedDatagrams: Send + Sync + 'static {
    fn send<'a>(&'a self, packet: &'a [u8]) -> PacketFuture<'a>;
    fn recv<'a>(&'a self, buffer: &'a mut [u8]) -> PacketFuture<'a>;
}

pub type PacketFuture<'a> = Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>>;

impl Default for UdpStreamOptions {
    fn default() -> Self {
        Self {
            update_interval: Duration::from_millis(30),
            receive_idle_timeout: None,
            send_rate_bytes_per_second: 0,
        }
    }
}

impl UdpStreamOptions {
    fn validate(self) -> io::Result<()> {
        let started = Instant::now();
        if self.update_interval.is_zero()
            || started.checked_add(self.update_interval).is_none()
            || self.receive_idle_timeout.is_some_and(|duration| {
                duration.is_zero() || started.checked_add(duration).is_none()
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid KCP UDP timer duration",
            ));
        }
        Ok(())
    }
}

/// A bounded Tokio byte stream driven by a standard KCP session.
///
/// Writes enter a bounded local buffer. Flush waits for their first UDP sends.
/// Write shutdown waits for acknowledgment and leaves reads available. KCP
/// has no stream FIN.
/// Dropping the stream cancels its driver and releases its UDP endpoint.
pub struct KcpStream {
    local: DuplexStream,
    driver: AbortHandle,
    state: Arc<DriverState>,
    written_bytes: u64,
    shutdown: Option<oneshot::Receiver<()>>,
}

struct DriverState {
    terminal: OnceLock<Arc<io::Error>>,
    progress: Mutex<FlushProgress>,
}

struct FlushProgress {
    transmitted_bytes: u64,
    waiter: Option<Waker>,
}

impl DriverState {
    fn report_sent(&self, transmitted_bytes: u64) {
        let waiter = {
            let mut progress = self.progress.lock().unwrap();
            if progress.transmitted_bytes == transmitted_bytes {
                return;
            }
            progress.transmitted_bytes = transmitted_bytes;
            progress.waiter.take()
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }

    fn fail(&self, error: io::Error) {
        if self.terminal.set(Arc::new(error)).is_ok() {
            let waiter = self.progress.lock().unwrap().waiter.take();
            if let Some(waiter) = waiter {
                waiter.wake();
            }
        }
    }
}

struct DriverIo {
    state: Arc<DriverState>,
    application: DuplexStream,
    acknowledged: Option<oneshot::Sender<()>>,
}

impl DriverIo {
    async fn run(mut self, endpoint: PacketIo, session: PacketSession, options: UdpStreamOptions) {
        if let Err(error) = drive(
            endpoint,
            session,
            &mut self.application,
            options,
            &self.state,
            &mut self.acknowledged,
        )
        .await
        {
            self.state.fail(error);
        }
    }
}

impl Drop for DriverIo {
    fn drop(&mut self) {
        // Publish cancellation before the application pipe and shutdown waiter close.
        self.state.fail(io::ErrorKind::ConnectionAborted.into());
    }
}

impl KcpStream {
    /// Drive a newly configured packet session on a UDP socket already connected to its peer.
    /// The driver supplies the session clock. Call this on a Tokio runtime with I/O and time enabled.
    pub fn start(
        socket: UdpSocket,
        session: PacketSession,
        options: UdpStreamOptions,
    ) -> io::Result<Self> {
        socket.peer_addr()?;
        options.validate()?;
        Handle::try_current().map_err(io::Error::other)?;
        Ok(Self::attach(
            PacketIo::Connected(socket),
            session,
            options,
            None,
        ))
    }

    /// Drive a session over an already associated packet carrier, such as a SOCKS relay.
    pub fn start_routed(
        endpoint: impl RoutedDatagrams,
        session: PacketSession,
        options: UdpStreamOptions,
    ) -> io::Result<Self> {
        options.validate()?;
        Handle::try_current().map_err(io::Error::other)?;
        Ok(Self::attach(
            PacketIo::Routed(Box::new(endpoint)),
            session,
            options,
            None,
        ))
    }

    fn attach(
        endpoint: PacketIo,
        session: PacketSession,
        options: UdpStreamOptions,
        drivers: Option<&mut JoinSet<()>>,
    ) -> Self {
        let (local, remote) = tokio::io::duplex(APPLICATION_BUFFER_SIZE);
        let (acknowledged, shutdown) = oneshot::channel();
        let (written_bytes, transmitted_bytes) = session.send_offsets();
        let state = Arc::new(DriverState {
            terminal: OnceLock::new(),
            progress: Mutex::new(FlushProgress {
                transmitted_bytes,
                waiter: None,
            }),
        });
        let driver_io = DriverIo {
            state: state.clone(),
            application: remote,
            acknowledged: Some(acknowledged),
        };
        let task = driver_io.run(endpoint, session, options);
        let driver = match drivers {
            Some(drivers) => drivers.spawn(task),
            None => tokio::spawn(task).abort_handle(),
        };
        Self {
            local,
            driver,
            state,
            written_bytes,
            shutdown: Some(shutdown),
        }
    }

    fn terminal_error(&self) -> Option<io::Error> {
        self.state.terminal.get().map(copy_error)
    }
}

fn copy_error(error: &Arc<io::Error>) -> io::Error {
    error.raw_os_error().map_or_else(
        || io::Error::new(error.kind(), error.clone()),
        io::Error::from_raw_os_error,
    )
}

impl Drop for KcpStream {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl AsyncRead for KcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = output.filled().len();
        let has_room = output.remaining() > 0;
        ready!(Pin::new(&mut self.local).poll_read(cx, output))?;
        if has_room
            && output.filled().len() == before
            && let Some(error) = self.terminal_error()
        {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for KcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(error) = self.terminal_error() {
            return Poll::Ready(Err(error));
        }
        let count = ready!(Pin::new(&mut self.local).poll_write(cx, input))
            .map_err(|error| self.terminal_error().unwrap_or(error))?;
        self.written_bytes = self.written_bytes.wrapping_add(count as u64);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut progress = self.state.progress.lock().unwrap();
        if let Some(error) = self.terminal_error() {
            return Poll::Ready(Err(error));
        }
        if progress.transmitted_bytes == self.written_bytes {
            return Poll::Ready(Ok(()));
        }
        progress.waiter = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = self.terminal_error() {
            return Poll::Ready(Err(error));
        }
        ready!(Pin::new(&mut self.local).poll_shutdown(cx))?;
        let Some(shutdown) = &mut self.shutdown else {
            return Poll::Ready(Ok(()));
        };
        let result = ready!(Pin::new(shutdown).poll(cx));
        self.shutdown = None;
        Poll::Ready(result.map_err(|_| {
            self.terminal_error()
                .unwrap_or_else(|| io::ErrorKind::BrokenPipe.into())
        }))
    }
}

enum PacketIo {
    Connected(UdpSocket),
    Routed(Box<dyn RoutedDatagrams>),
    Accepted {
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
        datagrams: mpsc::Receiver<Vec<u8>>,
    },
}

enum PacketInput {
    UdpPayload(usize),
    Decoded(Vec<u8>),
}

impl PacketIo {
    fn split(&mut self) -> (PacketReader<'_>, PacketWriter<'_>) {
        match self {
            Self::Connected(socket) => (
                PacketReader::Connected(socket),
                PacketWriter::Connected(socket),
            ),
            Self::Routed(endpoint) => (
                PacketReader::Routed(&**endpoint),
                PacketWriter::Routed(&**endpoint),
            ),
            Self::Accepted {
                socket,
                peer,
                datagrams,
            } => (
                PacketReader::Accepted(datagrams),
                PacketWriter::Accepted {
                    socket,
                    peer: *peer,
                },
            ),
        }
    }
}

enum PacketReader<'a> {
    Connected(&'a UdpSocket),
    Routed(&'a dyn RoutedDatagrams),
    Accepted(&'a mut mpsc::Receiver<Vec<u8>>),
}

impl PacketReader<'_> {
    async fn recv(&mut self, buffer: &mut [u8]) -> io::Result<PacketInput> {
        match self {
            Self::Connected(socket) => socket.recv(buffer).await.map(PacketInput::UdpPayload),
            Self::Routed(endpoint) => endpoint.recv(buffer).await.map(PacketInput::UdpPayload),
            Self::Accepted(datagrams) => datagrams
                .recv()
                .await
                .map(PacketInput::Decoded)
                .ok_or_else(|| io::ErrorKind::ConnectionAborted.into()),
        }
    }
}

enum PacketWriter<'a> {
    Connected(&'a UdpSocket),
    Routed(&'a dyn RoutedDatagrams),
    Accepted {
        socket: &'a UdpSocket,
        peer: SocketAddr,
    },
}

impl PacketWriter<'_> {
    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        let sent = match self {
            Self::Connected(socket) => socket.send(packet).await,
            Self::Routed(endpoint) => endpoint.send(packet).await,
            Self::Accepted { socket, peer, .. } => socket.send_to(packet, *peer).await,
        }?;
        if sent != packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short KCP UDP send",
            ));
        }
        Ok(())
    }
}

async fn drive(
    mut endpoint: PacketIo,
    session: PacketSession,
    application: &mut DuplexStream,
    options: UdpStreamOptions,
    state: &DriverState,
    acknowledged: &mut Option<oneshot::Sender<()>>,
) -> io::Result<()> {
    let (input, output) = endpoint.split();
    let Some(rate) = NonZeroU32::new(options.send_rate_bytes_per_second) else {
        return drive_protocol(
            input,
            Transmitter::Direct(output),
            session,
            application,
            options,
            state,
            acknowledged,
        )
        .await;
    };
    let (queue, batches) = pacing::channel();
    tokio::select! {
        result = drive_protocol(input, Transmitter::Paced(queue), session, application, options, state, acknowledged) => result,
        result = pacing::transmit(output, batches, rate, state) => result,
    }
}

async fn drive_protocol(
    mut input: PacketReader<'_>,
    transmitter: Transmitter<'_>,
    mut session: PacketSession,
    application: &mut DuplexStream,
    options: UdpStreamOptions,
    state: &DriverState,
    acknowledged: &mut Option<oneshot::Sender<()>>,
) -> io::Result<()> {
    let (mut app_read, mut app_write) = tokio::io::split(application);
    let epoch = Instant::now();
    let now_ms = || epoch.elapsed().as_millis() as u64;
    let next_deadline = || {
        options
            .receive_idle_timeout
            .map(|duration| Instant::now() + duration)
    };
    let mut deadline = next_deadline();
    let mut clock = interval(options.update_interval);
    clock.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let mut from_app = [0; STAGING_SIZE];
    let mut to_app = [0; STAGING_SIZE];
    let mut datagram = [0; MAX_UDP_MTU as usize + 1];
    let mut outgoing = 0..0;
    let mut incoming = 0..0;
    let mut write_closed = false;

    loop {
        let accepted = session.write(&from_app[outgoing.clone()]);
        outgoing.start += accepted;
        if accepted != 0 {
            transmitter
                .send(
                    session.flush(now_ms())?,
                    session.send_offsets().1,
                    deadline,
                    state,
                )
                .await?;
        }
        if incoming.is_empty() {
            incoming = 0..session.read(&mut to_app);
        }
        if write_closed
            && session.pending_segments() == 0
            && let Some(acknowledged) = acknowledged.take()
        {
            let _ = acknowledged.send(());
        }

        tokio::select! {
            _ = wait_idle(deadline) => return Err(idle_error()),
            _ = clock.tick() => {
                transmitter.send(session.flush(now_ms())?, session.send_offsets().1, deadline, state).await?;
            }
            read = app_read.read(&mut from_app), if !write_closed && outgoing.is_empty() => {
                let size = read?;
                write_closed = size == 0;
                outgoing = 0..size;
            }
            written = app_write.write(&to_app[incoming.clone()]), if !incoming.is_empty() => {
                incoming.start += written?;
            }
            received = input.recv(&mut datagram) => {
                let result = match received? {
                    PacketInput::UdpPayload(size) if (HEADER_LEN..=MAX_UDP_MTU as usize).contains(&size) => {
                        session.input(now_ms(), &datagram[..size])
                    }
                    PacketInput::Decoded(datagram) => session.input_datagram(now_ms(), &datagram),
                    PacketInput::UdpPayload(_) => continue,
                };
                match result {
                    Ok(packets) => {
                        deadline = next_deadline();
                        transmitter.send(packets, session.send_offsets().1, deadline, state).await?;
                    }
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => (),
                    Err(error) => return Err(error),
                }
            }
        }
    }
}

fn idle_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "KCP UDP receive idle timeout")
}

async fn wait_idle(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline).await,
        None => pending().await,
    }
}

enum Transmitter<'a> {
    Direct(PacketWriter<'a>),
    Paced(mpsc::Sender<pacing::Batch>),
}

impl Transmitter<'_> {
    async fn send(
        &self,
        packets: Vec<Vec<u8>>,
        transmitted: u64,
        deadline: Option<Instant>,
        state: &DriverState,
    ) -> io::Result<()> {
        if packets.is_empty() {
            return Ok(());
        }
        match self {
            Self::Direct(endpoint) => {
                for packet in packets {
                    match deadline {
                        Some(deadline) => timeout_at(deadline, endpoint.send(&packet))
                            .await
                            .map_err(|_| idle_error())??,
                        None => endpoint.send(&packet).await?,
                    }
                }
                state.report_sent(transmitted);
                Ok(())
            }
            Self::Paced(queue) => pacing::enqueue(queue, packets, transmitted, deadline).await,
        }
    }
}
