//! Async byte stream over KCP on an owned, connected UDP socket.

use std::future::{Future, pending};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::UdpSocket;
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until, timeout_at};

use crate::carrier::PacketSession;
use crate::packet::MAX_UDP_MTU;
use crate::wire::HEADER_LEN;

const APPLICATION_BUFFER_SIZE: usize = 64 * 1024;
const STAGING_SIZE: usize = 8 * 1024;

/// Clock settings for a connected UDP stream.
#[derive(Clone, Copy, Debug)]
pub struct UdpStreamOptions {
    /// How often to flush KCP pending ACKs, probes, and retransmissions.
    pub update_interval: Duration,
    /// Time without a valid peer datagram before the stream returns `TimedOut`.
    pub receive_idle_timeout: Option<Duration>,
}

impl Default for UdpStreamOptions {
    fn default() -> Self {
        Self {
            update_interval: Duration::from_millis(30),
            receive_idle_timeout: None,
        }
    }
}

/// A bounded Tokio byte stream driven by a standard KCP session.
///
/// Writes enter a bounded local buffer. Flush waits for their first UDP sends.
/// Write shutdown waits for acknowledgment and leaves reads available. KCP
/// has no stream FIN.
/// Dropping the stream cancels its driver and releases the owned UDP socket.
pub struct KcpStream {
    local: DuplexStream,
    driver: JoinHandle<()>,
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

struct DriverGuard(Arc<DriverState>);

impl Drop for DriverGuard {
    fn drop(&mut self) {
        self.0.fail(io::ErrorKind::ConnectionAborted.into());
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
        let started = Instant::now();
        if options.update_interval.is_zero()
            || started.checked_add(options.update_interval).is_none()
            || options.receive_idle_timeout.is_some_and(|duration| {
                duration.is_zero() || started.checked_add(duration).is_none()
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid KCP UDP timer duration",
            ));
        }

        let runtime = Handle::try_current().map_err(io::Error::other)?;
        let (local, mut remote) = tokio::io::duplex(APPLICATION_BUFFER_SIZE);
        let (acknowledged, shutdown) = oneshot::channel();
        let (written_bytes, transmitted_bytes) = session.send_offsets();
        let state = Arc::new(DriverState {
            terminal: OnceLock::new(),
            progress: Mutex::new(FlushProgress {
                transmitted_bytes,
                waiter: None,
            }),
        });
        let driver_state = DriverGuard(state.clone());
        let driver = runtime.spawn(async move {
            let mut acknowledged = Some(acknowledged);
            if let Err(error) = drive(
                socket,
                session,
                &mut remote,
                options,
                &driver_state.0,
                &mut acknowledged,
            )
            .await
            {
                driver_state.0.fail(error);
            }
        });
        Ok(Self {
            local,
            driver,
            state,
            written_bytes,
            shutdown: Some(shutdown),
        })
    }

    fn terminal_error(&self) -> Option<io::Error> {
        self.state.terminal.get().map(|error| {
            error.raw_os_error().map_or_else(
                || io::Error::new(error.kind(), error.clone()),
                io::Error::from_raw_os_error,
            )
        })
    }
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

async fn drive(
    socket: UdpSocket,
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
    let mut transmitted = session.send_offsets().1;

    loop {
        let accepted = session.write(&from_app[outgoing.clone()]);
        outgoing.start += accepted;
        if accepted != 0 {
            send_packets(&socket, session.flush(now_ms())?, deadline).await?;
        }
        let current_transmitted = session.send_offsets().1;
        if current_transmitted != transmitted {
            transmitted = current_transmitted;
            state.report_sent(transmitted);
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
                send_packets(&socket, session.flush(now_ms())?, deadline).await?;
            }
            read = app_read.read(&mut from_app), if !write_closed && outgoing.is_empty() => {
                let size = read?;
                write_closed = size == 0;
                outgoing = 0..size;
            }
            written = app_write.write(&to_app[incoming.clone()]), if !incoming.is_empty() => {
                incoming.start += written?;
            }
            received = socket.recv(&mut datagram) => {
                let size = received?;
                if (HEADER_LEN..=MAX_UDP_MTU as usize).contains(&size) {
                    match session.input(now_ms(), &datagram[..size]) {
                        Ok(packets) => {
                            deadline = next_deadline();
                            send_packets(&socket, packets, deadline).await?;
                        }
                        Err(error) if error.kind() == io::ErrorKind::InvalidData => (),
                        Err(error) => return Err(error),
                    }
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

async fn send_packets(
    socket: &UdpSocket,
    packets: Vec<Vec<u8>>,
    deadline: Option<Instant>,
) -> io::Result<()> {
    for packet in packets {
        let sent = match deadline {
            Some(deadline) => timeout_at(deadline, socket.send(&packet))
                .await
                .map_err(|_| idle_error())??,
            None => socket.send(&packet).await?,
        };
        if sent != packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short KCP UDP send",
            ));
        }
    }
    Ok(())
}
