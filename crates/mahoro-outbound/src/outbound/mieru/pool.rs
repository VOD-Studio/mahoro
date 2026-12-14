use mahoro_common::atomic::AtomicU64;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use mieru_framing_rs::tcp_session::{MultiplexClient, PacketIo, SingleSessionClient};
use mieru_framing_rs::traffic::TrafficPattern;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::{self, Instant};

use crate::adapter::{BoxedStream, DatagramSocket};

const CLEAN_INTERVAL: Duration = Duration::from_secs(5);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
// The pinned scheduler adds 0–60 seconds to its two-minute key period.
static IDLE: LazyLock<Duration> = LazyLock::new(|| {
    #[cfg(unix)]
    let hostname = nix::unistd::gethostname().unwrap_or_default();
    #[cfg(not(unix))]
    let hostname = std::env::var_os("COMPUTERNAME").unwrap_or_default();
    idle_duration(hostname.as_encoded_bytes())
});

fn idle_duration(hostname: &[u8]) -> Duration {
    let mut hash = Sha256::new();
    hash.update(hostname);
    hash.update(b" 3.39.0");
    let hash = hash.finalize();
    let sample = u32::from_be_bytes([hash[0] & 0x7f, hash[1], hash[2], hash[3]]);
    Duration::from_secs(120 + u64::from(sample % 61))
}

pub(super) enum Connection {
    Stream(BoxedStream),
    Packet {
        socket: Box<dyn DatagramSocket>,
        peer: SocketAddr,
    },
}

fn spawn_driver(
    driver: impl Future<Output = io::Result<()>> + Send + 'static,
    stopping: oneshot::Receiver<()>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        tokio::pin!(driver);
        tokio::select! {
            _ = &mut driver => {}
            _ = stopping => { let _ = time::timeout(CLOSE_TIMEOUT, &mut driver).await; }
        }
    })
}

pub(super) struct Pool {
    client: SingleSessionClient,
    factor: usize,
    traffic_limit: u64,
    carriers: Arc<Mutex<Vec<Arc<Carrier>>>>,
    maintenance: OnceLock<AbortHandle>,
}

impl Pool {
    pub(super) fn new(
        username: &str,
        password: &[u8],
        factor: usize,
        profile: TrafficPattern,
    ) -> io::Result<Self> {
        Ok(Self {
            client: SingleSessionClient::new(username, password)?.with_traffic_pattern(profile),
            factor,
            traffic_limit: (512 * 1024 * 1024) << factor,
            carriers: Arc::default(),
            maintenance: OnceLock::new(),
        })
    }

    pub(super) async fn reserve<F: Future<Output = io::Result<Connection>>>(
        &self,
        dial: impl FnOnce() -> F,
    ) -> io::Result<Lease> {
        self.maintain();
        if let Some(lease) = self.pick() {
            return Ok(lease);
        }
        let connection = dial().await?;
        let traffic = Arc::new(Traffic::default());
        let (shutdown, stopping) = oneshot::channel::<()>();
        let (client, task, remote_ip, disabled_at) = match connection {
            Connection::Stream(socket) => {
                let remote_ip = socket.as_ref().remote_ip();
                let (client, driver) = self.client.multiplexed(CountedStream {
                    socket,
                    traffic: traffic.clone(),
                })?;
                (client, spawn_driver(driver, stopping), remote_ip, None)
            }
            Connection::Packet { socket, peer } => {
                let (client, driver) = self.client.multiplexed_packets(
                    CountedSocket {
                        socket,
                        traffic: traffic.clone(),
                    },
                    peer,
                )?;
                // The packet key is fixed for each carrier. Stop placing new
                // sessions after half a Mieru key period, keeping active ones.
                let expiration = Instant::now() + Duration::from_secs(60);
                (
                    client,
                    spawn_driver(driver, stopping),
                    Some(peer.ip()),
                    Some(expiration),
                )
            }
        };
        let carrier = Arc::new(Carrier {
            client,
            remote_ip,
            traffic,
            schedule: Mutex::new(Schedule {
                used: 1,
                last_scheduled: Instant::now(),
                disabled_at,
            }),
            _shutdown: shutdown,
            task,
        });
        self.carriers
            .lock()
            .expect("Mieru carriers")
            .push(carrier.clone());
        Ok(Lease {
            carrier,
            opening: true,
        })
    }

    fn maintain(&self) {
        self.maintenance.get_or_init(|| {
            let carriers = Arc::downgrade(&self.carriers);
            let traffic_limit = self.traffic_limit;
            tokio::spawn(async move {
                let mut clean = time::interval_at(Instant::now() + CLEAN_INTERVAL, CLEAN_INTERVAL);
                clean.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
                loop {
                    clean.tick().await;
                    let Some(carriers) = carriers.upgrade() else {
                        break;
                    };
                    retain_carriers(&mut carriers.lock().expect("Mieru carriers"), traffic_limit);
                }
            })
            .abort_handle()
        });
    }

    fn pick(&self) -> Option<Lease> {
        let mut carriers = self.carriers.lock().expect("Mieru carriers");
        retain_carriers(&mut carriers, self.traffic_limit);
        if self.factor == 0 {
            return None;
        }
        let now = Instant::now();
        let eligible = |carrier: &&Arc<Carrier>| {
            carrier
                .schedule
                .lock()
                .expect("Mieru schedule")
                .eligible(now)
        };
        let count = carriers.iter().filter(eligible).count();
        let pick = reuse_slot(
            self.factor,
            count,
            rand::random_range(0..=count * self.factor),
        )?;
        let carrier = carriers.iter().filter(eligible).nth(pick)?.clone();
        {
            let mut schedule = carrier.schedule.lock().expect("Mieru schedule");
            schedule.used += 1;
            schedule.last_scheduled = Instant::now();
        }
        Some(Lease {
            carrier,
            opening: true,
        })
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        if let Some(task) = self.maintenance.get() {
            task.abort();
        }
    }
}

fn reuse_slot(factor: usize, available: usize, draw: usize) -> Option<usize> {
    // One slot requests a new carrier. Every eligible carrier owns `factor` slots.
    (draw < available * factor).then(|| draw / factor)
}

fn retain_carriers(carriers: &mut Vec<Arc<Carrier>>, traffic_limit: u64) {
    let now = Instant::now();
    carriers.retain(|carrier| {
        !carrier.task.is_finished()
            && carrier.schedule.lock().expect("Mieru schedule").retain(
                now,
                *IDLE,
                carrier.traffic.exceeded(traffic_limit),
            )
    });
}

struct Carrier {
    client: MultiplexClient,
    remote_ip: Option<IpAddr>,
    traffic: Arc<Traffic>,
    schedule: Mutex<Schedule>,
    // Dropping the last owner drops the client handle before signaling the bound.
    _shutdown: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

struct Schedule {
    used: usize,
    last_scheduled: Instant,
    disabled_at: Option<Instant>,
}

impl Schedule {
    fn eligible(&self, now: Instant) -> bool {
        self.disabled_at.is_none_or(|at| now < at)
    }

    fn retain(&mut self, now: Instant, idle: Duration, exceeded_limit: bool) -> bool {
        let elapsed = now.saturating_duration_since(self.last_scheduled);
        if let Some(disabled) = self.disabled_at {
            return self.used != 0
                || elapsed <= idle
                || now.saturating_duration_since(disabled) <= idle;
        }
        if exceeded_limit || (self.used == 0 && elapsed >= idle) {
            self.disabled_at = Some(now);
        }
        true
    }
}

pub(super) struct Lease {
    carrier: Arc<Carrier>,
    opening: bool,
}

impl Lease {
    pub(super) fn client(&self) -> &MultiplexClient {
        &self.carrier.client
    }

    pub(super) fn remote_ip(&self) -> Option<IpAddr> {
        self.carrier.remote_ip
    }

    pub(super) fn opened(&mut self) {
        self.carrier
            .schedule
            .lock()
            .expect("Mieru schedule")
            .last_scheduled = Instant::now();
        self.opening = false;
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut schedule = self.carrier.schedule.lock().expect("Mieru schedule");
        schedule.used -= 1;
        if self.opening {
            schedule.last_scheduled = Instant::now();
        }
    }
}

pub(super) struct LeasedStream<IO> {
    stream: IO,
    _lease: Lease,
}

impl<IO> LeasedStream<IO> {
    pub(super) fn new(stream: IO, lease: Lease) -> Self {
        Self {
            stream,
            _lease: lease,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for LeasedStream<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, output)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for LeasedStream<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[derive(Default)]
struct Traffic {
    read: AtomicU64,
    written: AtomicU64,
}

impl Traffic {
    fn exceeded(&self, limit: u64) -> bool {
        self.read.load(Relaxed) > limit || self.written.load(Relaxed) > limit
    }
}

struct CountedSocket {
    socket: Box<dyn DatagramSocket>,
    traffic: Arc<Traffic>,
}

impl PacketIo for CountedSocket {
    async fn send_to(&self, bytes: &[u8], peer: SocketAddr) -> io::Result<usize> {
        let n = self.socket.send_to(bytes, peer).await?;
        self.traffic.written.fetch_add(n as u64, Relaxed);
        Ok(n)
    }

    async fn recv_from(&self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (n, peer) = self.socket.recv_from(bytes).await?;
        self.traffic.read.fetch_add(n as u64, Relaxed);
        Ok((n, peer))
    }
}

struct CountedStream {
    socket: BoxedStream,
    traffic: Arc<Traffic>,
}

impl AsyncRead for CountedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = output.filled().len();
        let result = Pin::new(&mut self.socket).poll_read(cx, output);
        let read = output.filled().len() - before;
        if read != 0 {
            self.traffic.read.fetch_add(read as u64, Relaxed);
        }
        result
    }
}

impl AsyncWrite for CountedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.socket).poll_write(cx, input);
        if let Poll::Ready(Ok(written)) = result {
            self.traffic.written.fetch_add(written as u64, Relaxed);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assigns_one_new_carrier_slot_and_the_profile_weight_to_each_live_carrier() {
        for factor in 0..=3 {
            let slots: Vec<_> = (0..=2 * factor)
                .map(|draw| reuse_slot(factor, 2, draw))
                .collect();
            let expected: Vec<_> = [Some(0), Some(1)]
                .into_iter()
                .flat_map(|slot| std::iter::repeat_n(slot, factor))
                .chain([None])
                .collect();
            assert_eq!(slots, expected);
            assert_eq!(reuse_slot(factor, 0, 0), None);
        }
    }

    #[test]
    fn packet_key_expiry_prevents_new_sessions_without_interrupting_active_ones() {
        let now = Instant::now();
        let expiration = now + Duration::from_secs(60);
        let mut schedule = Schedule {
            used: 1,
            last_scheduled: now,
            disabled_at: Some(expiration),
        };
        assert!(schedule.eligible(expiration - Duration::from_millis(1)));
        assert!(!schedule.eligible(expiration));
        let idle = Duration::from_secs(120);
        let cleanup = expiration + idle + Duration::from_millis(1);
        assert!(schedule.retain(cleanup, idle, false));
        schedule.used = 0;
        assert!(!schedule.retain(cleanup, idle, false));
    }

    #[test]
    fn retires_idle_or_overloaded_carriers_after_active_sessions_finish() {
        let start = Instant::now();
        let idle = Duration::from_secs(120);
        assert_eq!(idle_duration(b"fixture-host"), Duration::from_secs(178));
        assert_eq!(idle_duration(b""), Duration::from_secs(132));
        let mut schedule = Schedule {
            used: 1,
            last_scheduled: start,
            disabled_at: None,
        };
        assert!(schedule.retain(start + idle, idle, false));
        assert!(schedule.disabled_at.is_none());
        assert!(schedule.retain(start + idle, idle, true));
        assert_eq!(schedule.disabled_at, Some(start + idle));
        let expired = start + 2 * idle + Duration::from_millis(1);
        assert!(schedule.retain(expired, idle, false));
        schedule.used = 0;
        assert!(!schedule.retain(expired, idle, false));

        schedule.disabled_at = None;
        assert!(schedule.retain(start + idle, idle, false));
        assert_eq!(schedule.disabled_at, Some(start + idle));
        assert!(schedule.retain(start + 2 * idle, idle, false));
        assert!(!schedule.retain(expired, idle, false));
    }
}
