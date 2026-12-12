use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::task::AbortHandle;
use tokio::time::{self, Instant, MissedTickBehavior};

const CHECK_INTERVAL: Duration = Duration::from_secs(5);
type Registry = Mutex<Vec<Weak<Mutex<Activity>>>>;

pub(super) struct IdleCarriers {
    carriers: Arc<Registry>,
    timeout: Duration,
    first_check: Instant,
    sweeper: OnceLock<AbortHandle>,
}

impl IdleCarriers {
    pub(super) fn new(timeout: Duration) -> Self {
        Self {
            carriers: Arc::default(),
            timeout,
            first_check: Instant::now() + CHECK_INTERVAL,
            sweeper: OnceLock::new(),
        }
    }

    pub(super) fn track<IO>(&self, io: IO) -> (Tracked<IO>, oneshot::Receiver<()>) {
        let (expire, expired) = oneshot::channel();
        let now = Instant::now();
        let activity = Arc::new(Mutex::new(Activity {
            last: now,
            expire: Some(expire),
        }));
        {
            let mut carriers = self.carriers.lock().expect("Mieru idle carriers");
            sweep(&mut carriers, now, self.timeout);
            carriers.push(Arc::downgrade(&activity));
        }
        self.sweeper.get_or_init(|| {
            let carriers = Arc::downgrade(&self.carriers);
            let timeout = self.timeout;
            let first_check = self.first_check;
            tokio::spawn(async move {
                let mut interval = time::interval_at(first_check, CHECK_INTERVAL);
                interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
                loop {
                    interval.tick().await;
                    let Some(carriers) = carriers.upgrade() else {
                        break;
                    };
                    sweep(
                        &mut carriers.lock().expect("Mieru idle carriers"),
                        Instant::now(),
                        timeout,
                    );
                }
            })
            .abort_handle()
        });
        (Tracked { io, activity }, expired)
    }
}

impl Drop for IdleCarriers {
    fn drop(&mut self) {
        if let Some(sweeper) = self.sweeper.get() {
            sweeper.abort();
        }
    }
}

struct Activity {
    last: Instant,
    expire: Option<oneshot::Sender<()>>,
}

fn sweep(carriers: &mut Vec<Weak<Mutex<Activity>>>, now: Instant, idle_timeout: Duration) {
    carriers.retain(|carrier| {
        let Some(carrier) = carrier.upgrade() else {
            return false;
        };
        let mut activity = carrier.lock().expect("Mieru carrier activity");
        if now.saturating_duration_since(activity.last) < idle_timeout {
            return true;
        }
        if let Some(expire) = activity.expire.take() {
            let _ = expire.send(());
        }
        false
    });
}

pub(super) struct Tracked<IO> {
    io: IO,
    activity: Arc<Mutex<Activity>>,
}

impl<IO> Tracked<IO> {
    fn record(&self, count: usize) {
        if count > 0 {
            self.activity.lock().expect("Mieru carrier activity").last = Instant::now();
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for Tracked<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = output.filled().len();
        let result = Pin::new(&mut self.io).poll_read(cx, output);
        self.record(output.filled().len() - before);
        result
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Tracked<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write(cx, input);
        if let Poll::Ready(Ok(count)) = result {
            self.record(count);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::sync::oneshot::error::TryRecvError;

    use super::*;

    const MIN_TIMEOUT: Duration = Duration::from_secs(60);

    #[tokio::test(start_paused = true)]
    async fn raw_reads_and_writes_refresh_the_deadline_independently() {
        let start = Instant::now();
        let carriers = IdleCarriers::new(MIN_TIMEOUT);
        let (_idle, idle_expired) = carriers.track(duplex(16).0);
        let (incoming, mut peer) = duplex(16);
        let (mut incoming, mut incoming_expired) = carriers.track(incoming);
        let (outgoing, _peer) = duplex(16);
        let (mut outgoing, mut outgoing_expired) = carriers.track(outgoing);
        tokio::task::yield_now().await;

        time::advance(Duration::from_secs(20)).await;
        peer.write_all(b"r").await.unwrap();
        assert_eq!(incoming.read_u8().await.unwrap(), b'r');
        outgoing.write_all(b"w").await.unwrap();

        time::advance(Duration::from_secs(40)).await;
        idle_expired.await.unwrap();
        assert_eq!(Instant::now(), start + MIN_TIMEOUT);
        assert_eq!(incoming_expired.try_recv(), Err(TryRecvError::Empty));
        assert_eq!(outgoing_expired.try_recv(), Err(TryRecvError::Empty));
        assert_eq!(outgoing.write(b"").await.unwrap(), 0);
        outgoing.flush().await.unwrap();

        time::advance(Duration::from_secs(20)).await;
        incoming_expired.await.unwrap();
        outgoing_expired.await.unwrap();
        assert_eq!(Instant::now(), start + Duration::from_secs(80));
    }

    #[tokio::test(start_paused = true)]
    async fn acceptance_sweeps_carriers_before_the_next_periodic_check() {
        let start = Instant::now();
        let carriers = IdleCarriers::new(MIN_TIMEOUT);
        let (socket, _peer) = duplex(16);
        let (mut socket, mut expired) = carriers.track(socket);
        tokio::task::yield_now().await;

        time::advance(Duration::from_secs(1)).await;
        socket.write_all(b"activity").await.unwrap();
        time::advance(Duration::from_secs(59)).await;
        tokio::task::yield_now().await;
        assert_eq!(expired.try_recv(), Err(TryRecvError::Empty));

        time::advance(Duration::from_secs(1)).await;
        assert_eq!(expired.try_recv(), Err(TryRecvError::Empty));
        let (_new, mut new_expired) = carriers.track(duplex(16).0);
        assert_eq!(expired.try_recv(), Ok(()));
        assert_eq!(new_expired.try_recv(), Err(TryRecvError::Empty));
        assert_eq!(Instant::now(), start + Duration::from_secs(61));
    }
}
