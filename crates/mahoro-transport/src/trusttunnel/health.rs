//! Logical clients and their optional TrustTunnel health checks.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep_until, timeout};

use crate::stream_limits::StreamLimits;

const INTERVAL: Duration = Duration::from_secs(7);

/// Opens a carrier for a background probe using the outbound's usual dialing policy.
pub type HealthConnector<Carrier> =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = io::Result<Carrier>> + Send>> + Send + Sync>;

pub(super) struct Pools<P>(PoolKind<P>);

enum PoolKind<P> {
    Shared(Arc<P>),
    Health {
        limits: StreamLimits,
        new_pool: fn(StreamLimits, bool) -> P,
        clients: Mutex<Vec<LogicalClient<P>>>,
    },
}

impl<P: Send + Sync + 'static> Pools<P> {
    pub(super) fn new(
        limits: StreamLimits,
        health: bool,
        new_pool: fn(StreamLimits, bool) -> P,
    ) -> Self {
        if health {
            Self(PoolKind::Health {
                limits,
                new_pool,
                clients: Mutex::new(Vec::new()),
            })
        } else {
            Self(PoolKind::Shared(Arc::new(new_pool(limits, false))))
        }
    }

    pub(super) fn reserve<Carrier: 'static, F>(
        &self,
        connector: impl FnOnce() -> HealthConnector<Carrier>,
        probe: impl Fn(Arc<P>, HealthConnector<Carrier>) -> F + Send + 'static,
    ) -> (Arc<P>, Option<HealthLease>)
    where
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        let (limits, new_pool, clients) = match &self.0 {
            PoolKind::Shared(pool) => return (pool.clone(), None),
            PoolKind::Health {
                limits,
                new_pool,
                clients,
            } => (limits, new_pool, clients),
        };
        let mut clients = clients.lock().unwrap_or_else(|error| error.into_inner());
        let existing = clients
            .iter()
            .map(|client| (client.active.load(Relaxed), client))
            .min_by_key(|(active, _)| *active);
        if let Some((active, client)) = existing
            && limits.reuse(active, clients.len())
        {
            return client.reserve();
        }
        let pool = Arc::new(new_pool(
            StreamLimits {
                max_connections: 1,
                ..StreamLimits::default()
            },
            true,
        ));
        let (deadline, updates) = watch::channel(Instant::now() + INTERVAL);
        let timer = HealthTimer(deadline);
        let weak_pool = Arc::downgrade(&pool);
        let dial = connector();
        let task = tokio::spawn(run(updates, timer.clone(), move || {
            weak_pool.upgrade().map(|pool| probe(pool, dial.clone()))
        }));
        let client = LogicalClient {
            pool,
            timer,
            active: Arc::new(AtomicUsize::new(0)),
            task: task.abort_handle(),
        };
        let selected = client.reserve();
        clients.push(client);
        selected
    }
}

struct LogicalClient<P> {
    pool: Arc<P>,
    timer: HealthTimer,
    active: Arc<AtomicUsize>,
    task: AbortHandle,
}

impl<P> LogicalClient<P> {
    fn reserve(&self) -> (Arc<P>, Option<HealthLease>) {
        self.active.fetch_add(1, Relaxed);
        (
            self.pool.clone(),
            Some(HealthLease {
                active: self.active.clone(),
                timer: self.timer.clone(),
            }),
        )
    }
}

impl<P> Drop for LogicalClient<P> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) struct HealthLease {
    active: Arc<AtomicUsize>,
    pub(super) timer: HealthTimer,
}

impl Drop for HealthLease {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Relaxed);
    }
}

#[derive(Clone)]
pub(super) struct HealthTimer(watch::Sender<Instant>);

impl HealthTimer {
    pub(super) fn reset(&self) {
        self.0.send_replace(Instant::now() + INTERVAL);
    }
}

async fn run<F>(
    mut updates: watch::Receiver<Instant>,
    timer: HealthTimer,
    check: impl Fn() -> Option<F>,
) where
    F: Future<Output = io::Result<()>>,
{
    loop {
        let deadline = *updates.borrow_and_update();
        tokio::select! {
            biased;
            _ = updates.changed() => {}
            _ = sleep_until(deadline) => {
                let Some(check) = check() else { return };
                let _ = timeout(INTERVAL, check).await;
                timer.reset();
            }
        }
    }
}

/// Holds a logical client lease as long as its request stream is open.
pub struct ClientStream<S> {
    inner: S,
    _lease: Option<HealthLease>,
}

impl<S> ClientStream<S> {
    pub(super) fn new(inner: S, lease: Option<HealthLease>) -> Self {
        Self {
            inner,
            _lease: lease,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ClientStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, output)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ClientStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}
