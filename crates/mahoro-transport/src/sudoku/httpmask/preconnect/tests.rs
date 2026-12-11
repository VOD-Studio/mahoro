use std::future::{pending, ready};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::sync::{mpsc, oneshot};
use tokio::time::{advance, timeout};

use super::*;

type Completion = oneshot::Sender<io::Result<Witness>>;

#[derive(Debug)]
struct Witness {
    identity: usize,
    closed: Arc<AtomicBool>,
}

impl Witness {
    fn new(identity: usize) -> (Self, Arc<AtomicBool>) {
        let closed = Arc::new(AtomicBool::new(false));
        (
            Self {
                identity,
                closed: Arc::clone(&closed),
            },
            closed,
        )
    }
}

impl Drop for Witness {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

fn open_test_batch(
    pool: &PreparedSockets<Witness>,
    deadline: Option<Instant>,
) -> (Preparation, mpsc::UnboundedReceiver<Completion>) {
    let (started, observation) = mpsc::unbounded_channel();
    let preparation = pool.start(deadline, move || {
        let started = started.clone();
        async move {
            let (complete, response) = oneshot::channel();
            started.send(complete).map_err(io::Error::other)?;
            response.await.map_err(io::Error::other)?
        }
    });
    (preparation, observation)
}

async fn start_next(dials: &mut mpsc::UnboundedReceiver<Completion>) -> Completion {
    timeout(Duration::from_secs(1), dials.recv())
        .await
        .unwrap()
        .unwrap()
}

async fn wait_counts<S>(pool: &PreparedSockets<S>, wanted: (usize, usize)) {
    timeout(Duration::from_secs(1), async {
        loop {
            let changed = pool.inner.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let counts = {
                let state = pool.inner.lock();
                (state.ready.len(), state.pending)
            };
            if counts == wanted {
                return;
            }
            changed.await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn ready_queue_uses_completion_order_and_releases_permits_at_take() {
    let limiter = Arc::new(Semaphore::new(2));
    let pool = PreparedSockets::with_limiter(Arc::clone(&limiter));
    let (_authorization, mut starts) = open_test_batch(&pool, None);
    let first = start_next(&mut starts).await;
    let second = start_next(&mut starts).await;
    wait_counts(&pool, (0, 2)).await;
    assert_eq!(limiter.available_permits(), 0);

    let (two, second_closed) = Witness::new(2);
    second.send(Ok(two)).unwrap();
    wait_counts(&pool, (1, 1)).await;
    let (one, first_closed) = Witness::new(1);
    first.send(Ok(one)).unwrap();
    wait_counts(&pool, (2, 0)).await;
    assert_eq!(limiter.available_permits(), 0);

    let delivered = pool.take().await.unwrap();
    assert_eq!(delivered.identity, 2);
    assert_eq!(limiter.available_permits(), 1);
    pool.close();
    assert!(first_closed.load(Ordering::SeqCst));
    assert!(!second_closed.load(Ordering::SeqCst));
    assert_eq!(limiter.available_permits(), 2);
    drop(delivered);
    assert!(second_closed.load(Ordering::SeqCst));
}

#[tokio::test(start_paused = true)]
async fn open_limits_apply_across_pools_and_repeated_fills() {
    let limiter = Arc::new(Semaphore::new(MAX_GLOBAL));
    let pools: Vec<PreparedSockets<()>> = (0..23)
        .map(|_| PreparedSockets::with_limiter(Arc::clone(&limiter)))
        .collect();
    let preparations: Vec<_> = pools.iter().map(|pool| pool.start(None, pending)).collect();
    for pool in &pools {
        let attempts = pool.inner.lock().pending;
        assert!(attempts <= MAX_PER_POOL);
        // Refilling a pool while its first batch is pending reserves no more.
        drop(pool.start(None, pending));
        assert_eq!(pool.inner.lock().pending, attempts);
    }
    let total: usize = pools.iter().map(|pool| pool.inner.lock().pending).sum();
    assert_eq!(total, MAX_GLOBAL);
    assert_eq!(limiter.available_permits(), 0);
    assert!(pools.last().unwrap().take().await.is_none());
    drop(preparations);
    for pool in &pools {
        wait_counts(pool, (0, 0)).await;
    }
    assert_eq!(limiter.available_permits(), MAX_GLOBAL);
}

#[tokio::test(start_paused = true)]
async fn cancelled_waiter_and_clear_idle_leave_the_pending_dials_intact() {
    let limiter = Arc::new(Semaphore::new(2));
    let pool = PreparedSockets::with_limiter(Arc::clone(&limiter));
    let (_authorization, mut starts) = open_test_batch(&pool, None);
    let first = start_next(&mut starts).await;
    let second = start_next(&mut starts).await;
    {
        let wait = pool.take();
        tokio::pin!(wait);
        tokio::select! {
            biased;
            _ = &mut wait => panic!("a speculative dial is pending"),
            () = ready(()) => {}
        }
    }

    let (one, closed) = Witness::new(1);
    first.send(Ok(one)).unwrap();
    wait_counts(&pool, (1, 1)).await;
    pool.clear_idle();
    assert!(closed.load(Ordering::SeqCst));
    wait_counts(&pool, (0, 1)).await;
    let (two, delivered_closed) = Witness::new(2);
    second.send(Ok(two)).unwrap();
    let delivered = pool.take().await.unwrap();
    assert_eq!(delivered.identity, 2);
    assert!(!delivered_closed.load(Ordering::SeqCst));
    assert_eq!(limiter.available_permits(), 2);
}

#[tokio::test(start_paused = true)]
async fn closing_wakes_waiters_disables_new_dials_and_discards_late_results() {
    let limiter = Arc::new(Semaphore::new(1));
    let pool = PreparedSockets::with_limiter(Arc::clone(&limiter));
    let (_authorization, mut starts) = open_test_batch(&pool, None);
    let pending = start_next(&mut starts).await;
    let wait = pool.take();
    tokio::pin!(wait);
    tokio::select! {
        biased;
        _ = &mut wait => panic!("a speculative dial is pending"),
        () = ready(()) => {}
    }
    pool.close();
    assert!(wait.await.is_none());
    let (socket, closed) = Witness::new(7);
    pending.send(Ok(socket)).unwrap();
    wait_counts(&pool, (0, 0)).await;
    assert!(closed.load(Ordering::SeqCst));
    let (_unused, mut new_dials) = open_test_batch(&pool, None);
    assert!(new_dials.recv().await.is_none());
    assert_eq!(limiter.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn authorization_cancels_only_pending_dials_and_expiration_starts_at_completion() {
    let limiter = Arc::new(Semaphore::new(2));
    let pool = PreparedSockets::with_limiter(Arc::clone(&limiter));
    let (authorization, mut starts) = open_test_batch(&pool, None);
    let first = start_next(&mut starts).await;
    let second = start_next(&mut starts).await;
    advance(Duration::from_secs(3)).await;
    let (socket, closed) = Witness::new(7);
    first.send(Ok(socket)).unwrap();
    wait_counts(&pool, (1, 1)).await;
    drop(authorization);
    wait_counts(&pool, (1, 0)).await;
    assert!(second.is_closed());
    assert_eq!(limiter.available_permits(), 1);
    advance(LEASE - Duration::from_millis(1)).await;
    assert!(!closed.load(Ordering::SeqCst));
    advance(Duration::from_millis(1)).await;
    wait_counts(&pool, (0, 0)).await;
    assert!(closed.load(Ordering::SeqCst));
    assert_eq!(limiter.available_permits(), 2);
}

#[tokio::test(start_paused = true)]
async fn pending_dials_expire_at_earliest_of_absolute_deadline_and_four_seconds() {
    let limiter = Arc::new(Semaphore::new(1));
    let pool = PreparedSockets::with_limiter(Arc::clone(&limiter));
    for (deadline, expected) in [
        (Some(Duration::from_secs(2)), Duration::from_secs(2)),
        (None, LEASE),
        (Some(Duration::from_secs(10)), LEASE),
    ] {
        let (_authorization, mut starts) =
            open_test_batch(&pool, deadline.map(|delay| Instant::now() + delay));
        let outstanding = start_next(&mut starts).await;
        advance(expected - Duration::from_millis(1)).await;
        assert!(!outstanding.is_closed());
        advance(Duration::from_millis(1)).await;
        assert!(pool.take().await.is_none());
        assert!(outstanding.is_closed());
        assert_eq!(limiter.available_permits(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn immediate_guard_drop_failed_dial_and_unwinding_release_reservations() {
    let limiter = Arc::new(Semaphore::new(MAX_PER_POOL));
    let pool = PreparedSockets::<()>::with_limiter(Arc::clone(&limiter));
    let entered = Arc::new(AtomicUsize::new(0));
    let called = Arc::clone(&entered);
    let stopped = pool.start(None, move || {
        called.fetch_add(1, Ordering::SeqCst);
        pending()
    });
    drop(stopped);
    wait_counts(&pool, (0, 0)).await;
    assert_eq!(entered.load(Ordering::SeqCst), 0);
    assert_eq!(limiter.available_permits(), MAX_PER_POOL);

    let failed = pool.start(None, || {
        ready(Err(io::Error::other("speculative dial failed")))
    });
    assert!(pool.take().await.is_none());
    assert_eq!(limiter.available_permits(), MAX_PER_POOL);
    drop(failed);

    let _unwind = pool.start(None, || -> std::future::Pending<io::Result<()>> {
        panic!("speculative dial construction panicked");
    });
    assert!(pool.take().await.is_none());
    assert_eq!(limiter.available_permits(), MAX_PER_POOL);
}

#[test]
fn runtime_shutdown_drops_reservations_before_workers_are_polled() {
    let limiter = Arc::new(Semaphore::new(MAX_GLOBAL));
    let pool = PreparedSockets::<()>::with_limiter(Arc::clone(&limiter));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let _authorization = {
        let _enter = runtime.enter();
        pool.start(None, pending)
    };
    assert_eq!(pool.inner.lock().pending, MAX_PER_POOL);
    drop(runtime);
    assert_eq!(pool.inner.lock().pending, 0);
    assert_eq!(limiter.available_permits(), MAX_GLOBAL);
}
