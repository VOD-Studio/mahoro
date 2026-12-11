//! Speculatively opened sockets for a reused split HTTPMask transport.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, Weak};
use std::time::Duration;

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;

#[cfg(test)]
mod tests;

const MAX_PER_POOL: usize = 3;
const MAX_GLOBAL: usize = 64;
const LEASE: Duration = Duration::from_secs(4);
static PERMITS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(MAX_GLOBAL)));

/// Cancels its outstanding speculative dials when authorization returns.
/// Sockets which have already entered the ready queue keep their own leases.
#[must_use]
pub(super) struct Preparation(CancellationToken);

impl Drop for Preparation {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

pub(super) struct PreparedSockets<S> {
    inner: Arc<Inner<S>>,
}

impl<S> PreparedSockets<S> {
    pub(super) fn new() -> Self {
        Self::with_limiter(Arc::clone(&PERMITS))
    }

    fn with_limiter(limiter: Arc<Semaphore>) -> Self {
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(State {
                    ready: VecDeque::new(),
                    pending: 0,
                    unique: 0,
                    closed: false,
                }),
                changed: Notify::new(),
                limiter,
            }),
        }
    }

    /// Receives the earliest completed speculative dial or waits for pending
    /// dials. None means the caller should use its ordinary fresh dial path.
    pub(super) async fn take(&self) -> Option<S> {
        loop {
            let changed = self.inner.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let (ready, pending) = {
                let mut state = self.inner.lock();
                let ready = state.ready.pop_front();
                let pending = state.pending != 0 && !state.closed;
                (ready, pending)
            };
            if let Some(ready) = ready {
                if Instant::now() < ready.expires {
                    return Some(ready.socket);
                }
                drop(ready);
                continue;
            }
            if !pending {
                return None;
            }
            changed.await;
        }
    }

    /// Discards idle sockets without stopping a fill already in progress.
    pub(super) fn clear_idle(&self) {
        self.discard(false);
    }

    /// Retires the pool. Existing recipients retain ownership of their sockets.
    pub(super) fn close(&self) {
        self.discard(true);
    }

    fn discard(&self, close: bool) {
        let idle = {
            let mut state = self.inner.lock();
            state.closed |= close;
            std::mem::take(&mut state.ready)
        };
        drop(idle);
        self.inner.changed.notify_waiters();
    }
}

impl<S: Send + 'static> PreparedSockets<S> {
    /// Fills up to three slots, including pending and ready sockets. A fill
    /// follows the caller's absolute deadline and has its own cancellation.
    pub(super) fn start<D, F>(&self, deadline: Option<Instant>, dial: D) -> Preparation
    where
        D: Fn() -> F + Clone + Send + 'static,
        F: Future<Output = io::Result<S>> + Send + 'static,
    {
        let authorization = Preparation(CancellationToken::new());
        let Ok(worker) = tokio::runtime::Handle::try_current() else {
            return authorization;
        };
        let now = Instant::now();
        let cutoff = deadline.unwrap_or(now + LEASE).min(now + LEASE);
        if cutoff <= now {
            return authorization;
        }
        let owner = Arc::downgrade(&self.inner);
        let (expired, permits) = {
            let mut state = self.inner.lock();
            if state.closed {
                return authorization;
            }
            let expired = state
                .ready
                .iter()
                .take_while(|socket| socket.expires <= now)
                .count();
            // The sockets removed above must release their permits before the
            // new fill can draw from the global limit.
            let expired = state
                .ready
                .drain(..expired)
                .map(Ready::disconnect)
                .collect::<Vec<_>>();
            let available = MAX_PER_POOL - state.pending - state.ready.len();
            let permits: Vec<_> = (0..available)
                .map_while(|_| Arc::clone(&self.inner.limiter).try_acquire_owned().ok())
                .collect();
            state.pending += permits.len();
            (expired, permits)
        };
        drop(expired);

        // Reservations have RAII guards before any task starts or a dial
        // factory is cloned. Dropped and unwinding workers free their slots.
        let openings: Vec<_> = permits
            .into_iter()
            .map(|permit| Opening {
                slot: Some((owner.clone(), permit)),
            })
            .collect();
        for opening in openings {
            let cancel = authorization.0.clone();
            let dial = dial.clone();
            worker.spawn(async move {
                let value = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return,
                    () = sleep_until(cutoff) => return,
                    result = async move { dial().await } => result.ok(),
                };
                if let Some(expiry) = opening.finish(value) {
                    tokio::spawn(expiry.run());
                }
            });
        }
        authorization
    }
}

impl<S> Drop for PreparedSockets<S> {
    fn drop(&mut self) {
        self.close();
    }
}

struct Inner<S> {
    state: Mutex<State<S>>,
    changed: Notify,
    limiter: Arc<Semaphore>,
}

impl<S> Inner<S> {
    fn lock(&self) -> MutexGuard<'_, State<S>> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

struct State<S> {
    ready: VecDeque<Ready<S>>,
    pending: usize,
    unique: u64,
    closed: bool,
}

struct Ready<S> {
    permit: OwnedSemaphorePermit,
    unique: u64,
    expires: Instant,
    socket: S,
}

impl<S> Ready<S> {
    fn disconnect(self) -> S {
        drop(self.permit);
        self.socket
    }
}

struct Opening<S> {
    slot: Option<(Weak<Inner<S>>, OwnedSemaphorePermit)>,
}

impl<S> Opening<S> {
    fn finish(mut self, socket: Option<S>) -> Option<Expiry<S>> {
        self.retire(socket)
    }

    fn retire(&mut self, socket: Option<S>) -> Option<Expiry<S>> {
        let (owner, permit) = self.slot.take()?;
        let inner = owner.upgrade()?;
        let mut state = inner.lock();
        state.pending -= 1;
        let (expiry, discarded) = match (state.closed, socket) {
            (false, Some(socket)) => {
                let unique = state.unique;
                state.unique = unique.wrapping_add(1);
                let expires = Instant::now() + LEASE;
                state.ready.push_back(Ready {
                    permit,
                    unique,
                    expires,
                    socket,
                });
                (
                    Some(Expiry {
                        owner,
                        unique,
                        expires,
                    }),
                    None,
                )
            }
            (_, socket) => (None, Some((permit, socket))),
        };
        drop(state);
        drop(discarded);
        inner.changed.notify_waiters();
        expiry
    }
}

impl<S> Drop for Opening<S> {
    fn drop(&mut self) {
        self.retire(None);
    }
}

struct Expiry<S> {
    owner: Weak<Inner<S>>,
    unique: u64,
    expires: Instant,
}

impl<S> Expiry<S> {
    async fn run(self) {
        sleep_until(self.expires).await;
        if let Some(inner) = self.owner.upgrade() {
            let expired = {
                let mut state = inner.lock();
                let index = state
                    .ready
                    .iter()
                    .position(|socket| socket.unique == self.unique);
                index.and_then(|index| state.ready.remove(index))
            };
            drop(expired);
            inner.changed.notify_waiters();
        }
    }
}
