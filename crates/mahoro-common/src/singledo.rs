//! Coalesce one in-flight operation and retain its result for a short period.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

pub struct Single<T> {
    wait: Duration,
    state: Mutex<State<T>>,
}

enum State<T> {
    Idle,
    Running(watch::Receiver<Option<T>>),
    Ready { value: T, completed: Instant },
}

impl<T> Single<T> {
    pub fn new(wait: Duration) -> Self {
        Self {
            wait,
            state: Mutex::new(State::Idle),
        }
    }

    /// Starts a new generation without interrupting callers of the old generation.
    pub fn reset(&self) {
        *self.state() = State::Idle;
    }

    fn state(&self) -> MutexGuard<'_, State<T>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<T: Clone> Single<T> {
    /// Returns the outcome and whether this caller shared an in-flight or cached outcome.
    /// A cancelled leader releases its waiters so one can retry the operation.
    pub async fn run<F, Fut>(&self, action: F) -> (T, bool)
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = T>,
    {
        let (sender, receiver) = loop {
            let mut listener = {
                let mut state = self.state();
                match &*state {
                    State::Ready { value, completed } if completed.elapsed() < self.wait => {
                        return (value.clone(), true);
                    }
                    State::Running(listener) if listener.has_changed().is_ok() => listener.clone(),
                    _ => {
                        let (sender, receiver) = watch::channel(None);
                        *state = State::Running(receiver.clone());
                        break (sender, receiver);
                    }
                }
            };
            if let Ok(value) = listener.wait_for(Option::is_some).await
                && let Some(value) = &*value
            {
                return (value.clone(), true);
            }
        };

        let value = action().await;
        {
            let mut state = self.state();
            if matches!(&*state, State::Running(listener) if listener.same_channel(&receiver)) {
                *state = State::Ready {
                    value: value.clone(),
                    completed: Instant::now(),
                };
            }
        }
        sender.send_replace(Some(value.clone()));
        (value, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, poll_fn, ready};
    use std::pin::Pin;
    use std::task::Poll;

    use tokio::sync::oneshot;

    async fn assert_pending<T>(mut future: Pin<&mut impl Future<Output = T>>) {
        assert!(poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx).is_pending())).await);
    }

    async fn scenarios() -> String {
        let mut lines = Vec::new();
        let single = Single::new(Duration::from_secs(1));
        let (release, blocked) = oneshot::channel();
        let mut leader = Box::pin(single.run(|| async move {
            blocked.await.unwrap();
            "old"
        }));
        assert_pending(leader.as_mut()).await;
        let mut followers = Vec::new();
        for _ in 0..4 {
            let mut follower = Box::pin(single.run(|| ready("unexpected")));
            assert_pending(follower.as_mut()).await;
            followers.push(follower);
        }
        release.send(()).unwrap();
        let (value, leader_shared) = leader.await;
        let mut shared = usize::from(leader_shared);
        for follower in followers {
            let (other, was_shared) = follower.await;
            assert_eq!(other, value);
            shared += usize::from(was_shared);
        }
        lines.push(format!(
            "coalesce: {value} leaders={} shared={shared}",
            5 - shared
        ));

        let errors = Single::new(Duration::from_millis(200));
        assert_eq!(
            errors.run(|| ready(("partial", "failure"))).await,
            (("partial", "failure"), false)
        );
        let ((value, error), shared) = errors.run(|| ready(("unexpected", ""))).await;
        lines.push(format!("cached-error: {value}, {error}; shared={shared}"));
        tokio::time::advance(Duration::from_millis(200)).await;
        let ((value, _), shared) = errors.run(|| ready(("fresh", ""))).await;
        lines.push(format!("expired: {value}; shared={shared}"));

        let zero = Single::new(Duration::ZERO);
        assert_eq!(zero.run(|| ready("first")).await, ("first", false));
        let (value, shared) = zero.run(|| ready("second")).await;
        lines.push(format!("zero-window: {value}; shared={shared}"));

        let (release, blocked) = oneshot::channel();
        let single = Single::new(Duration::from_secs(1));
        let mut leader = Box::pin(single.run(|| async move {
            blocked.await.unwrap();
            "old"
        }));
        assert_pending(leader.as_mut()).await;
        let mut follower = Box::pin(single.run(|| ready("unexpected")));
        assert_pending(follower.as_mut()).await;
        single.reset();
        let (new, _) = single.run(|| ready("new")).await;
        release.send(()).unwrap();
        let (old, _) = leader.await;
        assert_eq!(follower.await, ("old", true));
        let (cached, shared) = single.run(|| ready("unexpected")).await;
        lines.push(format!(
            "inflight-reset: {old}, {new}, {cached}; shared={shared}"
        ));
        single.reset();
        let (value, shared) = single.run(|| ready("next")).await;
        lines.push(format!("reset: {value}; shared={shared}"));

        lines.join("\n")
    }

    #[tokio::test(start_paused = true)]
    async fn coalesces_expires_and_resets() {
        assert_eq!(
            scenarios().await,
            concat!(
                "coalesce: old leaders=1 shared=4\n",
                "cached-error: partial, failure; shared=true\n",
                "expired: fresh; shared=false\n",
                "zero-window: second; shared=false\n",
                "inflight-reset: old, new, new; shared=true\n",
                "reset: next; shared=false",
            )
        );
    }

    #[tokio::test(start_paused = true)]
    #[ignore = "requires the pinned Go probe built by singledo-parity.py"]
    async fn pinned_mihomo_singledo_parity() {
        let probe = std::env::var_os("MAHORO_SINGLEDO_PROBE").unwrap();
        let output = std::process::Command::new(probe).output().unwrap();
        assert!(output.status.success());
        assert_eq!(
            scenarios().await,
            std::str::from_utf8(&output.stdout).unwrap().trim_end()
        );
    }

    #[tokio::test]
    async fn cancelling_the_leader_allows_a_waiter_to_retry() {
        let single = Single::new(Duration::from_secs(1));
        let mut leader = Box::pin(single.run(pending::<u32>));
        assert_pending(leader.as_mut()).await;
        let mut follower = Box::pin(single.run(|| ready(42)));
        assert_pending(follower.as_mut()).await;
        drop(leader);
        assert_eq!(follower.await, (42, false));
        assert_eq!(single.run(|| ready(0)).await, (42, true));
    }
}
