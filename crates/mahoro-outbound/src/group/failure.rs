use mahoro_common::atomic::AtomicU64;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::adapter::{DialContext, ProxyType};

pub(super) struct DialFailures {
    providers: Vec<String>,
    timeout: Duration,
    max_failures: i64,
    state: Mutex<FailureState>,
    health_generation: AtomicU64,
}

#[derive(Default)]
struct FailureState {
    first_failure: Option<Instant>,
    count: i64,
    checking: bool,
}

impl DialFailures {
    pub(super) fn new(providers: Vec<String>, timeout: Duration, max_failures: i64) -> Self {
        Self {
            providers,
            timeout,
            max_failures,
            state: Mutex::default(),
            health_generation: AtomicU64::default(),
        }
    }

    pub(super) fn failed(
        self: &Arc<Self>,
        proxy: ProxyType,
        error: &io::Error,
        context: &DialContext,
    ) {
        if matches!(
            proxy,
            ProxyType::Direct
                | ProxyType::Compatible
                | ProxyType::Reject
                | ProxyType::RejectDrop
                | ProxyType::Pass
        ) || error.kind() == io::ErrorKind::Unsupported
        {
            return;
        }

        let refused = error
            .to_string()
            .to_ascii_lowercase()
            .contains("connection refused");
        self.schedule(context, |state| self.should_check(state, refused));
    }

    pub(super) fn recheck(self: &Arc<Self>, context: &DialContext) {
        self.schedule(context, |_| true);
    }

    fn schedule(
        self: &Arc<Self>,
        context: &DialContext,
        due: impl FnOnce(&mut FailureState) -> bool,
    ) {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.checking || !due(&mut state) {
                return;
            }
            state.checking = true;
            self.health_generation.fetch_add(1, Ordering::Release);
        }

        let failures = self.clone();
        let context = context.clone();
        tokio::spawn(async move {
            context.check_provider_health(&failures.providers).await;
            failures.health_generation.fetch_add(1, Ordering::Release);
            *failures
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = FailureState::default();
        });
    }

    pub(super) fn health_generation(&self) -> u64 {
        self.health_generation.load(Ordering::Acquire)
    }

    fn should_check(&self, state: &mut FailureState, refused: bool) -> bool {
        if refused {
            return true;
        }
        let Some(first) = state.first_failure else {
            state.first_failure = Some(Instant::now());
            state.count = 1;
            return false;
        };
        if first.elapsed() > self.timeout {
            *state = FailureState::default();
            return false;
        }
        state.count += 1;
        state.count >= self.max_failures
    }

    pub(super) fn handshake_succeeded(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.checking {
            *state = FailureState::default();
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::adapter::{on_first_write, with_pending_handshake};

    #[tokio::test]
    async fn first_successful_handshake_resets_failure_count_once() {
        let failures = Arc::new(DialFailures::new(Vec::new(), Duration::from_secs(10), 2));
        let first_failure = || {
            let mut state = failures.state.lock().unwrap();
            assert!(!failures.should_check(&mut state, false));
        };
        first_failure();

        let (stream, _peer) = tokio::io::duplex(64);
        let callback_state = failures.clone();
        let mut stream = on_first_write(
            with_pending_handshake(Box::new(stream), None),
            move |error| {
                assert!(error.is_none());
                callback_state.handshake_succeeded();
            },
        );
        stream.write_all(b"first").await.unwrap();
        first_failure();
        stream.write_all(b"second").await.unwrap();
        assert!(failures.should_check(&mut failures.state.lock().unwrap(), false));
    }
}
