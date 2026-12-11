//! Concurrent keyed work with an optional limit and a shared cancellation signal.

use std::collections::HashMap;
use std::future::Future;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchResult<T, E> {
    pub value: T,
    pub error: Option<E>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchError<E> {
    pub key: String,
    pub error: E,
}

pub struct BatchOutcome<T, E> {
    pub results: HashMap<String, BatchResult<T, E>>,
    pub first_error: Option<BatchError<E>>,
}

struct State<T, E> {
    results: HashMap<String, BatchResult<T, E>>,
    first_error: Option<BatchError<E>>,
}

pub struct Batch<T, E> {
    tasks: JoinSet<()>,
    state: Arc<Mutex<State<T, E>>>,
    limit: Option<Arc<Semaphore>>,
    cancellation: CancellationToken,
}

impl<T, E: Clone> Batch<T, E> {
    /// Creates a batch and returns the child cancellation token for its tasks.
    pub fn new(
        parent: &CancellationToken,
        concurrency: Option<NonZeroUsize>,
    ) -> (Self, CancellationToken) {
        let cancellation = parent.child_token();
        let batch = Self {
            tasks: JoinSet::new(),
            state: Arc::new(Mutex::new(State {
                results: HashMap::new(),
                first_error: None,
            })),
            limit: concurrency.map(|limit| Arc::new(Semaphore::new(limit.get()))),
            cancellation: cancellation.clone(),
        };
        (batch, cancellation)
    }

    /// Schedules a task. The shared token lets each task decide how to handle cancellation.
    pub fn spawn(
        &mut self,
        key: impl Into<String>,
        task: impl Future<Output = BatchResult<T, E>> + Send + 'static,
    ) where
        T: Send + 'static,
        E: Send + 'static,
    {
        let key = key.into();
        let state = self.state.clone();
        let limit = self.limit.clone();
        let cancellation = self.cancellation.clone();
        self.tasks.spawn(async move {
            let _permit = match limit {
                Some(limit) => Some(
                    limit
                        .acquire_owned()
                        .await
                        .expect("batch semaphore stays open"),
                ),
                None => None,
            };
            let result = task.await;
            let mut state = state.lock().unwrap();
            if state.first_error.is_none()
                && let Some(error) = &result.error
            {
                state.first_error = Some(BatchError {
                    key: key.clone(),
                    error: error.clone(),
                });
                cancellation.cancel();
            }
            state.results.insert(key, result);
        });
    }

    /// Waits for queued and running tasks, then cancels the child token.
    pub async fn wait(&mut self) -> Option<BatchError<E>> {
        while let Some(task) = self.tasks.join_next().await {
            task.expect("batch task failed");
        }
        self.cancellation.cancel();
        self.state.lock().unwrap().first_error.clone()
    }

    /// Returns a snapshot of completed tasks. A repeated key keeps the latest completed result.
    pub fn results(&self) -> HashMap<String, BatchResult<T, E>>
    where
        T: Clone,
    {
        self.state.lock().unwrap().results.clone()
    }

    pub async fn wait_and_get_results(&mut self) -> BatchOutcome<T, E>
    where
        T: Clone,
    {
        let first_error = self.wait().await;
        BatchOutcome {
            results: self.results(),
            first_error,
        }
    }
}

impl<T, E> Drop for Batch<T, E> {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::{Instant, sleep};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn batches_run_concurrently_with_an_optional_limit() {
        for (limit, elapsed) in [(None, 100), (NonZeroUsize::new(3), 300)] {
            let parent = CancellationToken::new();
            let (mut batch, child) = Batch::<_, ()>::new(&parent, limit);
            let start = Instant::now();
            for index in 0..7 {
                batch.spawn(index.to_string(), async move {
                    sleep(Duration::from_millis(100)).await;
                    BatchResult {
                        value: index,
                        error: None,
                    }
                });
            }
            let outcome = batch.wait_and_get_results().await;
            assert_eq!(start.elapsed(), Duration::from_millis(elapsed));
            assert!(outcome.first_error.is_none());
            assert_eq!(outcome.results.len(), 7);
            for (key, result) in outcome.results {
                assert_eq!(key, result.value.to_string());
            }
            assert!(child.is_cancelled());
            assert!(!parent.is_cancelled());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn first_error_signals_siblings_and_retains_every_result() {
        let parent = CancellationToken::new();
        let (mut batch, child) = Batch::new(&parent, NonZeroUsize::new(2));
        batch.spawn("error", async {
            sleep(Duration::from_millis(100)).await;
            BatchResult {
                value: 1,
                error: Some("first"),
            }
        });
        batch.spawn("sibling", async move {
            child.cancelled().await;
            BatchResult {
                value: 2,
                error: Some("cancelled"),
            }
        });
        batch.spawn("queued", async {
            BatchResult {
                value: 3,
                error: None,
            }
        });
        let outcome = batch.wait_and_get_results().await;
        assert_eq!(
            outcome.first_error,
            Some(BatchError {
                key: "error".into(),
                error: "first"
            })
        );
        assert_eq!(
            outcome.results["sibling"],
            BatchResult {
                value: 2,
                error: Some("cancelled")
            }
        );
        assert_eq!(
            outcome.results["queued"],
            BatchResult {
                value: 3,
                error: None
            }
        );
        assert!(!parent.is_cancelled());
    }

    #[tokio::test]
    async fn parent_cancellation_and_repeated_keys_preserve_snapshots() {
        let parent = CancellationToken::new();
        let (mut batch, child) = Batch::<_, ()>::new(&parent, NonZeroUsize::new(1));
        parent.cancel();
        batch.spawn("key", async move {
            child.cancelled().await;
            BatchResult {
                value: 1,
                error: None,
            }
        });
        assert!(batch.wait().await.is_none());
        let first = batch.results();
        batch.spawn("key", async {
            BatchResult {
                value: 2,
                error: None,
            }
        });
        assert!(batch.wait().await.is_none());
        assert_eq!(first["key"].value, 1);
        assert_eq!(batch.results()["key"].value, 2);
    }
}
