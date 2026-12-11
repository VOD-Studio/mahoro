//! Selects the first successful completion of a group of upstream tasks.

use std::future::Future;
use std::time::Duration;

use tokio::task::{JoinError, JoinSet};
use tokio::time::Instant;

pub(crate) struct Picker<T, E> {
    tasks: JoinSet<Result<T, E>>,
    deadline: Instant,
}

impl<T: Send + 'static, E: Send + 'static> Picker<T, E> {
    pub(crate) fn with_timeout(timeout: Duration) -> Self {
        Self {
            tasks: JoinSet::new(),
            deadline: Instant::now() + timeout,
        }
    }

    pub(crate) fn spawn(&mut self, task: impl Future<Output = Result<T, E>> + Send + 'static) {
        self.tasks.spawn(task);
    }

    pub(crate) async fn wait(
        mut self,
        task_failure: impl Fn(JoinError) -> E,
        timed_out: impl FnOnce() -> E,
    ) -> Result<T, Option<E>> {
        let mut first_error = None;
        let result = tokio::time::timeout_at(self.deadline, async {
            while let Some(joined) = self.tasks.join_next().await {
                let error = match joined {
                    Ok(Ok(value)) => return Some(value),
                    Ok(Err(error)) => error,
                    Err(error) => task_failure(error),
                };
                first_error.get_or_insert(error);
            }
            None
        })
        .await;
        self.tasks.shutdown().await;
        match result {
            Ok(Some(value)) => Ok(value),
            Ok(None) => Err(first_error),
            Err(_) => Err(first_error.or_else(|| Some(timed_out()))),
        }
    }
}
