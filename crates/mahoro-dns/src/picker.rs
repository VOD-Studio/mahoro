//! Selects the first successful completion of a group of upstream tasks.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

#[cfg(feature = "embed")]
use futures_util::{StreamExt, stream::FuturesUnordered};
use tokio::task::{JoinError, JoinSet};
use tokio::time::Instant;

type Task<T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send>>;

enum Tasks<T, E> {
    Single(Option<Task<T, E>>),
    Racing(JoinSet<Result<T, E>>),
    #[cfg(feature = "embed")]
    Scoped(FuturesUnordered<Task<T, E>>),
}

pub(crate) struct Picker<T, E> {
    tasks: Tasks<T, E>,
    deadline: Instant,
}

impl<T: Send + 'static, E: Send + 'static> Picker<T, E> {
    pub(crate) fn with_timeout(timeout: Duration) -> Self {
        Self {
            tasks: Tasks::Single(None),
            deadline: Instant::now() + timeout,
        }
    }

    pub(crate) fn spawn(&mut self, task: impl Future<Output = Result<T, E>> + Send + 'static) {
        // Don't spawn a child task or allocate a race until a second server qualifies.
        let task: Task<T, E> = Box::pin(task);
        if let Tasks::Single(slot) = &mut self.tasks {
            let Some(first) = slot.take() else {
                *slot = Some(task);
                return;
            };
            // 新建 Tokio 任务会丢失请求作用域；内联竞速也让落败的查询同步释放。
            #[cfg(feature = "embed")]
            if crate::resolver::scoped_request() {
                let tasks = FuturesUnordered::new();
                tasks.push(first);
                tasks.push(task);
                self.tasks = Tasks::Scoped(tasks);
                return;
            }
            let mut tasks = JoinSet::new();
            tasks.spawn(first);
            self.tasks = Tasks::Racing(tasks);
        }
        match &mut self.tasks {
            Tasks::Racing(tasks) => {
                tasks.spawn(task);
            }
            #[cfg(feature = "embed")]
            Tasks::Scoped(tasks) => tasks.push(task),
            Tasks::Single(_) => unreachable!(),
        }
    }

    async fn next(&mut self) -> Option<Result<Result<T, E>, JoinError>> {
        match &mut self.tasks {
            Tasks::Single(slot) => Some(Ok(slot.take()?.await)),
            Tasks::Racing(tasks) => tasks.join_next().await,
            #[cfg(feature = "embed")]
            Tasks::Scoped(tasks) => tasks.next().await.map(Ok),
        }
    }

    pub(crate) async fn wait(
        mut self,
        task_failure: impl Fn(JoinError) -> E,
        timed_out: impl FnOnce() -> E,
    ) -> Result<T, Option<E>> {
        let mut first_error = None;
        let result = tokio::time::timeout_at(self.deadline, async {
            while let Some(joined) = self.next().await {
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
        if let Tasks::Racing(tasks) = &mut self.tasks {
            tasks.shutdown().await;
        }
        match result {
            Ok(Some(value)) => Ok(value),
            Ok(None) => Err(first_error),
            Err(_) => Err(first_error.or_else(|| Some(timed_out()))),
        }
    }
}
