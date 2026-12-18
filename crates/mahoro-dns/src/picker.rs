//! Selects the first successful completion of a group of upstream tasks.

use std::future::Future;
use std::time::Duration;

#[cfg(feature = "embed")]
use futures_util::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use tokio::task::{JoinError, JoinSet};
use tokio::time::Instant;

#[cfg(feature = "embed")]
type InlineTasks<T, E> = FuturesUnordered<BoxFuture<'static, Result<T, E>>>;

pub(crate) struct Picker<T, E> {
    tasks: JoinSet<Result<T, E>>,
    #[cfg(feature = "embed")]
    inline: Option<InlineTasks<T, E>>,
    deadline: Instant,
}

impl<T: Send + 'static, E: Send + 'static> Picker<T, E> {
    pub(crate) fn with_timeout(timeout: Duration) -> Self {
        Self {
            tasks: JoinSet::new(),
            #[cfg(feature = "embed")]
            inline: crate::resolver::scoped_request().then(FuturesUnordered::new),
            deadline: Instant::now() + timeout,
        }
    }

    pub(crate) fn spawn(&mut self, task: impl Future<Output = Result<T, E>> + Send + 'static) {
        // 新建 Tokio 任务会丢失请求作用域；内联竞速也让落败的查询同步释放。
        #[cfg(feature = "embed")]
        if let Some(tasks) = &self.inline {
            tasks.push(Box::pin(task));
            return;
        }
        self.tasks.spawn(task);
    }

    async fn next(&mut self) -> Option<Result<Result<T, E>, JoinError>> {
        #[cfg(feature = "embed")]
        if let Some(tasks) = &mut self.inline {
            return tasks.next().await.map(Ok);
        }
        self.tasks.join_next().await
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
        self.tasks.shutdown().await;
        match result {
            Ok(Some(value)) => Ok(value),
            Ok(None) => Err(first_error),
            Err(_) => Err(first_error.or_else(|| Some(timed_out()))),
        }
    }
}
