//! Response-head timeouts measured from the completed request write.

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::Request;
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep_until};

#[cfg(test)]
mod tests;

pub(super) struct RequestWritten(oneshot::Receiver<(Instant, HeaderTimeout)>);

impl RequestWritten {
    pub(super) fn arm<B>(request: &mut Request<B>) -> Self {
        let (sender, receiver) = oneshot::channel();
        let sender = Arc::new(Mutex::new(Some(sender)));
        let http1 = Arc::clone(&sender);
        hyper::ext::on_request_flushed(request, move || notify(&http1, HeaderTimeout::Http1));
        h2::ext::on_request_flushed(request, move || notify(&sender, HeaderTimeout::Http2));
        Self(receiver)
    }

    pub(super) async fn wait_for_headers<F, T, E>(
        self,
        response: F,
        budget: Duration,
    ) -> io::Result<T>
    where
        F: Future<Output = Result<T, E>>,
        E: Into<Box<dyn Error + Send + Sync>>,
    {
        if budget.is_zero() {
            return response.await.map_err(io::Error::other);
        }
        tokio::pin!(response);
        let written = tokio::select! {
            biased;
            response = &mut response => return response.map_err(io::Error::other),
            written = self.0 => written,
        };
        let Ok((written_at, protocol)) = written else {
            return response.await.map_err(io::Error::other);
        };
        tokio::select! {
            biased;
            response = &mut response => response.map_err(io::Error::other),
            () = sleep_until(written_at + budget) => {
                Err(io::Error::new(io::ErrorKind::TimedOut, protocol))
            }
        }
    }
}

type Written = Mutex<Option<oneshot::Sender<(Instant, HeaderTimeout)>>>;

fn notify(sender: &Written, protocol: HeaderTimeout) {
    let send = sender
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some(send) = send {
        let _ = send.send((Instant::now(), protocol));
    }
}

/// Go uses DeadlineExceeded for H1 but a retryable HTTP/2 transport error
/// for H2. Other deadlines continue to use their existing policy.
pub(super) fn response_timeout_is_transient(error: &io::Error) -> Option<bool> {
    error
        .get_ref()?
        .downcast_ref::<HeaderTimeout>()
        .map(|protocol| *protocol == HeaderTimeout::Http2)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HeaderTimeout {
    Http1,
    Http2,
}

impl fmt::Display for HeaderTimeout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Http1 => "net/http: timeout awaiting response headers",
            Self::Http2 => "http2: timeout awaiting response headers",
        })
    }
}

impl Error for HeaderTimeout {}
