//! Observe exactly one remote outcome. Dropping the future/stream is not a failure.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

use crate::adapter::{BoxedStream, with_pending_handshake, with_remote_ip};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Reply(Option<Duration>),
    Dial,
    Timeout,
    Write,
    NoReply,
    ProbeFailed,
    ProbePassed,
}

impl Outcome {
    pub(super) fn success(self) -> bool {
        matches!(self, Self::Reply(_) | Self::ProbePassed)
    }

    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::Dial => "dial-failed",
            Self::Timeout => "timeout",
            Self::Write => "write-failed",
            Self::NoReply => "closed-before-reply",
            Self::Reply(_) => "first-reply",
            Self::ProbeFailed => "chain-probe-failed",
            Self::ProbePassed => "chain-probe-passed",
        }
    }
}

pub(super) fn observe(
    stream: BoxedStream,
    notify: impl FnOnce(Outcome) + Send + 'static,
) -> BoxedStream {
    if stream.as_ref().is_terminal() {
        return stream;
    }
    let peer = stream.as_ref().remote_ip();
    let handshake = stream.as_ref().needs_handshake();
    let observed = Box::new(Observed {
        stream,
        sent: None,
        notify: Some(notify),
    });
    if handshake {
        with_pending_handshake(observed, peer)
    } else {
        with_remote_ip(observed, peer)
    }
}

struct Observed<F> {
    stream: BoxedStream,
    sent: Option<Instant>,
    notify: Option<F>,
}

// The callback has no pinning invariants. Only the boxed stream is polled.
impl<F> Unpin for Observed<F> {}

impl<F: FnOnce(Outcome)> Observed<F> {
    fn finish(&mut self, event: Outcome) {
        if let Some(notify) = self.notify.take() {
            notify(event);
        }
    }

    fn failure(&mut self, error: &io::Error, otherwise: Outcome) {
        match error.kind() {
            io::ErrorKind::Interrupted => (),
            io::ErrorKind::TimedOut => self.finish(Outcome::Timeout),
            _ => self.finish(otherwise),
        }
    }

    fn wrote(&mut self, result: io::Result<usize>, empty: bool) -> Poll<io::Result<usize>> {
        if self.notify.is_some() {
            match &result {
                Ok(0) if empty => (),
                Ok(0) => self.finish(Outcome::Write),
                Ok(_) => {
                    self.sent.get_or_insert_with(Instant::now);
                }
                Err(error) => self.failure(error, Outcome::Write),
            }
        }
        Poll::Ready(result)
    }
}

impl<F: FnOnce(Outcome)> AsyncRead for Observed<F> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let remaining = buf.remaining();
        let result = ready!(Pin::new(&mut self.stream).poll_read(cx, buf));
        if self.notify.is_some() && remaining != 0 {
            match &result {
                Ok(()) if buf.remaining() < remaining => {
                    let delay = self.sent.map(|at| at.elapsed());
                    self.finish(Outcome::Reply(delay));
                }
                Ok(()) if self.sent.is_some() => self.finish(Outcome::NoReply),
                Err(error) => self.failure(error, Outcome::NoReply),
                _ => (),
            }
        }
        Poll::Ready(result)
    }
}

impl<F: FnOnce(Outcome)> AsyncWrite for Observed<F> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = ready!(Pin::new(&mut self.stream).poll_write(cx, buf));
        self.wrote(result, buf.is_empty())
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = ready!(Pin::new(&mut self.stream).poll_write_vectored(cx, bufs));
        let empty = matches!(result, Ok(0)) && bufs.iter().all(|s| s.is_empty());
        self.wrote(result, empty)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = ready!(Pin::new(&mut self.stream).poll_flush(cx));
        if let Err(error) = &result {
            self.failure(error, Outcome::Write);
        }
        Poll::Ready(result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn cancellation_early_eof_and_close_after_reply_have_distinct_evidence() {
        for (reply, expected) in [
            (None, None),
            (Some(b"".as_slice()), Some("closed-before-reply")),
            (Some(b"ok".as_slice()), Some("first-reply")),
        ] {
            let (client, mut peer) = tokio::io::duplex(32);
            let (tx, mut rx) = tokio::sync::oneshot::channel();
            let mut flow = observe(Box::new(client), move |outcome| {
                tx.send(outcome.reason()).unwrap()
            });
            flow.write_all(b"request").await.unwrap();
            if let Some(bytes) = reply {
                peer.write_all(bytes).await.unwrap();
                peer.shutdown().await.unwrap();
                let mut output = Vec::new();
                flow.read_to_end(&mut output).await.unwrap();
                assert_eq!(output, bytes);
            }
            drop(flow);
            assert_eq!(rx.try_recv().ok(), expected);
        }
    }
}
