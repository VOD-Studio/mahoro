use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker, ready};

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

use super::{MultiplexClient, MultiplexSession};

// A packet-over-stream frame can contain a complete u16-sized datagram.
const MAX_FIRST_WRITE: usize = u16::MAX as usize + 4;
type Opening = Pin<Box<dyn Future<Output = io::Result<MultiplexSession>> + Send>>;

/// Begins a logical session on the first write, including an empty write for
/// server-first protocols. The write completes after the authenticated SOCKS
/// response, and reads wait for the same response.
///
/// The first payload travels with the request and cannot be retracted. After
/// cancelling a pending first write, retry with the same bytes, or flush to
/// finish the handshake without resending them. A different first-write
/// prefix fails the session rather than crediting bytes to the wrong write.
pub struct EarlySession {
    state: State,
    reader: Option<Waker>,
}

enum State {
    Deferred {
        client: MultiplexClient,
        request: Vec<u8>,
        operation: &'static str,
    },
    Opening {
        response: Opening,
        submitted: Box<[u8]>,
    },
    Open(DuplexStream),
    Failed {
        kind: io::ErrorKind,
        message: String,
    },
    Closed,
}

impl EarlySession {
    pub(super) fn new(client: MultiplexClient, request: Vec<u8>, operation: &'static str) -> Self {
        Self {
            state: State::Deferred {
                client,
                request,
                operation,
            },
            reader: None,
        }
    }

    fn wake_reader(&mut self) {
        if let Some(reader) = self.reader.take() {
            reader.wake();
        }
    }

    fn fail(&mut self, error: io::Error) -> io::Error {
        self.state = State::Failed {
            kind: error.kind(),
            message: error.to_string(),
        };
        self.wake_reader();
        error
    }

    fn poll_open(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let State::Opening { response, .. } = &mut self.state else {
            unreachable!("only the opening state has a pending handshake");
        };
        let session = match ready!(response.as_mut().poll(cx)) {
            Ok(session) => session,
            Err(error) => return Poll::Ready(Err(self.fail(error))),
        };
        self.state = State::Open(session.into_stream());
        self.wake_reader();
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for EarlySession {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.state {
            State::Open(stream) => Pin::new(stream).poll_read(cx, output),
            State::Failed { kind, message } => {
                Poll::Ready(Err(io::Error::new(*kind, message.clone())))
            }
            State::Closed => Poll::Ready(Ok(())),
            _ if output.remaining() == 0 => Poll::Ready(Ok(())),
            _ => {
                self.reader = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for EarlySession {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let prefix = &input[..input.len().min(MAX_FIRST_WRITE)];
        match &mut self.state {
            State::Open(stream) => return Pin::new(stream).poll_write(cx, input),
            State::Failed { kind, message } => {
                return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
            }
            State::Closed => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            State::Deferred { .. } => {
                let State::Deferred {
                    client,
                    mut request,
                    operation,
                } = std::mem::replace(&mut self.state, State::Closed)
                else {
                    unreachable!();
                };
                request.extend_from_slice(prefix);
                self.state = State::Opening {
                    response: Box::pin(async move { client.open(request, operation).await }),
                    // The carrier takes ownership of the request before replying.
                    submitted: prefix.into(),
                };
            }
            State::Opening { submitted, .. } => {
                if submitted.as_ref() != prefix {
                    let error = io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Mieru first write changed during the handshake",
                    );
                    return Poll::Ready(Err(self.fail(error)));
                }
            }
        }
        ready!(self.poll_open(cx))?;
        Poll::Ready(Ok(prefix.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.state, State::Opening { .. }) {
            ready!(self.poll_open(cx))?;
        }
        match &mut self.state {
            State::Open(stream) => Pin::new(stream).poll_flush(cx),
            State::Failed { kind, message } => {
                Poll::Ready(Err(io::Error::new(*kind, message.clone())))
            }
            _ => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let State::Open(stream) = &mut self.state {
            return Pin::new(stream).poll_shutdown(cx);
        }
        self.state = State::Closed;
        self.wake_reader();
        Poll::Ready(Ok(()))
    }
}
