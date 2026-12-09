//! Queues ShadowsocksR TCP writes until the obfuscation reply.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker, ready};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::tls_ticket::TlsTicket;

const REPLY_READ_SIZE: usize = 32 * 1024;
pub(super) const MAX_QUEUED: usize = 64 * 1024;

pub(super) enum Reply {
    RandomHead,
    TlsTicket(Arc<TlsTicket>),
}

pub(super) async fn connect<IO: AsyncWrite + Unpin>(
    mut io: IO,
    header: &[u8],
    reply: Reply,
) -> io::Result<ReplyStream<IO>> {
    io.write_all(header).await?;
    io.flush().await?;
    Ok(ReplyStream {
        io,
        state: State::AwaitingReply {
            reply,
            response: Vec::new(),
        },
        queued: BytesMut::new(),
        wake: Some(Arc::default()),
    })
}

enum State {
    AwaitingReply { reply: Reply, response: Vec<u8> },
    SendingFinish(Bytes),
    Open,
    Failed(io::ErrorKind),
}

impl<IO> ReplyStream<IO> {
    pub(super) fn awaiting_reply(&self) -> bool {
        matches!(self.state, State::AwaitingReply { .. })
    }
}

pub struct ReplyStream<IO> {
    io: IO,
    state: State,
    queued: BytesMut,
    wake: Option<Arc<HandshakeWake>>,
}

#[derive(Default)]
struct HandshakeWake {
    waiters: Mutex<[Option<Waker>; 2]>,
}

impl Wake for HandshakeWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let waiters = std::mem::take(
            &mut *self
                .waiters
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for waker in waiters.into_iter().flatten() {
            waker.wake();
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> ReplyStream<IO> {
    fn poll_exchange(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut io = Pin::new(&mut self.io);
        if let State::AwaitingReply { reply, response } = &mut self.state {
            response.resize(REPLY_READ_SIZE, 0);
            let mut input = ReadBuf::new(response);
            ready!(io.as_mut().poll_read(cx, &mut input))?;
            let finish = match reply {
                // Mihomo discards the first Random Head read without checking a checksum.
                Reply::RandomHead => Bytes::new(),
                Reply::TlsTicket(auth) => auth.finish(input.filled())?,
            };
            self.state = State::SendingFinish(finish);
        }
        if let State::SendingFinish(finish) = &mut self.state {
            ready!(send_all(io.as_mut(), cx, finish))?;
        }
        ready!(send_all(io.as_mut(), cx, &mut self.queued))?;
        io.poll_flush(cx)
    }

    fn poll_open(&mut self, cx: &mut Context<'_>, reading: bool) -> Poll<io::Result<()>> {
        match self.state {
            State::Open => return Poll::Ready(Ok(())),
            State::Failed(kind) => return Poll::Ready(Err(kind.into())),
            _ => {}
        }
        let wake = self.wake.as_ref().expect("exchange waker exists").clone();
        wake.waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)[usize::from(!reading)] =
            Some(cx.waker().clone());
        // Keep the socket registered with both split halves while either may
        // drive or cancel its part of the exchange.
        let waker = Waker::from(wake.clone());
        let result = ready!(self.poll_exchange(&mut Context::from_waker(&waker)));
        self.state = match &result {
            Ok(()) => State::Open,
            Err(error) => State::Failed(error.kind()),
        };
        self.queued = BytesMut::new();
        self.wake = None;
        wake.wake();
        Poll::Ready(result)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for ReplyStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let stream = self.get_mut();
        ready!(stream.poll_open(cx, true))?;
        Pin::new(&mut stream.io).poll_read(cx, output)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ReplyStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if stream.awaiting_reply() && stream.queued.len() < MAX_QUEUED {
            let count = input.len().min(MAX_QUEUED - stream.queued.len());
            stream.queued.extend_from_slice(&input[..count]);
            return Poll::Ready(Ok(count));
        }
        ready!(stream.poll_open(cx, false))?;
        Pin::new(&mut stream.io).poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if stream.awaiting_reply() {
            // connect already flushed the cover. SSR accepts the initial cipher
            // bytes before the caller starts its read side.
            return Poll::Ready(Ok(()));
        }
        ready!(stream.poll_open(cx, false))?;
        Pin::new(&mut stream.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.poll_open(cx, false))?;
        Pin::new(&mut stream.io).poll_shutdown(cx)
    }
}

pub(super) fn send_all<IO: AsyncWrite + Unpin>(
    mut io: Pin<&mut IO>,
    cx: &mut Context<'_>,
    bytes: &mut impl Buf,
) -> Poll<io::Result<()>> {
    while bytes.has_remaining() {
        let sent = ready!(io.as_mut().poll_write(cx, bytes.chunk()))?;
        if sent == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        bytes.advance(sent);
    }
    Poll::Ready(Ok(()))
}
