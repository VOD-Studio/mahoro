//! ShadowsocksR Random Head exchange before the encrypted TCP stream.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker, ready};

use bytes::{Buf, BytesMut};
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

const REPLY_READ_SIZE: usize = 32 * 1024;
const MAX_QUEUED: usize = 64 * 1024;

pub async fn connect<IO: AsyncWrite + Unpin>(mut io: IO) -> io::Result<RandomHeadStream<IO>> {
    let mut header = [0; 103];
    let length = {
        let mut random = rand::rng();
        let length = random.random_range(4..=99);
        random.fill(&mut header[..length]);
        length
    };
    let checksum = !crc32fast::hash(&header[..length]);
    header[length..length + 4].copy_from_slice(&checksum.to_le_bytes());
    io.write_all(&header[..length + 4]).await?;
    io.flush().await?;
    Ok(RandomHeadStream {
        io,
        state: State::AwaitingReply(Vec::new()),
        queued: BytesMut::new(),
        wake: Some(Arc::default()),
    })
}

enum State {
    AwaitingReply(Vec<u8>),
    SendingQueued,
    Open,
    Failed(io::ErrorKind),
}

pub struct RandomHeadStream<IO> {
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

impl<IO: AsyncRead + AsyncWrite + Unpin> RandomHeadStream<IO> {
    fn poll_exchange(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut io = Pin::new(&mut self.io);
        if let State::AwaitingReply(response) = &mut self.state {
            // Mihomo discards the entire first read, including a reply without a checksum.
            response.resize(REPLY_READ_SIZE, 0);
            ready!(io.as_mut().poll_read(cx, &mut ReadBuf::new(response)))?;
            self.state = State::SendingQueued;
        }
        while !self.queued.is_empty() {
            let sent = ready!(io.as_mut().poll_write(cx, &self.queued))?;
            if sent == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.queued.advance(sent);
        }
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

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for RandomHeadStream<IO> {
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

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RandomHeadStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if matches!(stream.state, State::AwaitingReply(_)) && stream.queued.len() < MAX_QUEUED {
            let count = input.len().min(MAX_QUEUED - stream.queued.len());
            stream.queued.extend_from_slice(&input[..count]);
            return Poll::Ready(Ok(count));
        }
        ready!(stream.poll_open(cx, false))?;
        Pin::new(&mut stream.io).poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if matches!(stream.state, State::AwaitingReply(_)) {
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use super::*;
    use tokio::io::AsyncReadExt;

    #[derive(Default)]
    struct WakeFlag(AtomicBool);

    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn cancelled_writer_leaves_the_reader_registered_for_the_reply() {
        let (client, mut server) = tokio::io::duplex(128);
        let mut client = connect(client).await.unwrap();
        assert!(server.read(&mut [0; 103]).await.unwrap() >= 8);
        client.write_all(&vec![0; MAX_QUEUED]).await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(client);

        let reader_woken = Arc::new(WakeFlag::default());
        let reader_waker = Waker::from(reader_woken.clone());
        assert!(
            Pin::new(&mut reader)
                .poll_read(
                    &mut Context::from_waker(&reader_waker),
                    &mut ReadBuf::new(&mut [0; 8]),
                )
                .is_pending()
        );
        assert!(
            Pin::new(&mut writer)
                .poll_write(&mut Context::from_waker(Waker::noop()), b"next write")
                .is_pending()
        );
        server.write_all(b"cover reply").await.unwrap();
        assert!(reader_woken.0.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn releases_queued_bytes_and_half_closes_with_only_a_writer_waiting() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (client, mut server) = tokio::io::duplex(128);
            let mut client = connect(client).await.unwrap();
            let mut header = [0; 103];
            let len = server.read(&mut header).await.unwrap();
            assert!((8..=103).contains(&len));
            let (random, checksum) = header[..len].split_at(len - 4);
            assert_eq!((!crc32fast::hash(random)).to_le_bytes(), checksum);

            let queued = vec![0xa5; MAX_QUEUED];
            client.write_all(&queued).await.unwrap();
            client.flush().await.unwrap();

            let client_side = async {
                client.write_all(b"tail").await.unwrap();
                client.shutdown().await.unwrap();
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"application reply");
            };
            let server_side = async {
                server.write_all(b"discarded cover reply").await.unwrap();
                let mut data = Vec::new();
                server.read_to_end(&mut data).await.unwrap();
                assert_eq!(&data[..MAX_QUEUED], queued);
                assert_eq!(&data[MAX_QUEUED..], b"tail");
                server.write_all(b"application reply").await.unwrap();
                server.shutdown().await.unwrap();
            };
            tokio::join!(client_side, server_side);
        })
        .await
        .expect("Random Head queued write and shutdown finish");
    }
}
