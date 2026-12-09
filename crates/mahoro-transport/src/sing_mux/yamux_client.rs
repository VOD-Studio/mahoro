use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use super::MuxStream;
use super::yamux_keepalive::KeepaliveIo;

// Keep the crate's default connection receive budget while supporting the
// reference peer's 1000 concurrent streams and individual overflow resets.
const MAX_STREAMS: usize = (1024 * 1024 * 1024) / yamux::DEFAULT_CREDIT as usize;

type OpenRequest = oneshot::Sender<io::Result<yamux::Stream>>;

pub(super) struct ClientSession {
    requests: mpsc::Sender<OpenRequest>,
    active: AtomicUsize,
    _driver: JoinSet<()>,
}

impl ClientSession {
    pub(super) fn start(io: impl MuxStream + 'static) -> Arc<Self> {
        let (requests, pending) = mpsc::channel(128);
        let mut driver = JoinSet::new();
        driver.spawn(drive(io, pending));
        Arc::new(Self {
            requests,
            active: AtomicUsize::new(0),
            _driver: driver,
        })
    }

    pub(super) fn is_closed(&self) -> bool {
        self.requests.is_closed()
    }

    pub(super) fn has_capacity(&self, active: usize) -> bool {
        active < MAX_STREAMS
    }

    pub(super) fn active_streams(&self) -> usize {
        self.active.load(Relaxed)
    }

    pub(super) fn reserve(self: &Arc<Self>) -> ReservedStream {
        self.active.fetch_add(1, Relaxed);
        ReservedStream(self.clone())
    }
}

async fn drive(io: impl MuxStream, mut requests: mpsc::Receiver<OpenRequest>) {
    let mut config = yamux::Config::default();
    config.set_max_num_streams(MAX_STREAMS);
    let mut connection =
        yamux::Connection::new(KeepaliveIo::new(io).compat(), config, yamux::Mode::Client);
    let mut pending: Option<OpenRequest> = None;

    // Poll the carrier even when no new stream is requested, to read ACKs,
    // drive existing streams and keep the session's PING timer running.
    while poll_fn(|cx| {
        match connection.poll_next_inbound(cx) {
            Poll::Ready(Some(Ok(stream))) => {
                drop(stream);
                cx.waker().wake_by_ref();
            }
            Poll::Ready(Some(Err(_)) | None) => return Poll::Ready(false),
            Poll::Pending => {}
        }

        let mut reply = match pending.take() {
            Some(reply) => reply,
            None => match ready!(requests.poll_recv(cx)) {
                Some(reply) => reply,
                None => return Poll::Ready(false),
            },
        };
        if reply.poll_closed(cx).is_ready() {
            return Poll::Ready(true);
        }
        match connection.poll_new_outbound(cx) {
            Poll::Pending => {
                pending = Some(reply);
                Poll::Pending
            }
            Poll::Ready(result) => {
                let keep_running = result.is_ok();
                let _ = reply.send(result.map_err(io::Error::other));
                Poll::Ready(keep_running)
            }
        }
    })
    .await
    {}
}

pub(super) struct ReservedStream(Arc<ClientSession>);

impl ReservedStream {
    pub(super) async fn open(self, deadline: Duration) -> io::Result<ClientStream> {
        let stream = timeout(deadline, async {
            let (reply, stream) = oneshot::channel();
            self.0
                .requests
                .send(reply)
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            stream.await.map_err(|_| io::ErrorKind::BrokenPipe)?
        })
        .await??;
        Ok(ClientStream {
            io: stream.compat(),
            _reservation: self,
        })
    }
}

impl Drop for ReservedStream {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Relaxed);
    }
}

pub(super) struct ClientStream {
    io: Compat<yamux::Stream>,
    _reservation: ReservedStream,
}

impl AsyncRead for ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, output)
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn keeps_more_than_512_children_open_on_one_carrier() {
        let (io, peer) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut config = yamux::Config::default();
            config.set_max_num_streams(1000);
            let mut server = yamux::Connection::new(peer.compat(), config, yamux::Mode::Server);
            let mut children = JoinSet::new();
            while let Some(Ok(stream)) = poll_fn(|cx| server.poll_next_inbound(cx)).await {
                children.spawn(async move {
                    let mut stream = stream.compat();
                    if let Ok(marker) = stream.read_u8().await {
                        let _ = stream.write_u8(marker).await;
                        let _ = stream.read_u8().await;
                    }
                });
            }
        });
        let session = ClientSession::start(io);
        let opening = session.reserve();
        assert_eq!(session.active_streams(), 1);
        drop(opening);
        assert_eq!(session.active_streams(), 0);

        let mut children = Vec::new();
        for _ in 0..513 {
            let mut stream = session
                .reserve()
                .open(Duration::from_secs(2))
                .await
                .unwrap();
            stream.write_u8(b'x').await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'x');
            children.push(stream);
        }
        assert_eq!(session.active_streams(), 513);
        drop(children);
        assert_eq!(session.active_streams(), 0);
        drop(session);
        server.await.unwrap();
    }
}
