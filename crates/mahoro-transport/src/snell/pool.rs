use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::{SnellClient, SnellVersion, connect_request};
use crate::shadowsocks::ZeroChunk;

const MAX_IDLE: usize = 10;
const MAX_IDLE_AGE: Duration = Duration::from_secs(15);

struct Idle<IO> {
    client: SnellClient<IO>,
    peer: Option<IpAddr>,
    returned_at: Instant,
}

/// A Snell connection pool leases a carrier to one request at a time.
pub struct SnellPool<IO> {
    version: SnellVersion,
    idle: Mutex<VecDeque<Idle<IO>>>,
}

impl<IO> SnellPool<IO> {
    pub fn new(version: SnellVersion) -> Self {
        Self {
            version,
            idle: Mutex::new(VecDeque::new()),
        }
    }

    fn take(&self, now: Instant) -> Option<Idle<IO>> {
        loop {
            let entry = self
                .idle
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front()?;
            if now.saturating_duration_since(entry.returned_at).as_millis()
                <= MAX_IDLE_AGE.as_millis()
            {
                return Some(entry);
            }
        }
    }

    fn put(&self, client: SnellClient<IO>, peer: Option<IpAddr>) {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        if idle.len() < MAX_IDLE {
            idle.push_back(Idle {
                client,
                peer,
                returned_at: Instant::now(),
            });
        }
    }
}

impl<IO: AsyncWrite + Unpin + Send + 'static> SnellPool<IO> {
    pub async fn connect(
        self: &Arc<Self>,
        psk: &[u8],
        client_id: &[u8],
        host: &str,
        port: u16,
        open: impl Future<Output = io::Result<(IO, Option<IpAddr>)>>,
    ) -> io::Result<(SnellLease<IO>, Option<IpAddr>)> {
        let request = connect_request(self.version, true, client_id, host, port)?;
        let (client, peer) = match self.take(Instant::now()) {
            Some(Idle {
                mut client, peer, ..
            }) => {
                client.stream.write_all(&request).await?;
                client.stream.flush().await?;
                client.reply = Some(Vec::with_capacity(3));
                (client, peer)
            }
            None => {
                let (io, peer) = open.await?;
                let client = SnellClient::start(io, self.version, psk.to_vec(), &request).await?;
                (client, peer)
            }
        };
        let lease = SnellLease {
            client: Some(client),
            pool: Arc::clone(self),
            peer,
            read_state: ReadState::Open,
            write_state: WriteState::Open,
        };
        Ok((lease, peer))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadState {
    Open,
    Finished,
    Closed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteState {
    Open,
    Ending,
    Finished,
    Failed,
}

/// A logical request on a pooled transport. The carrier is recycled after both end records.
pub struct SnellLease<IO: AsyncWrite + Unpin + Send + 'static> {
    client: Option<SnellClient<IO>>,
    pool: Arc<SnellPool<IO>>,
    peer: Option<IpAddr>,
    read_state: ReadState,
    write_state: WriteState,
}

impl<IO: AsyncWrite + Unpin + Send + 'static> SnellLease<IO> {
    fn client(&mut self) -> &mut SnellClient<IO> {
        self.client
            .as_mut()
            .expect("the lease owns its client until drop")
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncRead for SnellLease<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read_state != ReadState::Open || output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = output.filled().len();
        let result = ready!(Pin::new(this.client()).poll_read(cx, output));
        match result {
            Err(error) if error.get_ref().is_some_and(|cause| cause.is::<ZeroChunk>()) => {
                this.read_state = ReadState::Finished;
                Poll::Ready(Ok(()))
            }
            result => {
                if result.is_err() || output.filled().len() == before {
                    this.read_state = ReadState::Closed;
                }
                Poll::Ready(result)
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin + Send + 'static> AsyncWrite for SnellLease<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_state != WriteState::Open {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let result = ready!(Pin::new(this.client()).poll_write(cx, data));
        if result.is_err() {
            this.write_state = WriteState::Failed;
        }
        Poll::Ready(result)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = ready!(Pin::new(this.client()).poll_flush(cx));
        if result.is_err() {
            this.write_state = WriteState::Failed;
        }
        Poll::Ready(result)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.write_state {
            WriteState::Open => {
                if let Err(error) = this.client().stream.queue_zero_chunk() {
                    this.write_state = WriteState::Failed;
                    return Poll::Ready(Err(error));
                }
                this.write_state = WriteState::Ending;
            }
            WriteState::Ending => {}
            WriteState::Finished => return Poll::Ready(Ok(())),
            WriteState::Failed => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
        let result = ready!(Pin::new(this.client()).poll_flush(cx));
        this.write_state = if result.is_ok() {
            WriteState::Finished
        } else {
            WriteState::Failed
        };
        Poll::Ready(result)
    }
}

impl<IO: AsyncWrite + Unpin + Send + 'static> Drop for SnellLease<IO> {
    fn drop(&mut self) {
        let Some(mut client) = self.client.take() else {
            return;
        };
        match self.write_state {
            WriteState::Open => {
                if client.stream.queue_zero_chunk().is_err() {
                    return;
                }
            }
            WriteState::Ending => {}
            WriteState::Finished => {
                if self.read_state == ReadState::Finished {
                    self.pool.put(client, self.peer);
                }
                return;
            }
            WriteState::Failed => return,
        }
        let mut cx = Context::from_waker(Waker::noop());
        let flushed = Pin::new(&mut client.stream).poll_flush(&mut cx);
        if self.read_state != ReadState::Finished {
            return;
        }
        match flushed {
            Poll::Ready(Ok(())) => self.pool.put(client, self.peer),
            Poll::Pending => {
                if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                    let pool = Arc::clone(&self.pool);
                    let peer = self.peer;
                    runtime.spawn(async move {
                        if matches!(
                            tokio::time::timeout(MAX_IDLE_AGE, client.stream.flush()).await,
                            Ok(Ok(()))
                        ) {
                            pool.put(client, peer);
                        }
                    });
                }
            }
            Poll::Ready(Err(_)) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future;
    use std::net::Ipv4Addr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::super::Records;
    use super::*;
    use crate::shadowsocks::{SsCipherKind, SsStream};

    #[test]
    fn idle_connections_are_fifo_and_evicted_when_full_or_expired() {
        let pool = SnellPool::new(SnellVersion::V2);
        let make_client = || {
            let (io, _) = duplex(64);
            let stream = Records::new(io, SnellVersion::V2, b"test".to_vec());
            SnellClient {
                stream,
                reply: None,
            }
        };
        for index in 0..=MAX_IDLE {
            let peer = Ipv4Addr::new(127, 0, 0, index as u8 + 1);
            pool.put(make_client(), Some(peer.into()));
        }
        for index in 0..MAX_IDLE {
            let entry = pool.take(Instant::now()).unwrap();
            assert_eq!(
                entry.peer,
                Some(Ipv4Addr::new(127, 0, 0, index as u8 + 1).into())
            );
        }
        assert!(pool.take(Instant::now()).is_none());
        pool.put(make_client(), None);
        assert!(
            pool.take(Instant::now() + Duration::from_secs(16))
                .is_none()
        );
        assert!(pool.take(Instant::now()).is_none());
    }

    #[tokio::test]
    async fn local_end_is_sent_once_and_raw_eof_does_not_pool_the_carrier() {
        let pool = Arc::new(SnellPool::new(SnellVersion::V2));
        let (io, server) = duplex(11);
        let local = async {
            let (mut client, _) = pool
                .connect(
                    b"test",
                    &[],
                    "localhost",
                    443,
                    future::ready(Ok((io, None))),
                )
                .await
                .unwrap();
            client.shutdown().await.unwrap();
            client.shutdown().await.unwrap();
            assert!(pool.take(Instant::now()).is_none());
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(&reply, b"reply");
            drop(client);
            assert!(pool.take(Instant::now()).is_none());
        };
        let remote = async {
            let mut server = SsStream::snell(server, SsCipherKind::Aes128Gcm, b"test".to_vec());
            let mut request = [0; 15];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"\x01\x05\x00\x09localhost\x01\xbb");
            let end = server.read_u8().await.unwrap_err();
            assert!(end.get_ref().is_some_and(|cause| cause.is::<ZeroChunk>()));
            server.write_all(b"\0reply").await.unwrap();
            server.shutdown().await.unwrap();
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
        };
        tokio::join!(local, remote);
    }

    #[tokio::test]
    async fn drop_after_peer_end_finishes_a_short_write_before_reusing_the_carrier() {
        let pool = Arc::new(SnellPool::new(SnellVersion::V2));
        let (io, server) = duplex(11);
        let local = async {
            let (mut first, _) = pool
                .connect(
                    b"test",
                    &[],
                    "localhost",
                    443,
                    future::ready(Ok((io, None))),
                )
                .await
                .unwrap();
            let mut reply = Vec::new();
            first.read_to_end(&mut reply).await.unwrap();
            assert_eq!(&reply, b"first");
            drop(first);
            tokio::time::timeout(Duration::from_secs(1), async {
                while pool.idle.lock().unwrap().is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let (mut second, _) = pool
                .connect(
                    b"test",
                    &[],
                    "localhost",
                    80,
                    future::ready(Err(io::Error::other("expected reuse"))),
                )
                .await
                .unwrap();
            second.shutdown().await.unwrap();
            reply.clear();
            second.read_to_end(&mut reply).await.unwrap();
            assert_eq!(&reply, b"second");
        };
        let remote = async {
            let mut server = SsStream::snell(server, SsCipherKind::Aes128Gcm, b"test".to_vec());
            let mut request = [0; 15];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"\x01\x05\x00\x09localhost\x01\xbb");
            server.write_all(b"\0first").await.unwrap();
            server.queue_zero_chunk().unwrap();
            server.flush().await.unwrap();
            let end = server.read_u8().await.unwrap_err();
            assert!(end.get_ref().is_some_and(|cause| cause.is::<ZeroChunk>()));
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"\x01\x05\x00\x09localhost\x00\x50");
            let end = server.read_u8().await.unwrap_err();
            assert!(end.get_ref().is_some_and(|cause| cause.is::<ZeroChunk>()));
            server.write_all(b"\0second").await.unwrap();
            server.queue_zero_chunk().unwrap();
            server.flush().await.unwrap();
        };
        tokio::join!(local, remote);
    }
}
