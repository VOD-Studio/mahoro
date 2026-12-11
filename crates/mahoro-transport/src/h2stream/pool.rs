//! Pool for HTTP/2 transports that open one request per proxied stream.

use std::future::{Future, ready as complete};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use h2::client::{ResponseFuture, SendRequest};
use h2::{Ping, PingPong, SendStream};
use http::Request;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep_until, timeout};

use crate::stream_limits::StreamLimits;

#[derive(Debug)]
pub(crate) struct H2Pool {
    limits: StreamLimits,
    ping_interval: Duration,
    builder: h2::client::Builder,
    respect_peer_capacity: bool,
    connections: Mutex<Vec<Arc<Connection>>>,
}

#[derive(Debug)]
struct Connection {
    client: SendRequest<Bytes>,
    active: AtomicUsize,
    closed: Arc<AtomicBool>,
    peer: Option<IpAddr>,
    driver: AbortHandle,
}

pub(crate) struct Lease(Arc<Connection>);

impl Lease {
    pub(crate) fn peer(&self) -> Option<IpAddr> {
        self.0.peer
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Relaxed);
    }
}

pub(crate) struct PendingStream {
    pub(crate) lease: Lease,
    pub(crate) response: ResponseFuture,
    pub(crate) send: SendStream<Bytes>,
}

impl H2Pool {
    pub(crate) fn new(
        limits: StreamLimits,
        ping_interval: Duration,
        builder: h2::client::Builder,
        respect_peer_capacity: bool,
    ) -> Self {
        Self {
            limits,
            ping_interval,
            builder,
            respect_peer_capacity,
            connections: Mutex::new(Vec::new()),
        }
    }

    /// Retires the HTTP/2 carriers, even when active requests still hold leases.
    pub(crate) fn close(&mut self) {
        for connection in self.connections.get_mut().drain(..) {
            connection.driver.abort();
        }
    }

    pub(crate) async fn open<IO, Dial, Connect>(
        &self,
        request: Request<()>,
        dial: Dial,
        prefer_first: bool,
    ) -> io::Result<PendingStream>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        Dial: Fn() -> Connect,
        Connect: Future<Output = io::Result<(IO, Option<IpAddr>)>>,
    {
        let dial = || async {
            let (io, peer) = dial().await?;
            Ok((io, peer, None))
        };
        let setup = |_, ()| complete(Ok(()));
        let lease = self.reserve(&dial, &setup, prefer_first).await?;
        match lease.open(request.clone()).await {
            Ok(stream) => Ok(stream),
            Err(_) => {
                self.reserve(&dial, &setup, prefer_first)
                    .await?
                    .open(request)
                    .await
            }
        }
    }

    /// Initializes newly dialed connections before making them visible to other callers.
    pub(crate) async fn open_with_setup<IO, State, Connect, Initialized>(
        &self,
        request: Request<()>,
        dial: impl Fn() -> Connect,
        setup: impl Fn(Lease, State) -> Initialized,
    ) -> io::Result<PendingStream>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        Connect: Future<Output = io::Result<(IO, Option<IpAddr>, Option<State>)>>,
        Initialized: Future<Output = io::Result<()>>,
    {
        self.reserve(&dial, &setup, false)
            .await?
            .open(request)
            .await
    }

    async fn reserve<IO, State, Connect, Initialized>(
        &self,
        dial: &impl Fn() -> Connect,
        setup: &impl Fn(Lease, State) -> Initialized,
        prefer_first: bool,
    ) -> io::Result<Lease>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        Connect: Future<Output = io::Result<(IO, Option<IpAddr>, Option<State>)>>,
        Initialized: Future<Output = io::Result<()>>,
    {
        let mut connections = self.connections.lock().await;
        connections.retain(|connection| !connection.closed.load(Relaxed));
        let mut available = connections.iter().filter_map(|connection| {
            let active = connection.active.load(Relaxed);
            (!self.respect_peer_capacity || active < connection.client.current_max_send_streams())
                .then_some((active, connection))
        });
        let existing = if prefer_first {
            // Go's HTTP client reuses the first physical connection with capacity.
            available.next()
        } else {
            available.min_by_key(|(active, _)| *active)
        };
        let reuse = existing.filter(|&(active, _)| self.limits.reuse(active, connections.len()));
        let connection = if let Some((_, connection)) = reuse {
            Arc::clone(connection)
        } else {
            let (io, peer, state) = dial().await?;
            let connection =
                Arc::new(Connection::new(io, peer, self.ping_interval, &self.builder).await?);
            if let Some(state) = state {
                setup(connection.reserve(), state).await?;
            }
            connections.push(Arc::clone(&connection));
            connection
        };
        Ok(connection.reserve())
    }
}

impl Lease {
    pub(crate) async fn open(self, request: Request<()>) -> io::Result<PendingStream> {
        let result = match self.0.client.clone().ready().await {
            Ok(mut client) => client.send_request(request, false),
            Err(error) => Err(error),
        };
        let (response, send) = result
            .inspect_err(|_| self.0.closed.store(true, Relaxed))
            .map_err(io::Error::other)?;
        Ok(PendingStream {
            lease: self,
            response,
            send,
        })
    }
}

impl Connection {
    fn reserve(self: &Arc<Self>) -> Lease {
        self.active.fetch_add(1, Relaxed);
        Lease(self.clone())
    }

    async fn new(
        io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        peer: Option<IpAddr>,
        ping_interval: Duration,
        builder: &h2::client::Builder,
    ) -> io::Result<Self> {
        let activity =
            (!ping_interval.is_zero()).then(|| Arc::new(std::sync::Mutex::new(Instant::now())));
        let (client, mut connection) = builder
            .handshake(TrackReads {
                io,
                activity: activity.clone(),
            })
            .await
            .map_err(io::Error::other)?;
        let closed = Arc::new(AtomicBool::new(false));
        let is_closed = Arc::clone(&closed);
        let driver = tokio::spawn(async move {
            if let Some((ping, activity)) = connection.ping_pong().zip(activity) {
                tokio::select! {
                    _ = connection => {}
                    () = keepalive(ping, &activity, ping_interval) => {}
                }
            } else {
                let _ = connection.await;
            }
            is_closed.store(true, Relaxed);
        });
        Ok(Self {
            client,
            active: AtomicUsize::new(0),
            closed,
            peer,
            driver: driver.abort_handle(),
        })
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

struct TrackReads<IO> {
    io: IO,
    activity: Option<Arc<std::sync::Mutex<Instant>>>,
}

impl<IO: AsyncRead + Unpin> AsyncRead for TrackReads<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = output.filled().len();
        ready!(Pin::new(&mut self.io).poll_read(cx, output))?;
        if output.filled().len() != start
            && let Some(activity) = &self.activity
        {
            *activity.lock().unwrap() = Instant::now();
        }
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for TrackReads<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

async fn keepalive(ping: PingPong, activity: &std::sync::Mutex<Instant>, interval: Duration) {
    let mut ping = ping;
    loop {
        let last = *activity.lock().unwrap();
        sleep_until(last + interval).await;
        if activity.lock().unwrap().elapsed() < interval {
            continue;
        }
        let pong = timeout(Duration::from_secs(15), ping.ping(Ping::opaque())).await;
        if !matches!(pong, Ok(Ok(_))) {
            return;
        }
    }
}
