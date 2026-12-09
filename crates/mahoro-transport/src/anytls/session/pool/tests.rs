use std::future::pending;
use std::net::Ipv4Addr;
use std::task::Poll;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::sync::mpsc;
use tokio::time::advance;

use super::*;
use crate::anytls::serve;

struct Fixture {
    dialed: u8,
    closed: mpsc::UnboundedReceiver<u8>,
    finished: mpsc::UnboundedSender<u8>,
}

impl Fixture {
    fn new() -> Self {
        let (finished, closed) = mpsc::unbounded_channel();
        Self {
            dialed: 0,
            closed,
            finished,
        }
    }

    async fn dial(&mut self) -> io::Result<(DuplexStream, Option<IpAddr>)> {
        self.dialed += 1;
        let id = self.dialed;
        let finished = self.finished.clone();
        let (client, server) = duplex(4096);
        let padding = Arc::new(PaddingScheme::parse(DEFAULT_PADDING_SCHEME).unwrap());
        tokio::spawn(async move {
            serve(
                server,
                padding,
                |_| Some(()),
                move |(), mut stream| async move {
                    let destination = SocksAddr::read_async(&mut stream).await.unwrap();
                    let _ = stream.report_open(Ok(())).await;
                    if stream.write_u8(id).await.is_ok() && stream.flush().await.is_ok() {
                        if destination == address("hold.test") {
                            let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
                        } else {
                            let _ = stream.shutdown().await;
                        }
                    }
                },
            )
            .await
            .unwrap();
            let _ = finished.send(id);
        });
        Ok((client, Some(peer(id))))
    }

    async fn stream(&mut self, pool: &SessionPool, name: &str, want: u8) -> Stream {
        let (mut stream, ip) = pool.connect(&address(name), self.dial()).await.unwrap();
        assert_eq!(ip, Some(peer(want)));
        assert_eq!(stream.read_u8().await.unwrap(), want);
        stream
    }
}

fn address(name: &str) -> SocksAddr {
    SocksAddr::Domain(name.to_owned(), 443)
}

fn peer(id: u8) -> IpAddr {
    Ipv4Addr::new(127, 0, 0, id).into()
}

fn pool(options: PoolOptions) -> SessionPool {
    SessionPool::new(
        b"fixture-password".to_vec(),
        "mahoro-pool-test".to_owned(),
        options,
    )
    .unwrap()
}

#[tokio::test]
async fn newest_carrier_wins_and_remote_fin_returns_the_lease() {
    let mut fixture = Fixture::new();
    let pool = pool(PoolOptions::default());
    assert_eq!(pool.0.options.idle_timeout, Duration::from_secs(30));
    assert_eq!(pool.0.options.idle_check_interval, Duration::from_secs(30));
    let first = fixture.stream(&pool, "hold.test", 1).await;
    let mut second = fixture.stream(&pool, "finish.test", 2).await;
    assert_eq!(second.read(&mut [0]).await.unwrap(), 0);
    drop(first);

    // Carrier two was created later, although carrier one returned to the pool last.
    // Its old stream still exists, with an independently readable EOF.
    let third = fixture.stream(&pool, "hold.test", 2).await;
    let fourth = fixture.stream(&pool, "hold.test", 1).await;
    assert_eq!(fixture.dialed, 2);
    assert_eq!(second.read(&mut [0]).await.unwrap(), 0);
    pool.close();
    drop((third, fourth));
}

#[tokio::test(start_paused = true)]
async fn scheduled_cleanup_keeps_newest_at_the_idle_minimum() {
    let mut fixture = Fixture::new();
    let pool = pool(PoolOptions {
        idle_check_interval: Duration::from_secs(6),
        idle_timeout: Duration::from_secs(6),
        min_idle_sessions: 1,
        disable_reuse: false,
    });
    let first = fixture.stream(&pool, "hold.test", 1).await;
    let second = fixture.stream(&pool, "hold.test", 2).await;
    let third = fixture.stream(&pool, "hold.test", 3).await;
    drop((third, second, first));

    advance(Duration::from_secs(6)).await;
    tokio::task::yield_now().await;
    assert_eq!(pool.0.state.lock().unwrap().idle.len(), 3);
    advance(Duration::from_secs(6)).await;
    let mut closed = [
        fixture.closed.recv().await.unwrap(),
        fixture.closed.recv().await.unwrap(),
    ];
    closed.sort_unstable();
    assert_eq!(closed, [1, 2]);
    let mut reused = fixture.stream(&pool, "hold.test", 3).await;
    assert_eq!(fixture.dialed, 3);
    pool.close();
    assert_eq!(reused.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(fixture.closed.recv().await, Some(3));
}

#[tokio::test]
async fn disabled_reuse_closes_after_stream_finish() {
    let mut fixture = Fixture::new();
    let pool = pool(PoolOptions {
        disable_reuse: true,
        ..PoolOptions::default()
    });
    let mut first = fixture.stream(&pool, "hold.test", 1).await;
    first.shutdown().await.unwrap();
    assert_eq!(fixture.closed.recv().await, Some(1));
    let mut second = fixture.stream(&pool, "finish.test", 2).await;
    assert_eq!(second.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(fixture.closed.recv().await, Some(2));
}

#[tokio::test]
async fn close_cancels_pending_dials_and_refuses_new_streams() {
    let pool = pool(PoolOptions::default());
    let destination = address("hold.test");
    let mut dial = std::pin::pin!(pool.connect(
        &destination,
        pending::<io::Result<(DuplexStream, Option<IpAddr>)>>()
    ));
    std::future::poll_fn(|cx| {
        use std::future::Future as _;
        assert!(dial.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    pool.close();
    assert_eq!(dial.await.err().unwrap().kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(
        pool.connect(
            &destination,
            pending::<io::Result<(DuplexStream, Option<IpAddr>)>>()
        )
        .await
        .err()
        .unwrap()
        .kind(),
        io::ErrorKind::BrokenPipe
    );
}
