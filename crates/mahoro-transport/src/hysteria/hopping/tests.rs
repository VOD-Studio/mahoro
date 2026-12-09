use std::future::poll_fn;
use std::sync::atomic::{AtomicUsize, Ordering};

use mahoro_net::datagram_queue::DatagramIo;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::{advance, timeout};

use super::*;

#[test]
fn port_ranges_preserve_order_duplicates_and_boundaries() {
    let ports: Ports = "20,24-22,20,0,65535".parse().unwrap();
    assert_eq!(
        (0..ports.count)
            .map(|index| ports.port_at(index))
            .collect::<Vec<_>>(),
        [20, 22, 23, 24, 20, 0, 65535],
    );
    let all: Ports = "65535-0".parse().unwrap();
    assert_eq!(all.count, 65536);
    assert_eq!(all.port_at(65535), 65535);
    assert_eq!(all.logical_port(0), 1);
    assert_eq!(ports.logical_port(0), 20);
    assert_eq!(ports.logical_port(99), 99);
    for invalid in [
        "", "+80", "1, 2", "8,,9", "10-", "1-2-3", "65536", "44-65536",
    ] {
        assert!(invalid.parse::<Ports>().is_err(), "{invalid}");
    }
}

struct Path {
    number: usize,
    addr: SocketAddr,
    incoming: AsyncMutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    sent: mpsc::UnboundedSender<(usize, Vec<u8>)>,
}

impl ConnectedDatagram for Path {
    fn peer(&self) -> SocketAddr {
        self.addr
    }

    fn send<'a>(&'a self, packet: &'a [u8]) -> DatagramIo<'a, ()> {
        Box::pin(async move {
            self.sent.send((self.number, packet.to_vec())).unwrap();
            Ok(())
        })
    }

    fn recv<'a>(&'a self, out: &'a mut [u8]) -> DatagramIo<'a, usize> {
        Box::pin(async move {
            let packet = self
                .incoming
                .lock()
                .await
                .recv()
                .await
                .ok_or(io::ErrorKind::BrokenPipe)?;
            out[..packet.len()].copy_from_slice(&packet);
            Ok(packet.len())
        })
    }
}

#[tokio::test(start_paused = true)]
async fn rotation_preserves_previous_path_and_skips_a_failed_bind() {
    let peer = "127.0.0.1:2000".parse().unwrap();
    let interval = Duration::from_secs(10);
    let (attempts, mut attempted) = mpsc::unbounded_channel();
    let (sent, mut observed) = mpsc::unbounded_channel();
    let next = AtomicUsize::new(0);
    let queue = open(peer, "3000".parse().unwrap(), interval, move |addr| {
        let number = next.fetch_add(1, Ordering::Relaxed);
        let sent = sent.clone();
        let attempts = attempts.clone();
        async move {
            if number == 1 {
                attempts.send(None).unwrap();
                return Err(io::ErrorKind::AddrNotAvailable.into());
            }
            let (replies, incoming) = mpsc::unbounded_channel();
            attempts.send(Some(replies)).unwrap();
            let path: Box<dyn ConnectedDatagram> = Box::new(Path {
                number,
                addr,
                incoming: AsyncMutex::new(incoming),
                sent,
            });
            assert_eq!(addr.port(), 3000);
            Ok(path)
        }
    })
    .await
    .unwrap();
    assert_eq!(queue.peer(), peer);
    let first = attempted.recv().await.unwrap().unwrap();
    queue.try_send(b"initial").unwrap();
    assert_eq!(observed.recv().await.unwrap(), (0, b"initial".to_vec()));

    advance(interval).await;
    assert!(attempted.recv().await.unwrap().is_none());
    queue.try_send(b"after failed bind").unwrap();
    assert_eq!(
        observed.recv().await.unwrap(),
        (0, b"after failed bind".to_vec())
    );

    advance(interval).await;
    let second = attempted.recv().await.unwrap().unwrap();
    queue.try_send(b"after hop").unwrap();
    assert_eq!(observed.recv().await.unwrap(), (2, b"after hop".to_vec()));
    first.send(b"late previous path".to_vec()).unwrap();
    assert_eq!(
        poll_fn(|cx| queue.poll_recv_packet(cx)).await.unwrap(),
        b"late previous path"
    );
    second.send(b"current path".to_vec()).unwrap();
    assert_eq!(
        poll_fn(|cx| queue.poll_recv_packet(cx)).await.unwrap(),
        b"current path"
    );

    advance(interval).await;
    let third = attempted.recv().await.unwrap().unwrap();
    timeout(Duration::from_secs(1), first.closed())
        .await
        .unwrap();
    assert!(!second.is_closed());
    assert!(!third.is_closed());
    drop(queue);
    timeout(Duration::from_secs(1), async {
        second.closed().await;
        third.closed().await;
    })
    .await
    .unwrap();
}
