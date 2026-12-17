use std::cell::Cell;
use std::io;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::Instant;

use mahoro_kcptun::carrier::PacketSession;
use mahoro_kcptun::packet::{PacketEnvelope, PlaintextEnvelope};
use mahoro_kcptun::udp::{KcpStream, PacketFuture, RoutedDatagrams, UdpStreamOptions};
use mahoro_kcptun::wire::Segment;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UdpSocket;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};

const CONVERSATION: u32 = 0xf172_a93c;
const TEST_TIMEOUT: Duration = Duration::from_secs(5);

async fn connected_pair() -> (UdpSocket, UdpSocket) {
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    first.connect(second.local_addr().unwrap()).await.unwrap();
    second.connect(first.local_addr().unwrap()).await.unwrap();
    (first, second)
}

fn session() -> PacketSession {
    let mut session =
        PacketSession::new(CONVERSATION, 1280, 4, 4, PlaintextEnvelope::Null, None).unwrap();
    session.set_ack_no_delay(true);
    session
}

#[tokio::test]
async fn connected_stream_retransmits_and_keeps_reads_open_after_write_shutdown() {
    timeout(TEST_TIMEOUT, async {
        let (socket, peer) = connected_pair().await;
        let mut stream = KcpStream::start(socket, session(), UdpStreamOptions::default()).unwrap();
        let (done, mut shutdown) = oneshot::channel();
        let exchange = tokio::spawn(async move {
            stream.write_all(b"request").await.unwrap();
            stream.shutdown().await.unwrap();
            done.send(()).unwrap();
            let mut response = [0; 8];
            stream.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"response");
        });

        let mut packet = [0; 1500];
        let first = peer.recv(&mut packet).await.unwrap();
        let original = Segment::decode(&mut &packet[..first]).unwrap();
        assert_eq!(original.payload, b"request");
        let sequence = original.sequence;
        let timestamp = original.timestamp;
        let second = peer.recv(&mut packet).await.unwrap();
        let retried = Segment::decode(&mut &packet[..second]).unwrap();
        assert_eq!(retried.sequence, sequence);
        assert_eq!(retried.payload, b"request");
        assert!(retried.timestamp.wrapping_sub(timestamp) >= 200);
        assert_eq!(
            shutdown.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );

        let mut peer_session = session();
        for ack in peer_session.input(0, &packet[..second]).unwrap() {
            peer.send(&ack).await.unwrap();
        }
        shutdown.await.unwrap();
        assert_eq!(peer_session.write(b"response"), 8);
        for response in peer_session.flush(1).unwrap() {
            peer.send(&response).await.unwrap();
        }
        exchange.await.unwrap();
    })
    .await
    .expect("connected KCP retransmission or write shutdown stalled");
}

#[tokio::test]
async fn flush_sends_buffered_bytes_before_the_stream_can_drop() {
    timeout(TEST_TIMEOUT, async {
        let (socket, peer) = connected_pair().await;
        let mut stream = KcpStream::start(socket, session(), UdpStreamOptions::default()).unwrap();
        stream.write_all(b"flush before drop").await.unwrap();
        stream.flush().await.unwrap();
        drop(stream);

        let mut packet = [0; 1500];
        let size = peer.recv(&mut packet).await.unwrap();
        let sent = Segment::decode(&mut &packet[..size]).unwrap();
        assert_eq!(sent.payload, b"flush before drop");
    })
    .await
    .expect("flush returned without sending the pending KCP data");
}

#[tokio::test]
async fn a_full_application_read_buffer_leaves_reverse_traffic_running() {
    timeout(TEST_TIMEOUT, async {
        let (first, second) = connected_pair().await;
        let mut first = KcpStream::start(first, session(), UdpStreamOptions::default()).unwrap();
        let second = KcpStream::start(second, session(), UdpStreamOptions::default()).unwrap();
        let (mut second_read, mut second_write) = tokio::io::split(second);
        let payload: Vec<_> = (0..196_627)
            .map(|index| (index * 73 + index / 16) as u8)
            .collect();
        let written = payload.clone();
        let (done, mut write_done) = oneshot::channel();
        let sender = tokio::spawn(async move {
            second_write.write_all(&written).await.unwrap();
            done.send(()).unwrap();
            second_write.shutdown().await.unwrap();
        });

        sleep(Duration::from_millis(100)).await;
        assert_eq!(
            write_done.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );
        first.write_all(b"reverse").await.unwrap();
        let mut reverse = [0; 7];
        second_read.read_exact(&mut reverse).await.unwrap();
        assert_eq!(&reverse, b"reverse");

        let mut received = vec![0; payload.len()];
        first.read_exact(&mut received).await.unwrap();
        assert_eq!(received, payload);
        write_done.await.unwrap();
        sender.await.unwrap();
    })
    .await
    .expect("connected KCP app backpressure prevented progress");
}

#[tokio::test]
async fn idle_error_reaches_both_directions_and_releases_the_socket() {
    timeout(TEST_TIMEOUT, async {
        let (socket, _silent_peer) = connected_pair().await;
        let local_address = socket.local_addr().unwrap();
        let options = UdpStreamOptions {
            update_interval: Duration::from_millis(5),
            receive_idle_timeout: Some(Duration::from_millis(40)),
            ..UdpStreamOptions::default()
        };
        let mut stream = KcpStream::start(socket, session(), options).unwrap();
        stream.write_all(&[42; 12 * 1024]).await.unwrap();
        assert_eq!(
            stream.flush().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            stream.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            stream.write(b"late").await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            stream.shutdown().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        UdpSocket::bind(local_address).await.unwrap();
    })
    .await
    .expect("connected KCP idle deadline did not end the driver");
}

#[tokio::test]
async fn dropping_a_connected_stream_releases_the_socket() {
    let (socket, _peer) = connected_pair().await;
    let local_address = socket.local_addr().unwrap();
    let stream = KcpStream::start(socket, session(), UdpStreamOptions::default()).unwrap();
    drop(stream);
    timeout(TEST_TIMEOUT, async {
        loop {
            match UdpSocket::bind(local_address).await {
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                    sleep(Duration::from_millis(1)).await;
                }
                Err(error) => panic!("rebind local socket: {error}"),
            }
        }
    })
    .await
    .expect("dropping KCP stream left its UDP socket bound");
}

struct ObservedSocket {
    socket: UdpSocket,
    sent: Arc<Mutex<Vec<(Instant, usize)>>>,
}

impl RoutedDatagrams for ObservedSocket {
    fn send<'a>(&'a self, packet: &'a [u8]) -> PacketFuture<'a> {
        Box::pin(async move {
            let sent = self.socket.send(packet).await?;
            self.sent.lock().unwrap().push((Instant::now(), sent));
            Ok(sent)
        })
    }

    fn recv<'a>(&'a self, buffer: &'a mut [u8]) -> PacketFuture<'a> {
        Box::pin(self.socket.recv(buffer))
    }
}

const PACED_BYTES: usize = 147_456;
const RATE: u32 = 192_000;
const PACING_TEST_TIMEOUT: Duration = Duration::from_secs(8);

async fn paced_exchange(rust_rate: u32, go_rate: u32) -> Duration {
    let executable = std::env::var_os("KCPTUN_GO_PACING_PEER").expect("set KCPTUN_GO_PACING_PEER");
    let mut peer = Command::new(executable)
        .args([(PACED_BYTES + 1).to_string(), go_rate.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start pinned Go pacing peer");
    let mut lines = BufReader::new(peer.stdout.take().unwrap()).lines();
    timeout(PACING_TEST_TIMEOUT, async {
        let target: std::net::SocketAddr =
            lines.next_line().await.unwrap().unwrap().parse().unwrap();
        assert!(target.ip().is_loopback());
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(target).await.unwrap();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let endpoint = ObservedSocket {
            socket,
            sent: sent.clone(),
        };
        let envelope = PacketEnvelope::from_crypt("aes", b"local-kcp-rate-fixture").unwrap();
        let mut session =
            PacketSession::new(CONVERSATION, 1350, 32, 128, envelope, Some((10, 3))).unwrap();
        session.set_ack_no_delay(true);
        session.tune_retransmission(false, 30, 2);
        let options = UdpStreamOptions {
            send_rate_bytes_per_second: rust_rate,
            ..UdpStreamOptions::default()
        };
        let mut stream = KcpStream::start_routed(endpoint, session, options).unwrap();
        stream.write_u8(0x70).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 0x70);

        let payload: Vec<_> = (0..PACED_BYTES)
            .map(|index| (index * 73 + index / 16) as u8)
            .collect();
        let (mut read, mut write) = tokio::io::split(stream);
        let start = Instant::now();
        let flushed = Cell::new(false);
        let mut received = vec![0; payload.len()];
        tokio::try_join!(
            async {
                write.write_all(&payload).await?;
                write.flush().await?;
                flushed.set(true);
                Ok::<(), io::Error>(())
            },
            async {
                read.read_exact(&mut received[..32768]).await?;
                if rust_rate != 0 {
                    assert!(
                        !flushed.get(),
                        "reverse reads should progress during a paced flush"
                    );
                }
                read.read_exact(&mut received[32768..]).await?;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(received, payload);
        let elapsed = start.elapsed();

        if rust_rate != 0 {
            let sent = sent.lock().unwrap();
            let first = sent.first().unwrap().0;
            let mut bytes = 0;
            for &(when, size) in sent.iter() {
                bytes += size;
                let clock_slack = Duration::from_millis(2);
                let allowance = 96_000
                    + (when.duration_since(first) + clock_slack).as_nanos() * u128::from(rust_rate)
                        / 1_000_000_000;
                assert!(
                    bytes as u128 <= allowance,
                    "sent {bytes} with {allowance} credit"
                );
            }
            assert!(
                bytes > PACED_BYTES + 20_000,
                "capture includes FEC and envelope bytes"
            );
            eprintln!("native socket sent {bytes} UDP payload bytes");
        }
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "echoed");
        drop(peer.stdin.take());
        assert!(peer.wait().await.unwrap().success());
        elapsed
    })
    .await
    .expect("local KCP pacing differential stalled")
}

#[tokio::test]
#[ignore = "requires the pinned Go pacing peer; see README.md"]
async fn pinned_go_and_native_pacing_bound_an_encrypted_duplex_transfer() {
    let unlimited = paced_exchange(0, 0).await;
    let go = paced_exchange(0, RATE).await;
    let rust = paced_exchange(RATE, 0).await;
    let minimum = Duration::from_secs_f64((PACED_BYTES - 96_000) as f64 / f64::from(RATE));
    let slack = Duration::from_millis(20);
    assert!(go + slack >= minimum, "Go pacing finished after {go:?}");
    assert!(
        rust + slack >= minimum,
        "Rust pacing finished after {rust:?}"
    );
    eprintln!(
        "local encrypted echo with {RATE} bytes/s: Go {go:?}, Rust {rust:?}, disabled {unlimited:?}"
    );
}
