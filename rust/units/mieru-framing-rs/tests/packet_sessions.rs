//! Real loopback datagrams with deterministic delivery faults in both directions.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mieru_framing_rs::tcp_session::{
    ConnectTarget, PacketIo, SessionRequest, SingleSessionClient, SingleSessionListener, udp,
};
use mieru_framing_rs::traffic::TrafficPattern;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy, split};
use tokio::net::UdpSocket;
use tokio::time::timeout;

struct Faults {
    socket: UdpSocket,
    sent: Arc<AtomicUsize>,
    held: Mutex<Option<Vec<u8>>>,
}

impl Faults {
    async fn new() -> Self {
        Self {
            socket: UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap(),
            sent: Arc::default(),
            held: Mutex::default(),
        }
    }
}

impl PacketIo for Faults {
    async fn send_to(&self, bytes: &[u8], peer: SocketAddr) -> io::Result<usize> {
        if bytes.len() > 1100 {
            match self.sent.fetch_add(1, Relaxed) {
                0 => *self.held.lock().unwrap() = Some(bytes.to_vec()),
                1 => {
                    let first = self.held.lock().unwrap().take().unwrap();
                    self.socket.send_to(bytes, peer).await?;
                    self.socket.send_to(bytes, peer).await?;
                    self.socket.send_to(&first, peer).await?;
                }
                2 | 5 | 14 => {} // Losses during the initial flight.
                _ => return self.socket.send_to(bytes, peer).await,
            }
            return Ok(bytes.len());
        }
        self.socket.send_to(bytes, peer).await
    }

    async fn recv_from(&self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.socket.recv_from(bytes).await
    }
}

#[tokio::test]
async fn packet_sessions_recover_loss_reordering_duplicates_and_large_no_wait_writes() {
    let server = Faults::new().await;
    let client = Faults::new().await;
    let peer = server.socket.local_addr().unwrap();
    let source = client.socket.local_addr().unwrap();
    let sent = [server.sent.clone(), client.sent.clone()];
    let listener = SingleSessionListener::from_accounts([
        ("first", b"first-password".as_slice()),
        ("second", b"second-password".as_slice()),
    ])
    .unwrap()
    .with_mandatory_hint(true)
    .with_traffic_pattern(TrafficPattern::parse("MgIIBA==").unwrap());
    let proxy = SingleSessionClient::new("second", b"second-password")
        .unwrap()
        .with_traffic_pattern(TrafficPattern::parse("MgIIAQ==").unwrap());
    let (mux, driver) = proxy.multiplexed_packets(client, peer).unwrap();
    let target = ConnectTarget::Domain {
        name: "echo.packet.fixture".into(),
        port: 2222,
    };
    let expected = target.clone();
    let backend = listener.serve_packet_sessions(server, move |actual, user, request, stream| {
        assert_eq!(actual, source);
        assert_eq!(&*user, "second");
        if let SessionRequest::Connect(value) = request {
            assert_eq!(value, expected);
        }
        async move {
            let (mut read, mut write) = split(stream);
            copy(&mut read, &mut write).await?;
            Ok(())
        }
    });
    let exercise = async move {
        let mut tcp = mux.connect_early(&target)?;
        let payload = (0..192 * 1024).map(|v| (v * 13) as u8).collect::<Vec<_>>();
        tcp.write_all(&payload).await?;
        let mut response = vec![0; payload.len()];
        tcp.read_exact(&mut response).await?;
        assert_eq!(response, payload);
        for count in sent {
            assert!(count.load(Relaxed) > 15);
        }
        let mut datagrams = mux.associate_udp_early(peer)?;
        let (mut rx, mut tx) = udp::split(&mut datagrams);
        let datagram = &payload[..60 * 1024];
        tx.send(&target, datagram).await?;
        let (reply, returned) = rx.receive().await?.unwrap();
        assert_eq!(reply, target);
        assert_eq!(returned, datagram);
        tx.shutdown().await?;
        assert!(rx.receive().await?.is_none());
        tcp.write_all(b"still active").await?;
        let mut final_reply = [0; 12];
        tcp.read_exact(&mut final_reply).await?;
        assert_eq!(&final_reply, b"still active");
        tcp.shutdown().await?;
        assert_eq!(tcp.read(&mut [0; 1]).await?, 0);
        io::Result::Ok(())
    };
    timeout(Duration::from_secs(15), async {
        tokio::select! {
            result = backend => panic!("server exited early: {result:?}"),
            result = async { tokio::try_join!(driver, exercise) } => result.unwrap(),
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stopping_a_packet_listener_releases_the_socket_while_sessions_are_alive() {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = server.local_addr().unwrap();
    let listener = SingleSessionListener::new("fixture", b"test-password").unwrap();
    let proxy = SingleSessionClient::new("fixture", b"test-password").unwrap();
    let (mux, driver) = proxy.multiplexed_packets(client, peer).unwrap();
    let (stop, ending) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        listener
            .serve_packet_sessions_until(
                server,
                async {
                    let _ = ending.await;
                },
                |_, _, _, stream| async move {
                    let _keep = stream;
                    std::future::pending().await
                },
            )
            .await
    });
    let task = tokio::spawn(driver);
    let mut stream = mux.associate_udp().await.unwrap().into_stream();
    stop.send(()).unwrap();
    timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let n = timeout(Duration::from_secs(2), stream.read(&mut [0u8; 1]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0);
    let replacement = UdpSocket::bind(peer).await.unwrap();
    assert_eq!(replacement.local_addr().unwrap(), peer);
    task.abort();
}
