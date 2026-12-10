use std::sync::atomic::AtomicUsize;

use quinn_jls::ConnectionError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::tuic::go_peer::{GoPeer, echo, pattern, wait_for};
use crate::tuic::pool::Pool;
use crate::tuic::v4::{AUTHENTICATION_FAILED, token};

const MAX_PACKET: i64 = 1400 - super::super::PACKET_OVERHEAD as i64;

fn options(udp_relay_mode: UdpRelayMode, secret: &str, fast_open: bool) -> ClientOptions {
    ClientOptions {
        token: token(secret),
        udp_relay_mode,
        request_timeout: Some(Duration::from_secs(8)),
        max_udp_relay_packet_size: MAX_PACKET,
        fast_open,
        max_open_streams: 90,
    }
}

fn failure<T>(result: io::Result<T>) -> io::Error {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(error) => error,
    }
}

fn closed_by_server(error: &io::Error) -> bool {
    let closed = |error: &ConnectionError| {
        matches!(
            error,
            ConnectionError::ApplicationClosed(close)
                if close.error_code == VarInt::from_u32(AUTHENTICATION_FAILED)
        )
    };
    error.get_ref().is_some_and(|cause| {
        cause.downcast_ref::<ConnectionError>().is_some_and(closed)
            || matches!(
                cause.downcast_ref::<ReadError>(),
                Some(ReadError::ConnectionLost(error)) if closed(error)
            )
    })
}

#[tokio::test]
#[ignore = "needs MAHORO_TUIC_PEER built from rust/app-cases/fixtures/tuic-peer.go"]
async fn rust_client_relays_through_the_pinned_server() {
    for (bind, relay, fast_open) in [
        ("127.0.0.1:0", UdpRelayMode::Native, false),
        ("[::1]:0", UdpRelayMode::Quic, true),
    ] {
        let peer = GoPeer::start(bind);
        let dials = AtomicUsize::new(0);
        let dial = || peer.dial(&dials);
        let pool: Pool<Client> = Pool::new(options(relay, "fixture-token", fast_open));

        let targets = [
            Address::from_target("echo.example", None, 80),
            Address::from_target("", Some("192.0.2.1".parse().unwrap()), 443),
            Address::from_target("", Some("2001:db8::1".parse().unwrap()), 8443),
        ];
        let mut streams = Vec::new();
        for target in &targets {
            streams.push(pool.open_tcp(target, &dial).await.unwrap());
        }
        for (seed, stream) in streams.iter_mut().enumerate() {
            echo(stream, &pattern(128 * 1024, seed as u8)).await;
        }
        streams[0].shutdown().await.unwrap();
        let mut buffer = [0; 1];
        let error = streams[0].read(&mut buffer).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "stream 0 canceled by local with error code 0"
        );
        drop(streams);
        assert_eq!(
            wait_for(&peer, "tcp ", 3).await,
            [
                "tcp 192.0.2.1:443",
                "tcp [2001:db8::1]:8443",
                "tcp echo.example:80"
            ]
        );
        assert_eq!(wait_for(&peer, "tcp-eof ", 3).await.len(), 3);

        // v4 does not fragment: native packets fit one datagram, QUIC ones any stream.
        let large = if relay == UdpRelayMode::Quic {
            3000
        } else {
            1000
        };
        let association = pool.associate(&dial).await.unwrap();
        let packets = [
            ("192.0.2.1:53".parse::<SocketAddr>().unwrap(), pattern(5, 1)),
            ("[2001:db8::1]:5353".parse().unwrap(), pattern(large, 2)),
            ("[::ffff:198.51.100.7]:7".parse().unwrap(), pattern(0, 3)),
        ];
        for (target, payload) in &packets {
            assert_eq!(
                association.send_to(payload, *target).await.unwrap(),
                payload.len()
            );
            let (reply, source) = association.recv_from().await.unwrap();
            assert!(reply == *payload, "{relay:?} {target}");
            assert_eq!(source, Address::from_socket_addr(*target));
        }
        let mut expected = vec![
            "udp 192.0.2.1:53 5".to_owned(),
            format!("udp [2001:db8::1]:5353 {large}"),
            "udp 198.51.100.7:7 0".to_owned(),
        ];
        expected.sort();
        assert_eq!(wait_for(&peer, "udp ", 3).await, expected);
        let oversized = association
            .send_to(&pattern(MAX_PACKET as usize + 1, 4), packets[0].0)
            .await;
        match relay {
            UdpRelayMode::Native => assert_eq!(
                failure(oversized).to_string(),
                "DATAGRAM frame too large (maximum: 1373 bytes)"
            ),
            UdpRelayMode::Quic => assert!(oversized.is_ok()),
        }
        association.close().await;
        assert!(association.send_to(b"late", packets[0].0).await.is_err());
        assert_eq!(dials.load(Ordering::SeqCst), 2);
        assert_eq!(peer.events("client ").len(), 2);
    }
}

#[tokio::test]
#[ignore = "needs MAHORO_TUIC_PEER built from rust/app-cases/fixtures/tuic-peer.go"]
async fn a_rejected_token_fails_the_response_and_then_the_next_open() {
    let peer = GoPeer::start("127.0.0.1:0");
    let dials = AtomicUsize::new(0);
    let dial = || peer.dial(&dials);
    let client = Client::new(
        Arc::new(options(UdpRelayMode::Native, "wrong", false)),
        false,
    );
    let target = Address::from_target("echo.example", None, 80);
    let error = failure(client.open_tcp(&target, &dial).await);
    assert!(closed_by_server(&error), "{error:?}");
    // Only the response failed, so the closed connection stays until a stream cannot open on it.
    assert!(client.connected().await);
    let error = failure(client.open_tcp(&target, &dial).await);
    assert!(closed_by_server(&error), "{error:?}");
    assert!(!client.connected().await);
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    assert!(closed_by_server(&failure(
        client.open_tcp(&target, &dial).await
    )));
    assert_eq!(dials.load(Ordering::SeqCst), 2);
    assert_eq!(wait_for(&peer, "client ", 2).await.len(), 2);
    assert!(peer.events("tcp ").is_empty());
}

#[tokio::test]
#[ignore = "needs MAHORO_TUIC_PEER built from rust/app-cases/fixtures/tuic-peer.go"]
async fn a_failed_response_closes_the_stream() {
    let peer = GoPeer::start("127.0.0.1:0");
    let dials = AtomicUsize::new(0);
    let dial = || peer.dial(&dials);
    let target = Address::from_target("refused.example", None, 80);

    let waiting = Client::new(
        Arc::new(options(UdpRelayMode::Native, "fixture-token", false)),
        false,
    );
    let error = failure(waiting.open_tcp(&target, &dial).await);
    assert_eq!(error.to_string(), "connect failed");

    // With fast open the stream returns at once and every read reports the response.
    let early = Client::new(
        Arc::new(options(UdpRelayMode::Native, "fixture-token", true)),
        false,
    );
    let mut stream = early.open_tcp(&target, &dial).await.unwrap();
    let mut buffer = [0; 1];
    for _ in 0..2 {
        let error = stream.read(&mut buffer).await.unwrap_err();
        assert_eq!(error.to_string(), "connect failed");
    }
    assert!(stream.write_all(b"late").await.is_err());
    assert!(waiting.connected().await && early.connected().await);
    assert_eq!(
        wait_for(&peer, "tcp ", 2).await,
        ["tcp refused.example:80", "tcp refused.example:80"]
    );
}

#[tokio::test]
#[ignore = "needs MAHORO_TUIC_PEER built from rust/app-cases/fixtures/tuic-peer.go"]
async fn the_response_waits_for_the_request_timeout() {
    let peer = GoPeer::start("127.0.0.1:0");
    let dials = AtomicUsize::new(0);
    let dial = || peer.dial(&dials);
    let client = Client::new(
        Arc::new(ClientOptions {
            request_timeout: Some(Duration::from_millis(200)),
            ..options(UdpRelayMode::Native, "fixture-token", false)
        }),
        false,
    );
    let started = Instant::now();
    let error = failure(
        client
            .open_tcp(&Address::from_target("slow.example", None, 80), &dial)
            .await,
    );
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(error.to_string(), "deadline exceeded");
    assert!(started.elapsed() < Duration::from_millis(900));
    // The slow server still answers a later request on the same connection.
    let mut stream = client
        .open_tcp(&Address::from_target("echo.example", None, 80), &dial)
        .await
        .unwrap();
    echo(&mut stream, b"after").await;
    assert_eq!(dials.load(Ordering::SeqCst), 1);
}
