use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use quinn_jls::ConnectionError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::tuic::go_peer::{GoPeer, echo, pattern, wait_for};
use crate::tuic::pool::Pool;
use crate::tuic::types::{TooManyOpenStreams, is_too_many_open_streams};
use crate::tuic::v5::MAX_FRAG_SIZE;

const UUID: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const PASSWORD: &str = "fixture-password";

#[test]
fn too_many_open_streams_is_detected() {
    assert!(is_too_many_open_streams(&io::Error::other(
        TooManyOpenStreams
    )));
    assert!(!is_too_many_open_streams(&io::Error::other(
        "too many open streams"
    )));
}

fn options(udp_relay_mode: UdpRelayMode, password: &str, max_open_streams: i64) -> ClientOptions {
    ClientOptions {
        uuid: UUID,
        password: password.to_owned(),
        udp_relay_mode,
        max_udp_relay_packet_size: MAX_FRAG_SIZE,
        max_open_streams,
    }
}

#[tokio::test]
#[ignore = "needs MAHORO_TUIC_PEER built from rust/app-cases/fixtures/tuic-peer.go"]
async fn rust_client_relays_through_the_pinned_server() {
    for (bind, relay) in [
        ("127.0.0.1:0", UdpRelayMode::Native),
        ("[::1]:0", UdpRelayMode::Quic),
    ] {
        let peer = GoPeer::start(bind);
        let dials = AtomicUsize::new(0);
        let dial = || peer.dial(&dials);
        let pool: Pool<Client> = Pool::new(options(relay, PASSWORD, 90));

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
        // Shutting down closes both directions, as the reference relay's Close does.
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
        // Dropping a stream finishes it, so the server sees EOF.
        assert_eq!(wait_for(&peer, "tcp-eof ", 3).await.len(), 3);

        let association = pool.associate(&dial).await.unwrap();
        let packets = [
            ("192.0.2.1:53".parse::<SocketAddr>().unwrap(), pattern(5, 1)),
            ("[2001:db8::1]:5353".parse().unwrap(), pattern(3000, 2)),
            ("[::ffff:198.51.100.7]:7".parse().unwrap(), pattern(1170, 3)),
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
        assert_eq!(
            wait_for(&peer, "udp ", 3).await,
            [
                "udp 192.0.2.1:53 5",
                "udp 198.51.100.7:7 1170",
                "udp [2001:db8::1]:5353 3000"
            ]
        );
        association.close().await;
        assert!(association.send_to(b"late", packets[0].0).await.is_err());
        // TCP and UDP use separate clients and connections.
        assert_eq!(dials.load(Ordering::SeqCst), 2);
        assert_eq!(peer.events("client ").len(), 2);
    }
}

#[tokio::test]
#[ignore = "needs MAHORO_TUIC_PEER built from rust/app-cases/fixtures/tuic-peer.go"]
async fn rejected_authentication_dials_again_on_the_next_request() {
    let peer = GoPeer::start("127.0.0.1:0");
    let dials = AtomicUsize::new(0);
    let dial = || peer.dial(&dials);
    let client = Client::new(Arc::new(options(UdpRelayMode::Native, "wrong", 90)), false);
    let target = Address::from_target("echo.example", None, 80);
    let mut stream = client.open_tcp(&target, &dial).await.unwrap();
    let mut buffer = [0; 1];
    let error = stream.read(&mut buffer).await.unwrap_err();
    let cause = error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<ReadError>());
    assert!(
        matches!(
            cause,
            Some(ReadError::ConnectionLost(ConnectionError::ApplicationClosed(close)))
                if close.error_code == VarInt::from_u32(super::super::AUTHENTICATION_FAILED)
        ),
        "{error:?}"
    );
    // The datagram reader sees the close too and drops the connection, so the next request dials.
    for _ in 0..100 {
        if !client.connected().await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut stream = client.open_tcp(&target, &dial).await.unwrap();
    assert!(stream.read(&mut buffer).await.is_err());
    assert_eq!(dials.load(Ordering::SeqCst), 2);
    assert_eq!(wait_for(&peer, "client ", 2).await.len(), 2);
    assert!(peer.events("tcp ").is_empty());
}

#[tokio::test]
#[ignore = "needs MAHORO_TUIC_PEER built from rust/app-cases/fixtures/tuic-peer.go"]
async fn a_full_client_hands_streams_to_a_new_one() {
    let peer = GoPeer::start("127.0.0.1:0");
    let dials = AtomicUsize::new(0);
    let dial = || peer.dial(&dials);
    let pool: Pool<Client> = Pool::new(options(UdpRelayMode::Native, PASSWORD, 2));
    let target = Address::from_target("", Some("192.0.2.1".parse().unwrap()), 443);
    let mut first = pool.open_tcp(&target, &dial).await.unwrap();
    let mut second = pool.open_tcp(&target, &dial).await.unwrap();
    echo(&mut first, b"first").await;
    echo(&mut second, b"second").await;
    assert_eq!(dials.load(Ordering::SeqCst), 2);
    assert_eq!(wait_for(&peer, "client ", 2).await.len(), 2);
}
