use super::*;
use crate::hysteria::test_peer::GoPeer;
use tokio::io::AsyncWriteExt;

const SEND_BPS: u64 = 75_000_000;
const RECEIVE_BPS: u64 = 120_000_000;

#[test]
fn client_hello_checks_length_and_encodes_unsigned_rates() {
    let hello = client_hello(u64::MAX, 1, b"").unwrap();
    assert_eq!(
        hello.as_ref(),
        &[
            3, 255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0
        ]
    );
    let auth = vec![42; usize::from(u16::MAX)];
    assert_eq!(client_hello(1, 1, &auth).unwrap().len(), 19 + auth.len());
    assert!(client_hello(1, 1, &[0; 65536]).is_err());
}

#[tokio::test]
#[ignore = "requires the pinned Go Hysteria peer executable in MAHORO_HYSTERIA_UDP_PEER"]
async fn tcp_streams_exchange_with_the_pinned_go_session() {
    for (bind, mode) in [
        ("127.0.0.1:0", "plain"),
        ("[::1]:0", "udp-xplus"),
        ("127.0.0.1:0", "wechat"),
        ("[::1]:0", "wechat-xplus"),
    ] {
        let mut peer = GoPeer::start(bind, mode, "tcp");
        timeout(Duration::from_secs(8), async {
            let (endpoint, connection) = peer.connect(bind, mode).await;
            let session = Session::authenticate(
                endpoint.clone(),
                connection,
                SEND_BPS,
                RECEIVE_BPS,
                b"h\0\xff",
            )
            .await
            .unwrap();
            assert_eq!(session.peer_receive_bps(), 64_000_000);
            assert_eq!(session.remote_addr(), peer.address);
            assert!(!session.is_closed());
            let normal = session.connect("echo.example", 8443, false);
            let fast = session.connect("2001:db8::5", 443, true);
            let (normal, fast) = tokio::try_join!(normal, fast).unwrap();
            tokio::join!(echo(normal, b'N'), echo(fast, b'F'));
            for fast_open in [false, true] {
                let result = session.connect("reject.example", 443, fast_open).await;
                let rejected = if fast_open {
                    result.unwrap().read_u8().await.unwrap_err()
                } else {
                    result.err().unwrap()
                };
                assert_eq!(rejected.kind(), io::ErrorKind::ConnectionRefused);
                assert_eq!(rejected.to_string(), "connection rejected: target refused");
            }
            drop(session);
            endpoint.wait_idle().await;
        })
        .await
        .unwrap();
        peer.wait();
        println!("{}: Hysteria TCP over {mode} passed", peer.address);
    }
}

#[tokio::test]
#[ignore = "requires the pinned Go Hysteria peer executable in MAHORO_HYSTERIA_UDP_PEER"]
async fn rejected_authentication_closes_with_hysteria_error_code() {
    let bind = "127.0.0.1:0";
    let mode = "plain";
    let mut peer = GoPeer::start(bind, mode, "tcp");
    timeout(Duration::from_secs(8), async {
        let (endpoint, connection) = peer.connect(bind, mode).await;
        let error =
            Session::authenticate(endpoint.clone(), connection, SEND_BPS, RECEIVE_BPS, b"bad")
                .await
                .err()
                .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "auth error: invalid fixture credentials");
        endpoint.wait_idle().await;
    })
    .await
    .unwrap();
    peer.wait();
}

async fn echo(mut stream: Stream, seed: u8) {
    // The first byte also distinguishes the application's Fast Open payload.
    let payload: Vec<u8> = (0_u32..128 * 1024)
        .map(|index| seed.wrapping_add((index ^ (index >> 7)) as u8))
        .collect();
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, payload);
}
