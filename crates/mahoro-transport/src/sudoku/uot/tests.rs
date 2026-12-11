use super::*;
use crate::sudoku::kip::{self, KEEP_ALIVE};
use crate::sudoku::session::SessionRequest;

#[tokio::test]
async fn address_and_datagram_bytes_match_pinned_go() {
    // WriteDatagram at Mihomo 0455d0d28c4526937380505153e65a843d8612e8.
    for (host, port, expected) in [
        ("8.8.8.8", 53, "00070002010808080800356869"),
        (
            "2001:db8::1",
            443,
            "001300020420010db800000000000000000000000101bb6869",
        ),
        (
            "fe80::1%en0",
            443,
            "0013000204fe80000000000000000000000000000101bb6869",
        ),
        ("::ffff:192.0.2.1", 53, "0007000201c000020100356869"),
        (
            "example.com",
            80,
            "000f0002030b6578616d706c652e636f6d00506869",
        ),
        (
            "example.com%foo",
            0,
            "000f0002030b6578616d706c652e636f6d00006869",
        ),
        ("", 0, "00040002030000006869"),
    ] {
        let target = SocksAddr::parse_host_port(host, port);
        let mut wire = Vec::new();
        write_datagram(&mut wire, &target, b"hi").await.unwrap();
        assert_eq!(hex::encode(&wire), expected);
        let mut reader = Reader::new(wire.as_slice());
        let mut output = [0; 2];
        let (n, addr) = reader.recv(&mut output).await.unwrap();
        assert_eq!(&output[..n], b"hi");
        assert_eq!(addr.port(), port);
    }
}

#[tokio::test]
async fn short_buffer_is_consumed_and_domain_sources_are_skipped() {
    let mut wire = Vec::new();
    write_datagram(
        &mut wire,
        &SocksAddr::parse_host_port("8.8.8.8", 53),
        b"long",
    )
    .await
    .unwrap();
    write_datagram(
        &mut wire,
        &SocksAddr::parse_host_port("example.invalid", 80),
        b"x",
    )
    .await
    .unwrap();
    wire.extend_from_slice(&[0x01, 0x33, 0, 2, 1, 127, 0, 0, 1, 0x0f, 0xa0]);
    wire.extend_from_slice(&[0; 300]);
    wire.extend_from_slice(b"ok");

    let mut reader = Reader::new(wire.as_slice());
    let mut output = [0; 2];
    assert_eq!(
        reader.recv_from(&mut output).await.unwrap_err().to_string(),
        "short buffer"
    );
    let (n, peer) = reader.recv_from(&mut output).await.unwrap();
    assert_eq!(peer, "127.0.0.1:4000".parse().unwrap());
    assert_eq!(&output[..n], b"ok");
}

#[tokio::test]
async fn peer_receives_both_frames_after_a_send_is_interrupted() {
    let (client, peer) = tokio::io::duplex(11);
    let client = Client::new(client);
    let target = "127.0.0.1:1234".parse().unwrap();
    {
        let mut send = std::pin::pin!(client.send_to(b"first", target));
        assert!(futures_util::poll!(send.as_mut()).is_pending());
    }
    let mut peer = Reader::new(peer);
    let mut output = [0; 8];
    tokio::try_join!(client.send_to(b"second", target), async {
        for expected in [b"first".as_slice(), b"second"] {
            let (n, addr) = peer.recv_from(&mut output).await?;
            assert_eq!(addr, target);
            assert_eq!(&output[..n], expected);
        }
        Ok::<_, io::Error>(())
    })
    .unwrap();
}

#[tokio::test]
async fn udp_frame_limit_and_kip_session_dispatch() {
    let target = SocksAddr::parse_host_port("192.0.2.1", 80);
    let mut wire = Vec::new();
    write_datagram(&mut wire, &target, &vec![0x9f; 65535])
        .await
        .unwrap();
    assert!(
        write_datagram(&mut wire, &target, &vec![0; 65536])
            .await
            .is_err()
    );
    let mut reader = Reader::new(wire.as_slice());
    assert_eq!(
        reader.recv(&mut vec![0; 65535]).await.unwrap(),
        (65535, target.clone())
    );

    wire.clear();
    let cases = [
        SessionRequest::Tcp(target),
        SessionRequest::Multiplex,
        SessionRequest::UdpOverTcp,
    ];
    for request in &cases {
        kip::write_message(&mut wire, KEEP_ALIVE, b"keepalive payload")
            .await
            .unwrap();
        request.write(&mut wire).await.unwrap();
    }
    let mut input = wire.as_slice();
    for request in cases {
        assert_eq!(SessionRequest::read(&mut input).await.unwrap(), request);
    }
    assert!(input.is_empty());
}
