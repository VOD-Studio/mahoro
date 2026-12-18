use std::time::Duration;

use tokio::time::timeout;

use super::*;
use crate::hysteria::test_peer::{AUTH, GoPeer, RECEIVE_BPS, SEND_BPS};

#[test]
fn udp_datagram_preserves_big_endian_header_and_empty_payload() {
    let address = Destination {
        host: "ab",
        host_len: 2,
        port: 0x1234,
    };
    let packet = address.encode(0x4142_4344, 0, 0, 1, b"");
    assert_eq!(
        packet.as_ref(),
        hex::decode("41424344000261621234000000010000").unwrap()
    );
    let (id, message) = Fragment::decode(packet).unwrap();
    assert_eq!(id, 0x4142_4344);
    assert_eq!(message.address, SocksAddr::Domain("ab".to_owned(), 0x1234));
    assert_eq!((message.message, message.index, message.count), (0, 0, 1));
    assert!(message.data.is_empty());
}

#[test]
fn defragger_accepts_zero_msg_id_and_resets_when_frag_count_changes() {
    let addr = SocksAddr::Domain("frag.test".to_owned(), 53);
    let mut partial = None;
    let frag = |message, index, count, data: &'static [u8]| Fragment {
        address: addr.clone(),
        message,
        index,
        count,
        data: Bytes::from_static(data),
    };

    assert!(reassemble(&mut partial, frag(0, 0, 2, b"ab")).is_none());
    let (data, got_addr) = reassemble(&mut partial, frag(0, 1, 2, b"cd")).unwrap();
    assert_eq!(data.as_ref(), b"abcd");
    assert_eq!(got_addr, addr);

    assert!(reassemble(&mut partial, frag(7, 0, 2, b"1")).is_none());
    assert!(reassemble(&mut partial, frag(7, 3, 4, b"4")).is_none());
    assert!(reassemble(&mut partial, frag(7, 0, 4, b"1")).is_none());
    assert!(reassemble(&mut partial, frag(7, 1, 4, b"2")).is_none());
    let (data, _) = reassemble(&mut partial, frag(7, 2, 4, b"3")).unwrap();
    assert_eq!(data.as_ref(), b"1234");
}

#[tokio::test]
#[ignore = "requires the pinned Go Hysteria peer executable in MAHORO_HYSTERIA_UDP_PEER"]
async fn udp_associations_exchange_with_the_pinned_go_session() {
    for (bind, mode) in [("127.0.0.1:0", "plain"), ("[::1]:0", "wechat-xplus")] {
        let mut peer = GoPeer::start(bind, mode, "udp");
        timeout(Duration::from_secs(8), async {
            let (endpoint, connection) = peer.connect(bind, mode).await;
            let session = Session::authenticate(
                endpoint.clone(),
                connection,
                &peer.controller,
                SEND_BPS,
                RECEIVE_BPS,
                AUTH,
            )
            .await
            .unwrap();
            let first = session.associate().await.unwrap();
            let second = session.associate().await.unwrap();
            assert_eq!(first.send_to(b"", "empty.example", 9999).await.unwrap(), 0);
            assert_eq!(
                first.recv_from().await.unwrap(),
                (
                    Bytes::new(),
                    SocksAddr::Domain("empty.example".to_owned(), 9999)
                )
            );

            let request_a: Vec<u8> = (0..24 * 1024).map(|i| (i ^ (i >> 8)) as u8).collect();
            let request_b: Vec<u8> = request_a.iter().map(|byte| !byte).collect();
            let sent = tokio::try_join!(
                first.send_to(&request_a, "a.example", 5353),
                second.send_to(&request_b, "2001:db8::8", 5353),
            )
            .unwrap();
            assert_eq!(sent, (request_a.len(), request_b.len()));
            let ((reply_a, from_a), (reply_b, from_b)) =
                tokio::try_join!(first.recv_from(), second.recv_from()).unwrap();
            assert_eq!(reply_a.as_ref(), request_a);
            assert_eq!(reply_b.as_ref(), request_b);
            assert_eq!(from_a, SocksAddr::Domain("a.example".to_owned(), 5353));
            assert_eq!(
                from_b,
                SocksAddr::Ipv6("2001:db8::8".parse().unwrap(), 5353)
            );

            drop(first);
            assert_eq!(
                second.recv_from().await.unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            assert_eq!(
                second
                    .send_to(b"data", "2001:db8::8", 5353)
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::BrokenPipe
            );
            let reopened = session.associate().await.unwrap();
            assert_eq!(reopened.send_to(b"new", "127.0.0.1", 53).await.unwrap(), 3);
            assert_eq!(
                reopened.recv_from().await.unwrap(),
                (
                    Bytes::from_static(b"new"),
                    SocksAddr::Ipv4("127.0.0.1".parse().unwrap(), 53)
                )
            );
            drop(reopened);
            drop(second);
            drop(session);
            endpoint.wait_idle().await;
        })
        .await
        .unwrap();
        peer.wait();
        println!("{}: Hysteria UDP over {mode} passed", peer.address);
    }
}
