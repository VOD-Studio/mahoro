use super::*;
use crate::tcp_carrier;

#[test]
fn keeps_domain_target_and_the_following_application_bytes() {
    let request = b"\x05\x01\x00\x03\x09localhost\x1f\x90application";
    let (target, consumed) = decode_target(request).unwrap().unwrap();
    assert_eq!(
        target,
        ConnectTarget::Domain {
            name: "localhost".into(),
            port: 8080,
        }
    );
    assert_eq!(&request[consumed..], b"application");
    for split in 0..consumed {
        assert!(decode_target(&request[..split]).unwrap().is_none());
    }
}

#[tokio::test]
async fn accepts_split_connect_and_relays_buffered_application_data() {
    const ID: u32 = 0x1234_978a;
    const EARLY_DATA: &[u8] = b"ordinary bytes sent after CONNECT";
    let (mut peer, carrier) = async_io::duplex(4096);
    let (mut echo, upstream) = async_io::duplex(4096);
    let listener = SingleSessionListener::new("fixture", b"fixture-password").unwrap();
    let target: SocketAddr = "[::1]:8080".parse().unwrap();
    let address = [
        4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x1f, 0x90,
    ];
    let server = async {
        let accepted = listener.accept(carrier).await.unwrap();
        assert_eq!(accepted.username(), "fixture");
        assert_eq!(accepted.target(), &ConnectTarget::Socket(target));
        accepted
            .relay(|seen| async move {
                assert_eq!(seen, ConnectTarget::Socket(target));
                Ok(upstream)
            })
            .await
            .unwrap();
    };
    let echo = async {
        let mut received = [0; EARLY_DATA.len()];
        echo.read_exact(&mut received).await.unwrap();
        assert_eq!(received, EARLY_DATA);
        echo.write_all(&received).await.unwrap();
        assert_eq!(echo.read(&mut [0]).await.unwrap(), 0);
    };
    let client = async {
        let (mut read_cipher, mut write_cipher) =
            tcp_carrier::client("fixture", b"fixture-password", current_minute().unwrap()).unwrap();
        let mut send = |sequence, kind, payload: &[u8]| {
            let mut wire = Vec::new();
            let metadata = TcpMetadata {
                minute: current_minute().unwrap(),
                session_id: ID,
                sequence,
                payload_len: u16::try_from(payload.len()).unwrap(),
                suffix_padding: 0,
                kind,
            };
            write_cipher
                .append(&mut wire, &metadata, payload, b"", b"")
                .unwrap();
            wire
        };
        let mut read_buffer = Vec::new();
        let mut request = Vec::new();
        append_socks_message(&mut request, 1, &address);
        request.extend_from_slice(EARLY_DATA);
        let first = send(0, control_kind(SessionControl::OpenRequest), &request[..6]);
        peer.write_all(&first).await.unwrap();

        let opened = read_peer(&mut peer, &mut read_buffer, &mut read_cipher).await;
        assert_eq!(opened.metadata.session_id, ID);
        assert_eq!(opened.metadata.sequence, 0);
        assert_eq!(
            opened.metadata.kind,
            control_kind(SessionControl::OpenResponse)
        );
        assert!(opened.payload.is_empty());

        let direction = SegmentKind::Data {
            direction: DataDirection::ClientToServer,
            acknowledged_before: 0,
            receive_window: 4096,
            fragment: 0,
            prefix_padding: 0,
        };
        peer.write_all(&send(1, direction, &request[6..]))
            .await
            .unwrap();
        let reply = read_peer(&mut peer, &mut read_buffer, &mut read_cipher).await;
        assert_eq!(reply.metadata.session_id, ID);
        assert_eq!(reply.metadata.sequence, 1);
        assert_eq!(reply.payload, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        let echo = read_peer(&mut peer, &mut read_buffer, &mut read_cipher).await;
        assert_eq!(echo.metadata.session_id, ID);
        assert_eq!(echo.metadata.sequence, 2);
        assert_eq!(echo.payload, EARLY_DATA);

        peer.write_all(&send(2, control_kind(SessionControl::CloseRequest), b""))
            .await
            .unwrap();
        let closed = read_peer(&mut peer, &mut read_buffer, &mut read_cipher).await;
        assert_eq!(closed.metadata.session_id, ID);
        assert_eq!(closed.metadata.sequence, 3);
        assert_eq!(
            closed.metadata.kind,
            control_kind(SessionControl::CloseResponse)
        );
        assert!(closed.payload.is_empty());
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    };
    timeout(Duration::from_secs(2), async {
        tokio::join!(server, client, echo)
    })
    .await
    .unwrap();
}

async fn read_peer(
    peer: &mut (impl AsyncRead + Unpin),
    input: &mut Vec<u8>,
    cipher: &mut RecordReader,
) -> Record {
    let record = read_until(peer, input, |bytes, minute| cipher.decode(bytes, minute))
        .await
        .unwrap();
    input.drain(..record.consumed);
    record
}
