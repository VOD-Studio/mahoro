use super::*;
use crate::tcp_carrier;

#[test]
fn mandatory_hint_filters_authenticated_records_before_replay_admission() {
    use chacha20poly1305::AeadInOut;
    let minute = current_minute().unwrap();
    let accounts = [("first", b"one".as_slice()), ("second", b"two".as_slice())];
    let listener = SingleSessionListener::from_accounts(accounts)
        .unwrap()
        .with_mandatory_hint(true);
    let mut input = tcp_carrier::make_nonce("second").unwrap().to_vec();
    let mut header = TcpMetadata {
        minute,
        session_id: 42,
        sequence: 0,
        payload_len: 0,
        suffix_padding: 0,
        kind: control_kind(SessionControl::OpenRequest),
    }
    .encode();
    let cipher = tcp_carrier::current_cipher("first", b"one", minute).unwrap();
    let nonce = input.first_chunk::<{ tcp_carrier::NONCE_LEN }>().unwrap();
    let tag = cipher
        .encrypt_inout_detached(nonce.into(), b"", header.as_mut_slice().into())
        .unwrap();
    input.extend_from_slice(&header);
    input.extend_from_slice(&tag);
    assert!(listener.admit_first(&input, minute).is_err());
    let optional = listener.with_mandatory_hint(false);
    assert_eq!(
        optional
            .admit_first(&input, minute)
            .unwrap()
            .unwrap()
            .0
            .as_ref(),
        "first"
    );
    assert!(optional.admit_first(&input, minute).is_err());
}

#[test]
fn rotates_all_accounts_without_replacing_existing_admissions() {
    const BEFORE: u32 = 30_000_000;
    const USERS: [(&str, &[u8]); 2] = [
        ("second-fixture", b"same-fixture-password"),
        ("first-fixture", b"same-fixture-password"),
    ];
    const REQUEST: &[u8] = &[5, 1, 0, 1, 127, 0, 0, 1, 0x1f, 0x90];
    let listener = SingleSessionListener::from_accounts(USERS).unwrap();
    let request = TcpMetadata {
        minute: BEFORE,
        session_id: 7,
        sequence: 0,
        payload_len: REQUEST.len().try_into().unwrap(),
        suffix_padding: 0,
        kind: control_kind(SessionControl::OpenRequest),
    };
    let mut first_carrier = None;
    for minute in [BEFORE, BEFORE + 1] {
        for (username, password) in USERS {
            for key_minute in [minute - 2, minute, minute + 2] {
                let (reader, mut writer) =
                    tcp_carrier::client(username, password, key_minute).unwrap();
                let mut input = Vec::new();
                let metadata = TcpMetadata { minute, ..request };
                writer
                    .append(&mut input, &metadata, REQUEST, b"", b"")
                    .unwrap();
                assert!(
                    listener
                        .admit_first(&input[..input.len() - 1], minute)
                        .unwrap()
                        .is_none()
                );
                let (selected_user, accepted) =
                    listener.admit_first(&input, minute).unwrap().unwrap();
                assert_eq!(&*selected_user, username);
                assert_eq!(accepted.record.metadata, metadata);
                assert_eq!(accepted.record.payload, REQUEST);
                if first_carrier.is_none() {
                    first_carrier = Some((reader, accepted.writer, *input.first_chunk().unwrap()));
                }
            }
        }
    }

    let (mut reader, mut writer, prefix) = first_carrier.unwrap();
    let mut response = Vec::new();
    let opened = TcpMetadata {
        minute: BEFORE + 1,
        payload_len: 0,
        kind: control_kind(SessionControl::OpenResponse),
        ..request
    };
    writer
        .append(&mut response, &opened, b"", b"", b"")
        .unwrap();
    assert_eq!(
        reader
            .decode(&response, opened.minute)
            .unwrap()
            .unwrap()
            .metadata,
        opened
    );
    let replacement = SingleSessionListener::with_replay(USERS, listener.replay.clone()).unwrap();
    assert_eq!(
        replacement
            .replay
            .tcp
            .lock()
            .unwrap()
            .reserve(prefix, Instant::now())
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn configured_accounts_are_distinct() {
    let repeated = [
        ("same-name", b"one".as_slice()),
        ("same-name", b"two".as_slice()),
    ];
    let Err(error) = SingleSessionListener::from_accounts(repeated) else {
        panic!("ambiguous account configured");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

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

#[tokio::test]
async fn client_keeps_bytes_after_a_split_socks_success() {
    let (client_io, mut server_io) = async_io::duplex(4096);
    let (mut application, local) = async_io::duplex(4096);
    let target = ConnectTarget::Domain {
        name: "localhost".into(),
        port: 8080,
    };
    let bound = ConnectTarget::Socket("[::1]:9090".parse().unwrap());
    let payload = b"greeting after the application reply";
    let client = async {
        let owner = SingleSessionClient::new("fixture", b"fixture-password").unwrap();
        let session = owner.connect(client_io, &target).await.unwrap();
        assert_eq!(session.bound_address(), &bound);
        session.relay(local).await.unwrap();
    };
    let server = async {
        let keys =
            ServerKeys::new("fixture", b"fixture-password", current_minute().unwrap()).unwrap();
        let mut buffer = Vec::new();
        let first = read_until(&mut server_io, &mut buffer, |input, minute| {
            keys.accept(input, minute)
        })
        .await
        .unwrap();
        assert_eq!(first.record.metadata.sequence, 0);
        assert_eq!(
            first.record.metadata.kind,
            control_kind(SessionControl::OpenRequest)
        );
        let (requested, consumed) = decode_target(&first.record.payload).unwrap().unwrap();
        assert_eq!(requested, target);
        assert_eq!(consumed, first.record.payload.len());
        buffer.drain(..first.record.consumed);
        let id = first.record.metadata.session_id;
        let mut send = Transmit {
            id,
            sequence: 0,
            direction: DataDirection::ServerToClient,
            cipher: first.writer,
            buffer: Vec::new(),
        };
        send.control(&mut server_io, SessionControl::OpenResponse)
            .await
            .unwrap();

        let reply = b"\x05\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x23\x82";
        send.data(&mut server_io, &reply[..9]).await.unwrap();
        let mut continued = reply[9..].to_vec();
        continued.extend_from_slice(payload);
        send.data(&mut server_io, &continued).await.unwrap();

        let mut receive = Receive {
            id,
            sequence: 1,
            direction: DataDirection::ClientToServer,
            cipher: first.reader,
            buffer,
        };
        let closed = receive.next(&mut server_io).await.unwrap();
        assert!(matches!(
            closed,
            Event::Control(SessionControl::CloseRequest, 0)
        ));
        send.control(&mut server_io, SessionControl::CloseResponse)
            .await
            .unwrap();
        server_io.shutdown().await.unwrap();
    };
    let app = async {
        let mut received = vec![0; payload.len()];
        application.read_exact(&mut received).await.unwrap();
        assert_eq!(received, payload);
        application.shutdown().await.unwrap();
        assert_eq!(application.read(&mut [0]).await.unwrap(), 0);
    };
    timeout(Duration::from_secs(2), async {
        tokio::join!(client, server, app)
    })
    .await
    .unwrap();
}
