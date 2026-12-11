use super::*;

fn sample_client() -> ClientHello {
    let mut public_key = [0; 32];
    public_key[..3].copy_from_slice(&[0xaf, 0xfe, 0x33]);
    ClientHello {
        timestamp: -123456,
        user_hash: [1, 2, 3, 4, 5, 6, 7, 8],
        nonce: std::array::from_fn(|index| index as u8),
        public_key,
        features: 0xf1234567,
        table_hint: Some(0x0489abef),
    }
}

#[tokio::test]
async fn hello_frames_match_pinned_mihomo() {
    // WriteKIPMessage and the hello encoders at 0455d0d28c4526937380505153e65a843d8612e8.
    let client = sample_client();
    let server = ServerHello {
        nonce: client.nonce,
        public_key: client.public_key,
        selected_features: ALL_FEATURES,
    };
    let mut wire = Vec::new();
    write_message(&mut wire, CLIENT_HELLO, &client.encode())
        .await
        .unwrap();
    write_message(&mut wire, SERVER_HELLO, &server.encode())
        .await
        .unwrap();
    write_message(&mut wire, 0xff, &[1, 2, 3]).await.unwrap();
    write_message(&mut wire, KEEP_ALIVE, &[]).await.unwrap();
    assert_eq!(
        hex::encode(&wire),
        concat!(
            "6b6970010048fffffffffffe1dc00102030405060708000102030405060708090a0b0c0d0e0f",
            "affe330000000000000000000000000000000000000000000000000000000000f12345670489abef",
            "6b6970020034000102030405060708090a0b0c0d0e0f",
            "affe33000000000000000000000000000000000000000000000000000000000000000017",
            "6b6970ff00030102036b6970140000",
        )
    );
    let mut input = wire.as_slice();
    assert_eq!(read_client_hello(&mut input).await.unwrap(), client);
    assert_eq!(read_server_hello(&mut input).await.unwrap(), server);
    let unknown = read_message(&mut input).await.unwrap();
    assert_eq!(unknown.kind, 0xff);
    assert_eq!(unknown.payload, [1, 2, 3]);
    let keep_alive = read_message(&mut input).await.unwrap();
    assert_eq!(keep_alive.kind, KEEP_ALIVE);
    assert!(keep_alive.payload.is_empty());
    assert!(input.is_empty());
}

#[tokio::test]
async fn truncated_and_extended_payloads_follow_reference_boundaries() {
    let mut client = sample_client();
    client.table_hint = None;
    let base = client.encode();
    for extra in [0, 1, 3, 4, 5] {
        let mut payload = base.clone();
        payload.extend(std::iter::repeat_n(0x32, extra));
        let expected = (extra >= 4).then_some(0x32323232);
        assert_eq!(ClientHello::decode(&payload).unwrap().table_hint, expected);
    }
    assert_eq!(
        ClientHello::decode(&base[..CLIENT_HELLO_LEN - 1])
            .unwrap_err()
            .to_string(),
        "kip protocol error: client hello too short"
    );
    assert!(ServerHello::decode(&[0; SERVER_HELLO_LEN + 1]).is_err());
    assert!(read_message(&mut &b"bad\x01\x00\x00"[..]).await.is_err());
    assert!(read_message(&mut &b"kip\x01\x00\x01"[..]).await.is_err());
    for length in [MAX_PAYLOAD - 1, MAX_PAYLOAD] {
        let mut wire = Vec::new();
        write_message(&mut wire, 0xff, &vec![0; length])
            .await
            .unwrap();
        let mut input = wire.as_slice();
        let message = read_message(&mut input).await.unwrap();
        assert_eq!(message.payload.len(), usize::from(length as u16));
        assert_eq!(input.len(), length - message.payload.len());
    }
    assert!(
        write_message(&mut Vec::new(), 0xff, &vec![0; MAX_PAYLOAD + 1])
            .await
            .is_err()
    );
}

#[test]
fn user_hashes_match_raw_hex_and_literal_seed_vectors() {
    for (key, expected) in [
        ("", "0000000000000000"),
        (" \u{3000}DEADbeef\u{85}", "5f78c33274e43fa9"),
        ("beefg", "9c241cce9f09e6ad"),
        ("012", "bf6aaaab7c143ca1"),
        ("密钥", "f67bca8f42bcf073"),
        ("00", "6e340b9cffb37a98"),
    ] {
        assert_eq!(hex::encode(user_hash(key)), expected);
    }
}

#[test]
fn validates_skew_duplicate_and_reply_nonce() {
    let mut hello = sample_client();
    assert_eq!(
        validate_client_hello(&hello).unwrap_err().to_string(),
        "time skew/replay"
    );
    hello.timestamp = unix_seconds().unwrap();
    validate_client_hello(&hello).unwrap();
    assert_eq!(
        validate_client_hello(&hello).unwrap_err().to_string(),
        "replay"
    );
    let cache = ReplayHistory::default();
    let start = Instant::now();
    assert!(cache.allow(&hello, start));
    assert!(!cache.allow(&hello, start + HANDSHAKE_WINDOW - Duration::from_secs(1)));
    let mut other = hello.clone();
    other.user_hash[0] ^= 1;
    assert!(cache.allow(&other, start));
    assert!(cache.allow(&hello, start + HANDSHAKE_WINDOW));
    let client = ClientExchange::new([0; 8], ALL_FEATURES, None).unwrap();
    let (mut reply, _) = server_reply("seed", &client.hello).unwrap();
    reply.nonce[0] ^= 1;
    assert!(
        matches!(client.finish("seed", &reply), Err(e) if e.to_string() == "handshake nonce mismatch")
    );
}

#[tokio::test]
async fn client_and_server_rekey_and_exchange_traffic_on_fragmented_streams() {
    let raw_key = format!("02{}", "00".repeat(31));
    let server_seed = canonical_key_seed(&raw_key);
    for method in ["none", "aes-128-gcm", "chacha20-poly1305"] {
        let (client, server) = tokio::io::duplex(17);
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::try_join!(
                async {
                    let (mut client, features) =
                        client_handshake(client, method, &raw_key, u32::MAX, Some(0x1234)).await?;
                    assert_eq!(features, ALL_FEATURES);
                    write_message(&mut client, OPEN_TCP, b"request").await?;
                    let mut reply = [0; 8];
                    client.read_exact(&mut reply).await?;
                    assert_eq!(&reply, b"response");
                    Ok::<(), io::Error>(())
                },
                async {
                    let mut server = server_records(server, method, &server_seed)?;
                    let user = server_handshake(&mut server, &server_seed, |_, hello| {
                        assert_eq!(hello.table_hint, Some(0x1234));
                        Ok(())
                    })
                    .await?;
                    assert_eq!(user, user_hash(&raw_key));
                    let request = read_message(&mut server).await?;
                    assert_eq!(request.kind, OPEN_TCP);
                    assert_eq!(request.payload, b"request");
                    server.write_all(b"response").await?;
                    server.flush().await
                },
            )
        })
        .await
        .expect("handshake completed")
        .expect("handshake succeeded");
    }
}

#[tokio::test]
#[ignore = "requires the pinned Go KIP peer built with the app-cases overlay fixture"]
async fn connects_to_pinned_go_kip_peer_in_both_directions() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use tokio::net::{TcpListener, TcpStream};

    let binary = std::env::var_os("MAHORO_KIP_GO_PEER").expect("set MAHORO_KIP_GO_PEER");
    let key = format!("02{}", "00".repeat(31));
    let seed = canonical_key_seed(&key);
    for method in ["none", "aes-128-gcm", "chacha20-poly1305"] {
        let command = |side: &str| {
            let mut child = Command::new(&binary);
            child
                .args(["-test.run=^TestMahoroKIPPeer$", "-test.v"])
                .env("MAHORO_KIP_SIDE", side)
                .env("MAHORO_KIP_METHOD", method);
            child
        };
        let mut go_server = command("server").stdout(Stdio::piped()).spawn().unwrap();
        let mut output = BufReader::new(go_server.stdout.take().unwrap()).lines();
        let addr = output
            .by_ref()
            .map(Result::unwrap)
            .find_map(|line| line.strip_prefix("LISTEN ").map(str::to_owned))
            .expect("pinned server is listening");
        tokio::time::timeout(Duration::from_secs(4), async {
            let socket = TcpStream::connect(addr).await?;
            let (mut records, features) =
                client_handshake(socket, method, &key, u32::MAX, Some(0x1234)).await?;
            assert_eq!(features, ALL_FEATURES);
            write_message(&mut records, OPEN_TCP, b"request").await?;
            let mut response = [0; 8];
            records.read_exact(&mut response).await?;
            assert_eq!(&response, b"response");
            Ok::<_, io::Error>(())
        })
        .await
        .unwrap()
        .unwrap();
        let status = go_server.wait().unwrap();
        assert!(
            status.success(),
            "Go server {method}: {status}; {}",
            output.collect::<Result<Vec<_>, _>>().unwrap().join("\n")
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut go_client = command("client")
            .env(
                "MAHORO_KIP_ADDR",
                listener.local_addr().unwrap().to_string(),
            )
            .spawn()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(4), async {
            let (socket, _) = listener.accept().await?;
            let mut records = server_records(socket, method, &seed)?;
            let user = server_handshake(&mut records, &seed, |_, hello| {
                assert_eq!(hello.table_hint, Some(0x1234));
                Ok(())
            })
            .await?;
            assert_eq!(user, user_hash(&key));
            let request = read_message(&mut records).await?;
            assert_eq!(request.kind, OPEN_TCP);
            assert_eq!(request.payload, b"request");
            records.write_all(b"response").await?;
            records.flush().await
        })
        .await
        .unwrap()
        .unwrap();
        assert!(go_client.wait().unwrap().success(), "Go client {method}");
    }
}
