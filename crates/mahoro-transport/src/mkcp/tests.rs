use super::*;
use bytes::Bytes;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const VECTORS: &str = include_str!("../../../../rust/app-cases/fixtures/mkcp-wire-vectors.txt");

fn fixture_header(name: &str) -> Header {
    match name.to_ascii_lowercase().as_str() {
        "srtp" => Header::Srtp(u16::MAX),
        "utp" => Header::Utp(0x3456),
        "wechat-video" => Header::Wechat(u32::MAX),
        "dtls" => Header::Dtls {
            epoch: 0x1234,
            sequence: u32::MAX,
            length: 95,
        },
        _ => Header::new(name),
    }
}

#[test]
fn matches_go_datagrams_in_both_directions() {
    for line in VECTORS.lines() {
        let columns: Vec<_> = line.split('|').collect();
        let &[name, seed, header, packet, plaintext, count] = columns.as_slice() else {
            panic!("invalid fixture: {line}");
        };
        let packet = hex::decode(packet).unwrap();
        let plaintext = hex::decode(plaintext).unwrap();
        let mut codec = PacketCodec::new(seed, header);
        codec.header = fixture_header(header);

        let segments = codec.open(&mut packet.clone());
        assert_eq!(segments.len(), count.parse::<usize>().unwrap(), "{name}");
        let mut encoded = Vec::new();
        for segment in &segments {
            segment.write(&mut encoded);
        }
        assert_eq!(encoded, plaintext, "{name}");

        if let [segment] = segments.as_slice() {
            let nonce = if seed.is_empty() {
                [0; NONCE_SIZE]
            } else {
                *packet[codec.header.len()..]
                    .first_chunk::<NONCE_SIZE>()
                    .unwrap()
            };
            assert_eq!(
                codec.seal_with_nonce(segment, nonce).unwrap(),
                packet,
                "{name}"
            );
        }
    }
}

fn sample_data() -> Segment {
    Segment {
        conversation: 0x1234,
        options: OPTION_CLOSE,
        payload: Payload::Data {
            timestamp: 0x1122_3344,
            number: 0x0405_0607,
            sending_next: 0x1234_5678,
            bytes: Bytes::from_static(&[4, 5, 6]),
        },
    }
}

#[test]
fn preserves_reference_segment_fields_and_option_bits() {
    let mut data = hex::decode("123401011122334404050607123456780003040506").unwrap();
    assert_eq!(Segment::read(&mut data.as_slice()), Some(sample_data()));

    data = hex::decode("123400800000100000000007f1f2f3f4030000000200000008ffffffff").unwrap();
    assert_eq!(
        Segment::read(&mut data.as_slice()),
        Some(Segment {
            conversation: 0x1234,
            options: 0x80,
            payload: Payload::Ack {
                receiving_window: 4096,
                receiving_next: 7,
                timestamp: 0xf1f2_f3f4,
                numbers: vec![2, 8, u32::MAX],
            },
        })
    );
}

#[test]
fn rejects_seed_mismatch_and_tampered_datagrams() {
    let segment = sample_data();
    let mut sender = PacketCodec::new("secret", "wechat-video");
    let packet = sender.seal(&segment).unwrap();
    assert_eq!(
        packet.len(),
        segment.encoded_len().unwrap() + sender.overhead()
    );
    let receiver = PacketCodec::new("secret", "wechat");
    assert_eq!(receiver.open(&mut packet.clone()), [segment]);
    assert!(
        PacketCodec::new("different", "wechat")
            .open(&mut packet.clone())
            .is_empty()
    );
    let mut altered = packet;
    *altered.last_mut().unwrap() ^= 0x80;
    assert!(receiver.open(&mut altered).is_empty());
}

#[test]
fn rejects_segments_with_unrepresentable_lengths() {
    let mut sender = PacketCodec::new("", "none");
    let mut segment = sample_data();
    let Payload::Data { bytes, .. } = &mut segment.payload else {
        unreachable!()
    };
    *bytes = Bytes::from(vec![0; usize::from(u16::MAX) + 1]);
    assert_eq!(
        sender.seal(&segment).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

const EXCHANGE_SIZE: usize = 128 * 1024;

fn sequence(seed: u8) -> Vec<u8> {
    (0..EXCHANGE_SIZE)
        .map(|index| seed.wrapping_add((index ^ (index >> 8) ^ (index >> 16)) as u8))
        .collect()
}

async fn exchange(stream: Stream, outgoing: u8, incoming: u8) {
    let (mut read, mut write) = tokio::io::split(stream);
    let (sent, received) = tokio::join!(
        async { write.write_all(&sequence(outgoing)).await },
        async {
            let mut body = vec![0; EXCHANGE_SIZE];
            read.read_exact(&mut body).await.unwrap();
            assert!(body == sequence(incoming), "received different bytes");
        },
    );
    sent.unwrap();
    let () = received;
}

async fn lossy_relay(server: SocketAddr) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = relay.local_addr().unwrap();
    let proxy = tokio::spawn(async move {
        let mut client = None;
        let mut buffer = vec![0; 65_536];
        let mut counters = [0, 0];
        let mut held: [Option<Vec<u8>>; 2] = [None, None];
        loop {
            let (size, source) = relay.recv_from(&mut buffer).await.unwrap();
            let (direction, target) = if source == server {
                let Some(client) = client else { continue };
                (1, client)
            } else {
                client.get_or_insert(source);
                (0, server)
            };
            counters[direction] += 1;
            match counters[direction] % 31 {
                1 => continue,
                2 => {
                    held[direction] = Some(buffer[..size].to_vec());
                    continue;
                }
                _ => {}
            }
            relay.send_to(&buffer[..size], target).await.unwrap();
            if let Some(delayed) = held[direction].take() {
                relay.send_to(&delayed, target).await.unwrap();
            }
        }
    });
    (address, proxy)
}

#[tokio::test]
async fn exchanges_streams_over_a_lossy_udp_relay() {
    let config = Config {
        mtu: 900,
        tti: 20,
        write_buffer: 32 * 1024,
        read_buffer: 32 * 1024,
        congestion: true,
        seed: "loss-fixture".to_owned(),
        header: "dtls".to_owned(),
        ..Config::default()
    };
    let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = backend.local_addr().unwrap();
    let (address, proxy) = lossy_relay(server_address).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(address).await.unwrap();
    let mut listener = Listener::bind(backend, config.clone()).unwrap();
    let client = Stream::connect(client, &config).unwrap();
    timeout(Duration::from_secs(10), async {
        tokio::join!(exchange(client, b'C', b'S'), async {
            let server = listener.accept().await.unwrap();
            assert_eq!(server.local_addr(), server_address);
            exchange(server, b'S', b'C').await;
        });
    })
    .await
    .expect("the lossy exchange did not complete");
    proxy.abort();
}

#[tokio::test]
async fn listener_dispatches_multiple_clients_and_closes_their_streams() {
    let config = Config::default();
    let mut listener = Listener::bind(
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        config.clone(),
    )
    .unwrap();
    let address = listener.local_addr();
    let clients = async {
        let mut streams = Vec::new();
        for byte in *b"12" {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.connect(address).await.unwrap();
            let mut stream = Stream::connect(socket, &config).unwrap();
            stream.write_u8(byte).await.unwrap();
            streams.push(stream);
        }
        streams
    }
    .await;
    timeout(Duration::from_secs(5), async {
        let mut streams = [
            listener.accept().await.unwrap(),
            listener.accept().await.unwrap(),
        ];
        assert_ne!(streams[0].peer_addr(), streams[1].peer_addr());
        let mut seen = [
            streams[0].read_u8().await.unwrap(),
            streams[1].read_u8().await.unwrap(),
        ];
        seen.sort_unstable();
        assert_eq!(seen, *b"12");
        drop(listener);
        assert_eq!(streams[0].read(&mut [0]).await.unwrap(), 0);
        assert_eq!(streams[1].read(&mut [0]).await.unwrap(), 0);
        drop(clients);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn close_delivers_pending_data_before_eof() {
    let config = Config::default();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut listener = Listener::bind(socket, config.clone()).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(listener.local_addr()).await.unwrap();
    let mut client = Stream::connect(socket, &config).unwrap();
    let payload = sequence(b'F');
    timeout(Duration::from_secs(5), async {
        let ((), received) = tokio::join!(
            async {
                client.write_all(&payload).await.unwrap();
                client.shutdown().await.unwrap();
            },
            async {
                let mut server = listener.accept().await.unwrap();
                let mut received = Vec::new();
                server.read_to_end(&mut received).await.unwrap();
                received
            },
        );
        assert!(
            received == payload,
            "stream closed before delivering its pending data"
        );
    })
    .await
    .unwrap();
}

struct GoPeer(
    std::process::Child,
    std::io::BufReader<std::process::ChildStdout>,
);

impl GoPeer {
    fn new(executable: &std::path::Path, mode: &str, address: SocketAddr, config: &Config) -> Self {
        use std::process::{Command, Stdio};

        let mut child = Command::new(executable)
            .args([mode, &address.to_string(), &config.seed, &config.header])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = std::io::BufReader::new(child.stdout.take().unwrap());
        Self(child, output)
    }

    fn line(&mut self) -> String {
        use std::io::BufRead;

        let mut line = String::new();
        self.1.read_line(&mut line).unwrap();
        assert!(!line.is_empty(), "reference process closed its output");
        line.trim().to_owned()
    }

    fn finish(&mut self) {
        assert_eq!(self.line(), "passed");
        drop(self.0.stdin.take());
        assert!(self.0.wait().unwrap().success());
    }
}

impl Drop for GoPeer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
#[ignore = "requires the pinned Go mKCP peer executable in MAHORO_MKCP_PEER"]
async fn exchanges_with_the_pinned_go_transport() {
    let executable = std::path::PathBuf::from(std::env::var_os("MAHORO_MKCP_PEER").unwrap());
    for (header, seed, lossy) in [
        ("none", "", false),
        ("srtp", "", false),
        ("utp", "", false),
        ("wechat-video", "", false),
        ("wireguard", "", false),
        ("dtls", "interop-seed", false),
        ("dtls", "interop-seed", true),
    ] {
        let config = Config {
            header: header.to_owned(),
            seed: seed.to_owned(),
            ..Config::default()
        };
        let mut go = GoPeer::new(
            &executable,
            "server",
            "127.0.0.1:0".parse().unwrap(),
            &config,
        );
        let address: SocketAddr = go.line().parse().unwrap();
        let (address, relay) = if lossy {
            let (address, task) = lossy_relay(address).await;
            (address, Some(task))
        } else {
            (address, None)
        };
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(address).await.unwrap();
        timeout(
            Duration::from_secs(10),
            exchange(Stream::connect(socket, &config).unwrap(), b'C', b'S'),
        )
        .await
        .expect("Rust client to Go listener");
        tokio::task::spawn_blocking(move || go.finish())
            .await
            .unwrap();
        if let Some(relay) = relay {
            relay.abort();
        }

        let mut listener = Listener::bind(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            config.clone(),
        )
        .unwrap();
        let address = listener.local_addr();
        let (address, relay) = if lossy {
            let (address, task) = lossy_relay(address).await;
            (address, Some(task))
        } else {
            (address, None)
        };
        let mut go = GoPeer::new(&executable, "client", address, &config);
        timeout(Duration::from_secs(10), async {
            exchange(listener.accept().await.unwrap(), b'S', b'C').await;
        })
        .await
        .expect("Go client to Rust listener");
        tokio::task::spawn_blocking(move || go.finish())
            .await
            .unwrap();
        if let Some(relay) = relay {
            relay.abort();
        }
        println!("{header} (lossy={lossy}): Rust-to-Go and Go-to-Rust full duplex passed");
    }
}
