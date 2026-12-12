use std::io::{self, BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use mahoro_transport::trusttunnel::{Client, IcmpStream, PingReply, PingRequest, quic};
use mahoro_transport::xhttp::QuicDialed;
use quinn_jls::crypto::rustls::{QuicClientConfig, mihomo_quic_provider};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

#[tokio::test]
async fn request_and_reply_keep_ipv4_mapped_and_loopback_addresses() {
    let (client, server) = tokio::io::duplex(256);
    let client = IcmpStream::new(client);
    let server = IcmpStream::new(server);
    let echo = async {
        for expected in ["127.0.0.1", "::1", "2001:db8::1", "::ffff:127.0.0.1"] {
            let request = server.read_ping_request().await.unwrap();
            assert_eq!(
                request.destination,
                expected.parse::<std::net::IpAddr>().unwrap()
            );
            assert_eq!((request.id, request.ttl, request.size), (0x1234, 64, 256));
            server
                .write_ping_reply(PingReply {
                    id: request.id,
                    source: request.destination,
                    icmp_type: if request.destination.is_ipv6() {
                        129
                    } else {
                        0
                    },
                    code: 0,
                    sequence: request.sequence,
                })
                .await
                .unwrap();
        }
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(exchange(&client), echo);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelled_ping_receive_preserves_partial_reply() {
    let (client, mut echo) = tokio::io::duplex(64);
    let client = IcmpStream::new(client);
    let prefix = [0x12, 0x34, 0, 0, 0];
    let suffix = [0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0xab, 0xcd];
    echo.write_all(&prefix).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(10), client.read_ping())
            .await
            .is_err()
    );
    echo.write_all(&suffix).await.unwrap();
    assert_eq!(
        client.read_ping().await.unwrap(),
        PingReply {
            id: 0x1234,
            source: "127.0.0.1".parse().unwrap(),
            icmp_type: 0,
            code: 0,
            sequence: 0xabcd,
        }
    );
}

#[tokio::test]
#[ignore = "requires a pinned Go peer and a writable scratch directory"]
async fn ping_requests_match_pinned_go_over_http2_and_http3() {
    let program = std::env::var_os("TRUSTTUNNEL_ICMP_GO_PEER").expect("Go peer");
    let scratch = std::env::var_os("TMPDIR").expect("test scratch directory");
    let cert_path = Path::new(&scratch).join("trusttunnel-icmp-cert.pem");
    let key_path = Path::new(&scratch).join("trusttunnel-icmp-key.pem");
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, signing_key.serialize_pem()).unwrap();

    let mut peer = Peer(
        Command::new(program)
            .args([cert_path, key_path])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut endpoints = String::new();
    BufReader::new(peer.0.stdout.take().unwrap())
        .read_line(&mut endpoints)
        .unwrap();
    let endpoints: Vec<SocketAddr> = endpoints
        .split_ascii_whitespace()
        .map(|address| address.parse().unwrap())
        .collect();
    let [tcp, udp] = endpoints.as_slice() else {
        panic!("expected TCP and UDP endpoints");
    };
    assert!(tcp.ip().is_loopback() && udp.ip().is_loopback());

    tokio::time::timeout(Duration::from_secs(15), async {
        let http2 = Client::new(b"fixture", b"local-test-password", 0, 0, 0, false);
        let (icmp, _) = http2
            .listen_icmp(
                || async { Ok((TcpStream::connect(tcp).await?, Some(tcp.ip()))) },
                || unreachable!("health checks disabled"),
            )
            .await
            .unwrap();
        exchange(&icmp).await;

        let config = quic_config(cert.der().to_vec());
        let http3 = quic::Client::new(b"fixture", b"local-test-password", 0, 0, 0, false);
        let (icmp, _) = http3
            .listen_icmp(
                || connect_quic(*udp, config.clone()),
                || unreachable!("health checks disabled"),
            )
            .await
            .unwrap();
        exchange(&icmp).await;
    })
    .await
    .unwrap();
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(icmp: &IcmpStream<S>) {
    let addresses = ["127.0.0.1", "::1", "2001:db8::1", "::ffff:127.0.0.1"];
    for (sequence, address) in addresses.into_iter().enumerate() {
        icmp.write_ping(PingRequest {
            id: 0x1234,
            destination: address.parse().unwrap(),
            sequence: 0xab00 + sequence as u16,
            ttl: 64,
            size: 256,
        })
        .await
        .unwrap();
    }
    for (sequence, address) in addresses.into_iter().enumerate() {
        let source = address.parse::<std::net::IpAddr>().unwrap();
        assert_eq!(
            icmp.read_ping().await.unwrap(),
            PingReply {
                id: 0x1234,
                source,
                icmp_type: if source.is_ipv6() { 129 } else { 0 },
                code: 0,
                sequence: 0xab00 + sequence as u16,
            }
        );
    }
}

fn quic_config(cert: Vec<u8>) -> quinn_jls::ClientConfig {
    let mut roots = quinn_jls::rustls::RootCertStore::empty();
    roots.add(cert.into()).unwrap();
    let mut tls = quinn_jls::rustls::ClientConfig::builder_with_provider(mihomo_quic_provider())
        .with_protocol_versions(&[&quinn_jls::rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    quinn_jls::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()))
}

async fn connect_quic(
    address: SocketAddr,
    config: quinn_jls::ClientConfig,
) -> io::Result<QuicDialed> {
    let endpoint = quinn_jls::Endpoint::client("127.0.0.1:0".parse().unwrap())?;
    let connection = endpoint
        .connect_with(config, address, "localhost")
        .map_err(io::Error::other)?
        .await
        .map_err(io::Error::other)?;
    Ok(QuicDialed {
        connection,
        endpoint,
        peer: Some(address.ip()),
    })
}

struct Peer(Child);

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
