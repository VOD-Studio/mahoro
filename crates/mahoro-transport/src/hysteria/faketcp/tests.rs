use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};
use std::time::Duration;

use bytes::Bytes;
use quinn_jls::crypto::rustls::{QuicServerConfig, mihomo_quic_provider};
use quinn_jls::rustls::{self, pki_types::PrivatePkcs8KeyDer};
use quinn_jls::{Endpoint, EndpointConfig, ServerConfig, TokioRuntime};
use tokio::time::timeout;

use super::*;
use crate::hysteria::test_peer::GoPeer;

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../rust/app-cases/fixtures/faketcp-wire-vectors.txt"
));
const KEY: &[u8] = b"\0fixture\xff";

#[test]
fn segments_match_pinned_gopacket_vectors() {
    let mut checked = 0;
    for line in VECTORS.lines() {
        let fields: Vec<_> = line.split('|').collect();
        match fields[0] {
            "encode" => {
                let number = |index: usize| fields[index].parse::<u64>().unwrap();
                let from = SocketAddr::new(fields[1].parse().unwrap(), number(3) as u16);
                let to = SocketAddr::new(fields[2].parse().unwrap(), number(4) as u16);
                let packet = segment(
                    from,
                    to,
                    number(5) as u32,
                    number(6) as u32,
                    number(7) as u16,
                    &hex::decode(fields[8]).unwrap(),
                );
                assert_eq!(hex::encode(packet), fields[9], "{line}");
            }
            "decode" => {
                let input = hex::decode(fields[1]).unwrap();
                let decoded = Segment::decode(&input).map(|segment| {
                    format!(
                        "{}|{}|{}|{}|{}|{}",
                        segment.src_port,
                        segment.dst_port,
                        segment.seq,
                        segment.ack,
                        segment.flags,
                        hex::encode(segment.payload)
                    )
                });
                assert_eq!(
                    decoded.as_deref().unwrap_or("none"),
                    fields[2..].join("|"),
                    "{line}"
                );
            }
            other => panic!("unknown vector {other}"),
        }
        checked += 1;
    }
    assert_eq!(checked, 18);
}

#[test]
fn ipv4_headers_are_stripped_like_go() {
    let mut packet = vec![0x45; 20];
    packet.extend_from_slice(b"segment");
    assert_eq!(strip_ipv4_header(&packet), b"segment");
    packet[0] = 0x46;
    assert_eq!(strip_ipv4_header(&packet), b"ent");
    packet[0] = 0x44;
    assert_eq!(strip_ipv4_header(&packet), packet.as_slice());
    packet[0] = 0x65;
    assert_eq!(strip_ipv4_header(&packet), packet.as_slice());
    assert_eq!(strip_ipv4_header(&[0x4f; 30]), b"");
    assert_eq!(strip_ipv4_header(&[]), b"");
}

#[test]
fn flows_follow_captured_numbering() {
    let segment = |seq, ack, flags, payload: &'static [u8]| Segment {
        seq,
        ack,
        flags,
        payload,
        ..Segment::default()
    };
    let mut flow = Flow::new();
    flow.observe(&segment(u32::MAX, 10, SYN | ACK, b""));
    assert_eq!((flow.seq, flow.ack), (10, 0));
    flow.observe(&segment(0, 12, PSH | ACK, b"abc"));
    assert_eq!((flow.seq, flow.ack), (12, 3));
    // A segment that does not continue the stream leaves the acknowledgement alone.
    flow.observe(&segment(9, 15, PSH | ACK, b"late"));
    assert_eq!((flow.seq, flow.ack), (15, 3));
    flow.observe(&segment(3, 15, PSH, b""));
    assert_eq!(flow.ack, 3);
    flow.observe(&segment(3, 99, PSH, b"no ack flag"));
    assert_eq!((flow.seq, flow.ack), (15, 14));
}

#[test]
fn interface_addresses_follow_go_selection() {
    let v4 = |ip: [u8; 4], mask: [u8; 4]| {
        (
            IpAddr::from(Ipv4Addr::from(ip)),
            Some(IpAddr::from(Ipv4Addr::from(mask))),
        )
    };
    let v6 = |ip: &str, mask: &str| {
        (
            ip.parse::<IpAddr>().unwrap(),
            Some(mask.parse::<IpAddr>().unwrap()),
        )
    };
    let addresses = [
        v6("fe80::1", "ffff:ffff:ffff:ffff::"),
        v4([169, 254, 1, 1], [255, 255, 0, 0]),
        v4([192, 0, 2, 10], [255, 255, 255, 0]),
        v4([198, 51, 100, 2], [255, 255, 255, 0]),
        v6("2001:db8::2", "ffff:ffff:ffff:ffff::"),
    ];
    let pick = |destination: &str| pick_address(addresses, destination.parse().unwrap());
    assert_eq!(pick("198.51.100.9"), Some("198.51.100.2".parse().unwrap()));
    assert_eq!(
        pick("::ffff:198.51.100.9"),
        Some("198.51.100.2".parse().unwrap())
    );
    assert_eq!(pick("203.0.113.1"), Some("192.0.2.10".parse().unwrap()));
    // A containing link-local prefix still wins over the fallback.
    assert_eq!(pick("169.254.9.9"), Some("169.254.1.1".parse().unwrap()));
    assert_eq!(pick("fe80::9"), Some("fe80::1".parse().unwrap()));
    assert_eq!(pick("2001:db9::1"), Some("2001:db8::2".parse().unwrap()));
    assert_eq!(
        pick_address([addresses[0]], "2001:db9::1".parse().unwrap()),
        None
    );
    assert_eq!(
        pick_address([addresses[2]], Ipv6Addr::LOCALHOST.into()),
        None
    );
}

#[test]
fn iptables_rules_match_the_reference() {
    let specs = |filter: &[&str]| {
        Rule::pair(
            &filter
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>(),
        )
        .into_iter()
        .map(|rule| format!("{} {}", rule.command, rule.spec.join(" ")))
        .collect::<Vec<_>>()
    };
    assert_eq!(
        specs(&["-d", "2001:db8::1", "--dport", "443"]),
        [
            "iptables -m ttl --ttl-eq 1 -p tcp -d 2001:db8::1 --dport 443 -j DROP",
            "ip6tables -m hl --hl-eq 1 -p tcp -d 2001:db8::1 --dport 443 -j DROP",
        ]
    );
    assert_eq!(
        specs(&["--sport", "8443"]),
        [
            "iptables -m ttl --ttl-eq 1 -p tcp --sport 8443 -j DROP",
            "ip6tables -m hl --hl-eq 1 -p tcp --sport 8443 -j DROP",
        ]
    );
}

#[test]
fn mapped_destinations_share_the_ipv4_flow() {
    let mapped: SocketAddr = "[::ffff:192.0.2.1]:443".parse().unwrap();
    assert_eq!(canonical(mapped), "192.0.2.1:443".parse().unwrap());
    let scoped: SocketAddr = "[fe80::1%2]:443".parse().unwrap();
    assert_eq!(canonical(scoped), scoped);
}

#[tokio::test]
#[ignore = "requires CAP_NET_RAW and iptables, e.g. under unshare --user --map-root-user --net"]
async fn rust_dial_exchanges_with_rust_listener() {
    for (address, obfuscated) in [("127.0.0.1", false), ("::1", true)] {
        let local = SocketAddr::new(address.parse().unwrap(), free_port(address));
        let (server, certificate) = server_endpoint(local, obfuscated).await;
        let echo = tokio::spawn(echo(server));
        let conn = dial(local, None).await.unwrap();
        let rules = iptables_rules();
        assert!(
            rules
                .iter()
                .any(|rule| rule.contains(&format!("--dport {}", local.port()))),
            "{rules:?}"
        );
        let codec = obfuscated.then(|| PacketCodec::xplus(KEY));
        let client = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            Box::new(QuicSocket::new(conn, codec)),
            Arc::new(TokioRuntime),
        )
        .unwrap();
        exchange(&client, local, &certificate).await;
        client.wait_idle().await;
        drop(client);
        echo.await.unwrap();
        // Closing both ends removes the rules each of them added.
        for _ in 0..100 {
            if iptables_rules()
                .iter()
                .all(|rule| !rule.contains(&local.port().to_string()))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            iptables_rules()
                .iter()
                .all(|rule| !rule.contains(&local.port().to_string())),
            "{:?}",
            iptables_rules()
        );
        println!("{local}: Rust FakeTCP client and listener passed (xplus={obfuscated})");
    }
}

#[tokio::test]
#[ignore = "requires CAP_NET_RAW and MAHORO_HYSTERIA_UDP_PEER, e.g. under unshare --user --map-root-user --net"]
async fn rust_dial_exchanges_with_the_pinned_go_listener() {
    for (address, mode) in [("127.0.0.1", "faketcp"), ("::1", "faketcp-xplus")] {
        let port = free_port(address);
        let bind = SocketAddr::new(address.parse().unwrap(), port).to_string();
        let mut peer = GoPeer::start(&bind, mode, "transport");
        timeout(Duration::from_secs(10), async {
            let (endpoint, connection) = peer.connect(&bind, mode).await;
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            let payload = pattern();
            let ((), reply) = tokio::join!(
                async {
                    send.write_all(&payload).await.unwrap();
                    send.finish().unwrap();
                },
                async { recv.read_to_end(payload.len()).await.unwrap() },
            );
            assert_eq!(reply, payload);
            let datagram = Bytes::copy_from_slice(&payload[..1024]);
            connection.send_datagram(datagram.clone()).unwrap();
            assert_eq!(connection.read_datagram().await.unwrap(), datagram);
            connection.close(0u32.into(), b"finished");
            endpoint.wait_idle().await;
        })
        .await
        .unwrap();
        peer.wait();
        println!("{bind}: Rust FakeTCP client and pinned Go listener passed ({mode})");
    }
}

#[tokio::test]
#[ignore = "requires CAP_NET_RAW and MAHORO_HYSTERIA_UDP_PEER, e.g. under unshare --user --map-root-user --net"]
async fn pinned_go_dial_exchanges_with_rust_listener() {
    let executable = std::env::var_os("MAHORO_HYSTERIA_UDP_PEER").unwrap();
    for (address, mode) in [("127.0.0.1", "faketcp-xplus"), ("::1", "faketcp")] {
        let local = SocketAddr::new(address.parse().unwrap(), free_port(address));
        let (server, certificate) = server_endpoint(local, mode == "faketcp-xplus").await;
        let echo = tokio::spawn(echo(server));
        let output = tokio::task::spawn_blocking({
            let executable = executable.clone();
            move || {
                Command::new(executable)
                    .args([
                        "faketcp-client",
                        &local.to_string(),
                        mode,
                        &hex::encode(certificate),
                    ])
                    .stderr(Stdio::inherit())
                    .output()
                    .unwrap()
            }
        })
        .await
        .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"ok\n");
        timeout(Duration::from_secs(5), echo)
            .await
            .unwrap()
            .unwrap();
        println!("{local}: pinned Go FakeTCP client and Rust listener passed ({mode})");
    }
}

fn pattern() -> Vec<u8> {
    (0_u32..128 * 1024)
        .map(|index| (index ^ (index >> 8)) as u8)
        .collect()
}

fn free_port(address: &str) -> u16 {
    std::net::TcpListener::bind((address, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn iptables_rules() -> Vec<String> {
    ["iptables", "ip6tables"]
        .into_iter()
        .flat_map(|command| {
            let output = Command::new(command)
                .args(["-S", "OUTPUT"])
                .output()
                .unwrap();
            String::from_utf8(output.stdout)
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|rule| rule.starts_with("-A"))
        .collect()
}

async fn server_endpoint(local: SocketAddr, obfuscated: bool) -> (Endpoint, Vec<u8>) {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let der = certificate.cert.der().to_vec();
    let key = PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(mihomo_quic_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone().into()], key.into())
        .unwrap();
    tls.alpn_protocols = vec![b"hysteria".to_vec()];
    let config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    let conn = listen(local).await.unwrap();
    let codec = obfuscated.then(|| PacketCodec::xplus(KEY));
    let endpoint = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        Some(config),
        Box::new(QuicSocket::new(conn, codec)),
        Arc::new(TokioRuntime),
    )
    .unwrap();
    (endpoint, der)
}

async fn echo(server: Endpoint) {
    let connection = server.accept().await.unwrap().await.unwrap();
    let (mut send, mut recv) = connection.accept_bi().await.unwrap();
    let data = recv.read_to_end(256 * 1024).await.unwrap();
    assert_eq!(data, pattern());
    send.write_all(&data).await.unwrap();
    send.finish().unwrap();
    let datagram = connection.read_datagram().await.unwrap();
    connection.send_datagram(datagram).unwrap();
    let _ = connection.closed().await;
    server.wait_idle().await;
}

async fn exchange(client: &Endpoint, server: SocketAddr, certificate: &[u8]) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.to_vec().into()).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(mihomo_quic_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"hysteria".to_vec()];
    let config = quinn_jls::ClientConfig::new(Arc::new(
        quinn_jls::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    ));
    timeout(Duration::from_secs(10), async {
        let connection = client
            .connect_with(config, server, "localhost")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        let payload = pattern();
        let ((), reply) = tokio::join!(
            async {
                send.write_all(&payload).await.unwrap();
                send.finish().unwrap();
            },
            async { recv.read_to_end(payload.len()).await.unwrap() },
        );
        assert_eq!(reply, payload);
        let datagram = Bytes::copy_from_slice(&payload[..1024]);
        connection.send_datagram(datagram.clone()).unwrap();
        assert_eq!(connection.read_datagram().await.unwrap(), datagram);
        connection.close(0u32.into(), b"finished");
    })
    .await
    .unwrap();
}
