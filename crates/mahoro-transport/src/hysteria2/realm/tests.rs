use std::io::{BufRead, BufReader, Read};
use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Stdio};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout};

use super::punch::{MAX_WIRE, candidates};
use super::*;

const METADATA: PunchMetadata = PunchMetadata {
    nonce: [0x31; 16],
    key: [0xa2; 32],
};
const FAMILIES: [(&str, &str); 2] = [
    ("127.0.0.1:0", "198.51.100.23:54321"),
    ("[::1]:0", "[2001:db8:1::9]:10234"),
];

fn peer() -> Command {
    Command::new(std::env::var_os("MAHORO_HYSTERIA_REALM_PEER").expect("Go Realm peer executable"))
}

#[tokio::test]
async fn resolves_stun_servers_in_order_and_keeps_the_requested_family() {
    let result = resolve_stun_servers(
        &[
            "stun.example".to_owned(),
            "[::1]:1337".to_owned(),
            "[::ffff:127.0.0.1]:123".to_owned(),
        ],
        true,
        false,
        |host, ipv4, ipv6| async move {
            assert_eq!(host, "stun.example");
            assert!(ipv4 && !ipv6);
            Ok(vec!["203.0.113.2".parse().unwrap(), "::1".parse().unwrap()])
        },
    )
    .await
    .unwrap();
    assert_eq!(
        result,
        [
            "203.0.113.2:3478".parse().unwrap(),
            "127.0.0.1:123".parse().unwrap()
        ]
    );
}

#[test]
fn expands_only_close_ipv4_port_groups_and_keeps_existing_candidates_first() {
    let initial = [
        "127.0.0.1:65531",
        "127.0.0.1:65534",
        "127.0.0.2:10",
        "127.0.0.2:20",
        "[::1]:10",
        "[::1]:12",
    ]
    .map(|addr| addr.parse::<SocketAddr>().unwrap());
    let mut peers = initial.to_vec();
    peers.push("127.0.0.1:0".parse().unwrap());
    peers.push(initial[0]);
    let result = candidates(&peers);
    assert_eq!(&result[..initial.len()], &initial);
    assert_eq!(
        result[initial.len()..],
        ["127.0.0.1:65532", "127.0.0.1:65533", "127.0.0.1:65535"]
            .map(|addr| addr.parse::<SocketAddr>().unwrap())
    );
}

#[test]
#[ignore = "requires the pinned Go probe in MAHORO_HYSTERIA_REALM_PEER"]
fn realm_punch_packets_round_trip_with_fixed_go() {
    let nonce = hex::encode(METADATA.nonce);
    let key = hex::encode(METADATA.key);
    let output = peer().args(["encode", &nonce, &key]).output().unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    let native_input = String::from_utf8(output.stdout).unwrap();
    for (wire, kind) in native_input.lines().zip([PunchType::Hello, PunchType::Ack]) {
        let wire = hex::decode(wire).unwrap();
        assert_eq!(METADATA.decode(&wire), Some(kind));
        let other = PunchMetadata {
            nonce: [0; 16],
            ..METADATA
        };
        assert_eq!(other.decode(&wire), None);
        assert_eq!(METADATA.decode(&wire[..32]), None);
    }
    assert_eq!(native_input.lines().count(), 2);
    let mut buffer = [0; MAX_WIRE];
    let hello = hex::encode(METADATA.encode(PunchType::Hello, &mut buffer));
    let ack = hex::encode(METADATA.encode(PunchType::Ack, &mut buffer));
    let output = peer()
        .args(["decode", &nonce, &key, &hello, &ack])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(output.stdout, b"1\n2\n");
}

#[tokio::test]
#[ignore = "requires the pinned Go probe in MAHORO_HYSTERIA_REALM_PEER"]
async fn realm_punch_finds_the_same_peer_on_each_bound_socket() {
    for (bind, _) in FAMILIES {
        let socket = UdpSocket::bind(bind).await.unwrap();
        let local = socket.local_addr().unwrap();
        let mut go = peer()
            .args([
                "punch",
                bind,
                &local.to_string(),
                &hex::encode(METADATA.nonce),
                &hex::encode(METADATA.key),
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = BufReader::new(go.stdout.take().unwrap());
        let mut address = String::new();
        output.read_line(&mut address).unwrap();
        let remote = address.trim().parse().unwrap();
        let result = punch(&socket, &[remote], METADATA).await.unwrap();
        assert_eq!(result.peer, remote);
        let mut reply = String::new();
        output.read_to_string(&mut reply).unwrap();
        assert!(go.wait().unwrap().success());
        let (remote_result, kind) = reply.trim().split_once(' ').unwrap();
        assert_eq!(remote_result, local.to_string());
        assert!(matches!(kind, "1" | "2"));
    }
}

#[tokio::test]
#[ignore = "requires the pinned Go probe in MAHORO_HYSTERIA_REALM_PEER"]
async fn realm_stun_retries_transactions_and_matches_go_mapped_addresses() {
    for (bind, expected) in FAMILIES {
        let expected = expected.parse::<SocketAddr>().unwrap();
        for native in [false, true] {
            let first = UdpSocket::bind(bind).await.unwrap();
            let second = UdpSocket::bind(bind).await.unwrap();
            let targets = [first.local_addr().unwrap(), second.local_addr().unwrap()];
            timeout(Duration::from_secs(9), async {
                let discover = async {
                    if native {
                        let socket = UdpSocket::bind(bind).await.unwrap();
                        assert_eq!(
                            super::discover(&socket, &targets).await.unwrap(),
                            [expected]
                        );
                    } else {
                        let output = tokio::task::spawn_blocking(move || {
                            peer()
                                .args([
                                    "stun",
                                    bind,
                                    &targets[0].to_string(),
                                    &targets[1].to_string(),
                                ])
                                .output()
                                .unwrap()
                        })
                        .await
                        .unwrap();
                        assert!(output.status.success(), "{:?}", output.stderr);
                        assert_eq!(
                            String::from_utf8(output.stdout).unwrap().trim(),
                            format!("[\"{expected}\"]")
                        );
                    }
                };
                tokio::join!(
                    discover,
                    reply_to_stun(first, expected, true),
                    reply_to_stun(second, expected, false)
                );
            })
            .await
            .unwrap();
        }
    }
}

pub(in crate::hysteria2) async fn exercise_listener(socket: &RealmSocket, destination: SocketAddr) {
    let bind = SocketAddr::new(destination.ip(), 0);
    let stun = UdpSocket::bind(bind).await.unwrap();
    let targets = [stun.local_addr().unwrap()];
    let punch_peer = |metadata: PunchMetadata| async move {
        let (mut go, mut output, remote) = tokio::task::spawn_blocking(move || {
            let mut go = peer()
                .args([
                    "punch",
                    &bind.to_string(),
                    &destination.to_string(),
                    &hex::encode(metadata.nonce),
                    &hex::encode(metadata.key),
                ])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut output = BufReader::new(go.stdout.take().unwrap());
            let mut address = String::new();
            output.read_line(&mut address).unwrap();
            (go, output, address.trim().parse::<SocketAddr>().unwrap())
        })
        .await
        .unwrap();
        let result = socket.respond(&[remote], metadata).await.unwrap();
        assert_eq!(result.peer, remote);
        let reply = tokio::task::spawn_blocking(move || {
            let mut reply = String::new();
            output.read_to_string(&mut reply).unwrap();
            assert!(go.wait().unwrap().success());
            reply
        })
        .await
        .unwrap();
        assert_eq!(
            reply.split_whitespace().next().unwrap(),
            destination.to_string()
        );
    };
    let (addresses, source, (), ()) = tokio::join!(
        socket.discover(&targets),
        reply_to_stun(stun, destination, true),
        punch_peer(METADATA),
        punch_peer(PunchMetadata {
            nonce: [0x49; 16],
            key: [0x63; 32]
        }),
    );
    assert_eq!(addresses.unwrap(), [destination]);
    assert_eq!(source, destination);
}

async fn reply_to_stun(socket: UdpSocket, mapped: SocketAddr, retry: bool) -> SocketAddr {
    let mut buffer = [0; 1500];
    let (len, addr) = socket.recv_from(&mut buffer).await.unwrap();
    let request: [u8; 20] = buffer[..len].try_into().unwrap();
    assert_eq!(request[..8], [0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
    let mut response = mapped_reply(request, mapped);
    if retry {
        response[8] ^= 1;
        socket.send_to(&response, addr).await.unwrap();
        response[8] ^= 1;
        let sent_at = Instant::now();
        let (len, source) = socket.recv_from(&mut buffer).await.unwrap();
        assert!(sent_at.elapsed() >= Duration::from_millis(400));
        assert_eq!(source, addr);
        assert_eq!(buffer[..len], request);
    }
    socket.send_to(&response, addr).await.unwrap();
    addr
}

fn mapped_reply(mut header: [u8; 20], mapped: SocketAddr) -> Vec<u8> {
    let (family, ip) = match mapped.ip() {
        IpAddr::V4(ip) => (1, ip.octets().to_vec()),
        IpAddr::V6(ip) => (2, ip.octets().to_vec()),
    };
    // An unknown attribute with alignment padding precedes XOR-MAPPED-ADDRESS.
    let mut attrs = vec![0x80, 0x22, 0, 3, b's', b't', b'n', 0];
    attrs.extend([0, 0x20, 0, 4 + ip.len() as u8, 0, family]);
    attrs.extend((mapped.port() ^ 0x2112).to_be_bytes());
    attrs.extend(
        ip.into_iter()
            .zip(&header[4..])
            .map(|(byte, mask)| byte ^ mask),
    );
    header[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
    header[2..4].copy_from_slice(&(attrs.len() as u16).to_be_bytes());
    [header.as_slice(), &attrs].concat()
}
