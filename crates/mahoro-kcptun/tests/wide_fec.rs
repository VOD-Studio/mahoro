use std::{
    collections::BTreeMap,
    env,
    net::SocketAddr,
    num::NonZeroUsize,
    process::{Command, Stdio},
    time::Duration,
};

use mahoro_kcptun::carrier::{PacketSession, effective_fec_shards, effective_udp_mtu};
use mahoro_kcptun::fec::{Packet, Sender, Shard};
use mahoro_kcptun::packet::PacketEnvelope;
use mahoro_kcptun::udp::{KcpListener, KcpStream, UdpStreamOptions};
use serde::Deserialize;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UdpSocket,
    process::Command as TokioCommand,
    time::timeout,
};

const CONVERSATION: u32 = 0x862c_0150;
const KEY: &[u8] = b"ordinary wide FEC fixture";
const STREAM_LEN: usize = 52_118;
const STREAM_MTU: u16 = 162;
const STREAM_FEC: (usize, usize) = (254, 3);

fn live_peer() -> TokioCommand {
    let executable = env::var_os("KCPTUN_GO_WIDE_FEC_PEER").unwrap();
    let mut command = TokioCommand::new(executable);
    command.kill_on_drop(true);
    command
}

fn stream_payload() -> Vec<u8> {
    (0..STREAM_LEN)
        .map(|index| ((index * 53 + index / 173 + 34) % 251) as u8)
        .collect()
}

fn wire_options() -> UdpStreamOptions {
    UdpStreamOptions {
        update_interval: Duration::from_millis(10),
        ..UdpStreamOptions::default()
    }
}

fn packet_session(conversation: u32, envelope: PacketEnvelope) -> PacketSession {
    let mut session = PacketSession::new(
        conversation,
        STREAM_MTU,
        1024,
        1024,
        envelope,
        Some(STREAM_FEC),
    )
    .unwrap();
    session.tune_retransmission(true, 10, 2);
    session.set_ack_no_delay(true);
    session
}

fn verify_report(report: &str) {
    let [delivered, go_parity, rust_parity, recovered, decoded_parity]: [usize; 5] = report
        .split_whitespace()
        .map(|item| item.parse().unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    assert_eq!(delivered, STREAM_LEN);
    assert!(go_parity >= 3 && rust_parity >= 3, "{report}");
    assert_eq!((recovered, decoded_parity), (0, 0), "{report}");
    println!(
        "{delivered} bytes, parity sent by Go {go_parity} and Rust {rust_parity}, Go recovered {recovered}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs KCPTUN_GO_WIDE_FEC_PEER built against the pinned Go source"]
async fn pinned_wide_go_client_and_native_listener_echo_originals_in_both_directions() {
    timeout(Duration::from_secs(8), async {
        let envelope = PacketEnvelope::from_crypt("aes-128-gcm", KEY).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut listener = KcpListener::start(
            socket,
            envelope,
            NonZeroUsize::new(1).unwrap(),
            wire_options(),
            |conversation, envelope| Ok(packet_session(conversation, envelope)),
        )
        .unwrap();
        let child = live_peer()
            .args(["client", &listener.local_addr().to_string()])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (mut stream, address) = listener.accept().await.unwrap();
        assert!(address.ip().is_loopback());
        let mut echoed = vec![0; STREAM_LEN];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, stream_payload());
        stream.write_all(&echoed).await.unwrap();
        stream.flush().await.unwrap();
        let result = child.wait_with_output().await.unwrap();
        assert!(result.status.success());
        verify_report(std::str::from_utf8(&result.stdout).unwrap());
        listener.close().await.unwrap();
    })
    .await
    .expect("wide KCP listener loopback stalled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs KCPTUN_GO_WIDE_FEC_PEER built against the pinned Go source"]
async fn native_wide_client_and_pinned_go_listener_echo_originals_in_both_directions() {
    timeout(Duration::from_secs(8), async {
        let mut child = live_peer()
            .arg("server")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut reports = BufReader::new(child.stdout.take().unwrap()).lines();
        let address: SocketAddr = reports.next_line().await.unwrap().unwrap().parse().unwrap();
        assert!(address.ip().is_loopback());
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(address).await.unwrap();
        let envelope = PacketEnvelope::from_crypt("aes-128-gcm", KEY).unwrap();
        let mut stream = KcpStream::start(
            socket,
            packet_session(CONVERSATION, envelope),
            wire_options(),
        )
        .unwrap();
        let payload = stream_payload();
        stream.write_all(&payload).await.unwrap();
        let mut echoed = vec![0; STREAM_LEN];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        drop(child.stdin.take());
        verify_report(&reports.next_line().await.unwrap().unwrap());
        assert!(child.wait().await.unwrap().success());
    })
    .await
    .expect("wide KCP connected loopback stalled");
}

#[derive(Deserialize)]
struct Probe {
    mtu: usize,
    data: usize,
    parity: usize,
    delivered: usize,
    fec_errors: u64,
    fec_recovered: u64,
    fec_parity_received: u64,
    packets: Vec<Captured>,
}

#[derive(Deserialize)]
struct Captured {
    sequence: u32,
    kind: u16,
    body: String,
}

fn decode_hex(encoded: &str) -> Vec<u8> {
    encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
#[ignore = "needs KCPTUN_GO_WIDE_FEC_PEER built against the pinned Go source"]
fn pinned_go_wide_groups_match_native_parity_and_skip_unaligned_widths() {
    let executable = env::var_os("KCPTUN_GO_WIDE_FEC_PEER").unwrap();
    let result = Command::new(executable).output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let probes: Vec<Probe> = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(probes.len(), 6);
    for (probe, expected_profile) in probes.into_iter().zip([
        (254, 3, 162),
        (254, 3, 163),
        (252, 5, 98),
        (1022, 3, 98),
        (1022, 3, 99),
        (2045, 3, 98),
    ]) {
        assert_eq!((probe.data, probe.parity, probe.mtu), expected_profile);
        assert_eq!(probe.delivered, 2 * probe.data * (probe.mtu - 60) + 302);
        assert_eq!(probe.fec_recovered, 0);
        assert_eq!(probe.fec_parity_received, 0);
        let group_width = (probe.data + probe.parity) as u32;
        let capture: BTreeMap<_, _> = probe
            .packets
            .into_iter()
            .map(|packet| (packet.sequence, packet))
            .collect();
        let mut sender =
            Sender::with_datagram_limit(probe.data, probe.parity, probe.mtu - 36).unwrap();
        let aligned = (probe.mtu - 34).is_multiple_of(64);
        if !aligned {
            assert!(probe.fec_errors >= 2);
        }
        for sequence in 0..2 * group_width + 1 {
            let index = sequence % group_width;
            if index >= probe.data as u32 {
                continue;
            }
            let original = &capture[&sequence];
            assert_eq!(original.kind, 0xf1);
            let body = decode_hex(&original.body);
            assert_eq!(
                u16::from_le_bytes(body[..2].try_into().unwrap()) as usize,
                body.len()
            );
            let encoded = sender.push(u64::from(sequence), &body[2..]).unwrap();
            assert_eq!(
                Packet::decode(&encoded.data).unwrap(),
                Packet {
                    sequence,
                    shard: Shard::Data(&body[2..]),
                }
            );
            let complete = index == probe.data as u32 - 1;
            let parity = if complete && aligned { probe.parity } else { 0 };
            assert_eq!(encoded.parity.len(), parity);
            if complete && !aligned {
                assert!(
                    (sequence + 1..sequence + 1 + probe.parity as u32)
                        .all(|reserved| !capture.contains_key(&reserved))
                );
            }
            for (index, packet) in encoded.parity.iter().enumerate() {
                let sequence = sequence + 1 + index as u32;
                let captured = &capture[&sequence];
                assert_eq!(captured.kind, 0xf2);
                assert_eq!(
                    Packet::decode(packet).unwrap(),
                    Packet {
                        sequence,
                        shard: Shard::Parity(&decode_hex(&captured.body)),
                    }
                );
            }
        }
    }
}

#[test]
fn wide_groups_use_the_pinned_shard_limit_independent_of_the_carrier_mtu() {
    for (data, parity, datagram_limit, supported) in [
        (1022, 3, 62, true),
        (2045, 3, 62, true),
        (2045, 3, 1492, true),
        (2045, 3, 61, true),
        (3, 1024, 62, true),
        (32_000, 3, 62, true),
        (65_535, 1, 1492, true),
        (1, 65_535, 1492, true),
        (65_536, 1, 62, false),
        (1, 65_536, 62, false),
        (usize::MAX, 1, 62, false),
        (0, 256, 62, false),
        (257, 0, 62, false),
        (1022, 3, 1493, false),
        (1022, 3, 23, false),
    ] {
        assert_eq!(
            Sender::with_datagram_limit(data, parity, datagram_limit).is_ok(),
            supported,
            "{data}+{parity} with {datagram_limit} bytes"
        );
    }

    let envelope = PacketEnvelope::from_crypt("aes-128-gcm", b"ordinary wide FEC fixture").unwrap();
    let fec = Some((2045, 3));
    assert!(PacketSession::new(0x862c_0150, 98, 1024, 1024, envelope.clone(), fec).is_ok());
    assert!(PacketSession::new(0x862c_0150, 1500, 1024, 1024, envelope, fec).is_ok());
}

#[test]
fn configured_fec_sizes_allow_the_full_pinned_range_at_each_effective_mtu() {
    let crypt = "aes-128-gcm";
    let envelope = PacketEnvelope::from_crypt(crypt, KEY).unwrap();
    assert_eq!(effective_fec_shards(crypt, 85, 10, 3), None);
    for (requested_mtu, expected_mtu, data, parity, supported) in [
        (1350, 1350, 10, 3, true),
        (98, 98, 1022, 3, true),
        (99, 99, 1022, 3, true),
        (98, 98, 2045, 3, true),
        (99, 99, 2045, 3, true),
        (1500, 1500, 2045, 3, true),
        (85, 1400, 2045, 3, true),
        (98, 98, 3, 1024, true),
        (1500, 1500, 65_532, 4, true),
        (98, 98, 65_532, 5, false),
    ] {
        let udp_mtu = effective_udp_mtu(crypt, requested_mtu, true).unwrap();
        assert_eq!(udp_mtu, expected_mtu);
        let ratio = effective_fec_shards(crypt, udp_mtu, data, parity);
        let configured = (data as usize, parity as usize);
        assert_eq!(ratio, supported.then_some(configured));
        assert_eq!(
            PacketSession::new(
                CONVERSATION,
                udp_mtu,
                32,
                32,
                envelope.clone(),
                Some(configured)
            )
            .is_ok(),
            supported
        );
    }
}

#[test]
#[ignore = "needs KCPTUN_GO_WIDE_FEC_PEER built against the pinned Go source"]
fn streaming_leopard_matches_every_pinned_parity_byte_through_65536_shards() {
    let result = Command::new(env::var_os("KCPTUN_GO_WIDE_FEC_PEER").unwrap())
        .arg("large-groups")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let mut expected = result.stdout.as_slice();
    for (data, parity, width) in [
        (2045, 3, 1408),
        (4095, 1025, 128),
        (3, 1024, 64),
        (65_535, 1, 64),
        (65_532, 4, 64),
        (32_768, 32_768, 64),
    ] {
        let mut sender = Sender::with_datagram_limit(data, parity, width - 2).unwrap();
        for i in 0..data {
            let size = width - i * 7 % 31;
            let datagram: Vec<_> = (2..size)
                .map(|j| ((i * 53 + i / 173 + j * 11 + 34) % 251) as u8)
                .collect();
            let encoded = sender.push(i as u64, &datagram).unwrap();
            assert_eq!(Packet::decode(&encoded.data).unwrap().sequence, i as u32);
            if i + 1 < data {
                assert!(encoded.parity.is_empty());
                continue;
            }
            assert_eq!(encoded.parity.len(), parity);
            for (index, packet) in encoded.parity.iter().enumerate() {
                let (body, rest) = expected.split_at(width);
                assert_eq!(
                    Packet::decode(packet),
                    Some(Packet {
                        sequence: (data + index) as u32,
                        shard: Shard::Parity(body),
                    }),
                    "{data}+{parity} at width {width}, parity shard {index}"
                );
                expected = rest;
            }
        }
    }
    assert!(expected.is_empty());
}
