use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use kcptun_rs::carrier::PacketSession;
use kcptun_rs::fec::{DATA_OVERHEAD, Packet as FecPacket, Shard};
use kcptun_rs::packet::PlaintextEnvelope;
use kcptun_rs::session::Session;
use kcptun_rs::wire::{Command as SegmentCommand, HEADER_LEN, Segment};
use serde::Deserialize;

const CONVERSATION: u32 = 0xf172_a93c;

#[derive(Deserialize)]
struct PacketCase {
    mode: String,
    udp_mtu: u16,
    payload: String,
    packets: Vec<String>,
}

fn decode_hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    (0..value.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&value[offset..offset + 2], 16).unwrap())
        .collect()
}

#[test]
fn plaintext_envelopes_match_pinned_go_packets_and_mtu() {
    let vectors = env::var_os("KCPTUN_GO_PACKET_VECTORS").map_or_else(
        || include_str!("packet-vectors.json").to_owned(),
        |path| fs::read_to_string(path).expect("read live pinned Go packet vectors"),
    );
    let vectors: Vec<PacketCase> = serde_json::from_str(&vectors).unwrap();
    assert_eq!(vectors.len(), 6);
    let mut generated_nonces = HashSet::new();
    for case in vectors {
        let envelope = PlaintextEnvelope::from_crypt(&case.mode).unwrap();
        let payload = decode_hex(&case.payload);
        let maximum_payload = usize::from(envelope.kcp_mtu(case.udp_mtu).unwrap()) - HEADER_LEN;
        assert_eq!(case.packets.len(), payload.len().div_ceil(maximum_payload));
        let mut rebuilt_payload = Vec::new();
        for (sequence, wire) in case.packets.into_iter().enumerate() {
            let wire = decode_hex(&wire);
            let datagram = envelope.decode(&wire).expect("decode pinned Go envelope");
            let mut remaining = datagram;
            let segment = Segment::decode(&mut remaining).expect("decode pinned Go KCP segment");
            assert!(remaining.is_empty());
            assert_eq!(segment.conversation, CONVERSATION);
            assert_eq!(segment.command, SegmentCommand::Push);
            assert_eq!(segment.fragment, 0);
            assert_eq!(segment.sequence, sequence as u32);
            let payload_size = maximum_payload.min(payload.len() - rebuilt_payload.len());
            assert_eq!(
                segment.payload.len(),
                payload_size,
                "{} MTU {}",
                case.mode,
                case.udp_mtu
            );
            assert_eq!(wire.len(), HEADER_LEN + payload_size + envelope.overhead());
            rebuilt_payload.extend_from_slice(segment.payload);

            let mut encoded = Vec::new();
            envelope.encode(datagram, &mut encoded).unwrap();
            assert_eq!(envelope.decode(&encoded), Some(datagram));
            if envelope == PlaintextEnvelope::None {
                let nonce = <[u8; 16]>::try_from(&encoded[..16]).unwrap();
                assert!(generated_nonces.insert(nonce));
                // Keep the fixture's nonce when comparing the Go and Rust wire bytes.
                encoded[..16].copy_from_slice(&wire[..16]);
            }
            assert_eq!(encoded, wire, "{} MTU {}", case.mode, case.udp_mtu);
        }
        assert_eq!(rebuilt_payload, payload);
    }
}

struct GoPeer {
    child: Child,
    output: BufReader<ChildStdout>,
}

impl GoPeer {
    fn start(executable: &std::ffi::OsStr, mode: &str, length: usize, fec: bool) -> Self {
        let mut command = Command::new(executable);
        command.args(["echo", mode, &length.to_string()]);
        if fec {
            command.arg("fec");
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start pinned Go packet peer");
        let output = BufReader::new(child.stdout.take().unwrap());
        Self { child, output }
    }

    fn next_line(&mut self) -> String {
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        line.trim_end().to_owned()
    }

    fn finish(&mut self) {
        drop(self.child.stdin.take());
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for GoPeer {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
#[ignore = "requires the pinned Go packet peer; see README.md"]
fn pinned_go_transfers_plaintext_packets_with_both_envelopes() {
    let executable = env::var_os("KCPTUN_GO_PACKET_PEER").expect("set KCPTUN_GO_PACKET_PEER");
    let payload: Vec<_> = (0usize..5918)
        .map(|index| (index * 73 + index / 16) as u8)
        .collect();
    for mode in ["null", "none"] {
        let envelope = PlaintextEnvelope::from_crypt(mode).unwrap();
        let mut peer = GoPeer::start(&executable, mode, payload.len(), false);
        let target: SocketAddr = peer.next_line().parse().expect("Go loopback UDP address");
        assert!(target.ip().is_loopback());
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(target).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        let mut session = Session::new(CONVERSATION, envelope.kcp_mtu(128).unwrap(), 4, 4).unwrap();
        let started = Instant::now();
        let mut queued = 0;
        let mut received = Vec::new();
        let mut encoded = Vec::new();
        let mut input = [0; 1500];
        let mut read = [0; 256];
        while started.elapsed() < Duration::from_secs(4) {
            queued += session.write(&payload[queued..]);
            let now = started.elapsed().as_millis() as u32;
            for datagram in session.flush(now) {
                encoded.clear();
                envelope.encode(&datagram, &mut encoded).unwrap();
                assert!(encoded.len() <= 128);
                socket.send(&encoded).unwrap();
            }
            if received.len() == payload.len() && session.pending_segments() == 0 {
                break;
            }
            match socket.recv(&mut input) {
                Ok(size) => {
                    let datagram = envelope.decode(&input[..size]).expect("Go envelope");
                    let arrival = started.elapsed().as_millis() as u32;
                    session.input(arrival, datagram).unwrap();
                    let size = session.read(&mut read);
                    received.extend_from_slice(&read[..size]);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => panic!("read loopback UDP: {error}"),
            }
        }
        assert_eq!(queued, payload.len(), "{mode}");
        assert_eq!(received.len(), payload.len(), "{mode}");
        assert_eq!(received, payload, "{mode}");
        assert_eq!(session.pending_segments(), 0, "{mode}");
        assert_eq!(peer.next_line(), "echoed");
        peer.finish();
    }
}

#[test]
fn packet_pipeline_reserves_all_headers_inside_the_clamped_udp_mtu() {
    for envelope in [PlaintextEnvelope::Null, PlaintextEnvelope::None] {
        for fec in [None, Some((3, 2))] {
            let mut pipeline = PacketSession::new(CONVERSATION, 1600, 4, 4, envelope, fec).unwrap();
            assert_eq!(pipeline.write(&[7; 3000]), 3000);
            let wire = pipeline.flush(0).unwrap();
            assert!(wire.iter().all(|packet| packet.len() <= 1500));
            assert_eq!(wire[0].len(), 1500);
            let body = envelope.decode(&wire[0]).unwrap();
            let mut datagram = if fec.is_some() {
                let Shard::Data(datagram) = FecPacket::decode(body).unwrap().shard else {
                    panic!("expected a data shard");
                };
                datagram
            } else {
                body
            };
            let expected = 1500
                - envelope.overhead()
                - HEADER_LEN
                - if fec.is_some() {
                    usize::from(DATA_OVERHEAD)
                } else {
                    0
                };
            assert_eq!(
                Segment::decode(&mut datagram).unwrap().payload.len(),
                expected
            );
            assert!(datagram.is_empty());
        }
    }
}

#[test]
fn packet_pipeline_flushes_original_ack_before_the_recovered_ack_and_parity() {
    let envelope = PlaintextEnvelope::None;
    let mut sender = PacketSession::new(CONVERSATION, 128, 4, 4, envelope, Some((3, 2))).unwrap();
    let mut receiver = PacketSession::new(CONVERSATION, 128, 4, 4, envelope, Some((3, 2))).unwrap();
    receiver.set_ack_no_delay(true);
    let expected: Vec<_> = (0usize..213)
        .map(|index| (index * 73 + index / 16) as u8)
        .collect();
    assert_eq!(sender.write(&expected), expected.len());
    let packets = sender.flush(0).unwrap();
    assert_eq!(packets.len(), 5);
    let first_ack = receiver.input(1, &packets[0]).unwrap();
    assert_eq!(first_ack.len(), 1);
    assert!(receiver.input(2, &packets[3]).unwrap().is_empty());
    let acks = receiver.input(3, &packets[2]).unwrap();
    assert_eq!(acks.len(), 4);
    for (index, packet) in acks.iter().enumerate() {
        let packet = FecPacket::decode(envelope.decode(packet).unwrap()).unwrap();
        assert_eq!(packet.sequence, index as u32 + 1);
        match packet.shard {
            Shard::Data(mut datagram) => {
                let ack = Segment::decode(&mut datagram).unwrap();
                assert_eq!(ack.command, SegmentCommand::Ack);
                assert_eq!((ack.sequence, ack.unacknowledged), [(2, 1), (1, 3)][index]);
                assert!(datagram.is_empty());
            }
            Shard::Parity(_) => assert!(index >= 2),
        }
    }
    let mut received = [0; 213];
    assert_eq!(receiver.read(&mut received), received.len());
    assert_eq!(received.as_slice(), expected);
}

fn send_wire(socket: &UdpSocket, packet: &[u8]) {
    assert!(packet.len() <= 128);
    assert_eq!(socket.send(packet).unwrap(), packet.len());
}

fn carries_first_push(envelope: PlaintextEnvelope, packet: &[u8]) -> bool {
    let packet = FecPacket::decode(envelope.decode(packet).unwrap()).unwrap();
    let Shard::Data(mut datagram) = packet.shard else {
        return false;
    };
    std::iter::from_fn(|| Segment::decode(&mut datagram))
        .any(|segment| segment.command == SegmentCommand::Push && segment.sequence == 0)
}

#[test]
#[ignore = "requires the pinned Go packet peer; see README.md"]
fn pinned_go_packet_pipeline_covers_both_envelopes_and_optional_fec() {
    let executable = env::var_os("KCPTUN_GO_PACKET_PEER").expect("set KCPTUN_GO_PACKET_PEER");
    for (mode, fec, loss) in [
        ("null", false, false),
        ("none", false, false),
        ("null", true, false),
        ("none", true, false),
        ("none", true, true),
    ] {
        let envelope = PlaintextEnvelope::from_crypt(mode).unwrap();
        let length = if loss { 213 } else { 497 };
        let payload: Vec<_> = (0..length)
            .map(|index| (index * 73 + index / 16) as u8)
            .collect();
        let mut peer = GoPeer::start(&executable, mode, payload.len(), fec);
        let target: SocketAddr = peer.next_line().parse().expect("Go loopback UDP address");
        assert!(target.ip().is_loopback());
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(target).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        let mut pipeline =
            PacketSession::new(CONVERSATION, 128, 4, 4, envelope, fec.then_some((3, 2))).unwrap();
        pipeline.set_ack_no_delay(true);
        let mut queued = pipeline.write(&payload);
        let initial = pipeline.flush(0).unwrap();
        assert_eq!(initial[0].len(), 128);
        if loss {
            assert_eq!(initial.len(), 5);
            // Send parity before the last surviving data shard so Go recovers before any KCP retry.
            for index in [0, 3, 2, 4] {
                send_wire(&socket, &initial[index]);
            }
        } else {
            for packet in initial {
                send_wire(&socket, &packet);
            }
        }

        let started = Instant::now();
        let mut withheld = false;
        let mut received = Vec::new();
        let mut wire = [0; 1500];
        let mut read = [0; 256];
        while started.elapsed() < Duration::from_secs(4) {
            match socket.recv(&mut wire) {
                Ok(size) => {
                    let packet = &wire[..size];
                    if loss && carries_first_push(envelope, packet) {
                        if !withheld {
                            withheld = true;
                            continue;
                        }
                        assert!(
                            !received.is_empty(),
                            "Go retransmitted before Rust recovered the withheld shard"
                        );
                    }
                    let now = started.elapsed().as_millis() as u64;
                    for packet in pipeline.input(now, packet).unwrap() {
                        send_wire(&socket, &packet);
                    }
                    let size = pipeline.read(&mut read);
                    received.extend_from_slice(&read[..size]);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => panic!("read loopback UDP: {error}"),
            }
            if received.len() == payload.len() && pipeline.pending_segments() == 0 {
                break;
            }
            queued += pipeline.write(&payload[queued..]);
            for packet in pipeline
                .flush(started.elapsed().as_millis() as u64)
                .unwrap()
            {
                send_wire(&socket, &packet);
            }
        }
        let case = format!("{mode}, FEC {fec}, loss {loss}");
        assert_eq!(withheld, loss, "{case}");
        assert_eq!(queued, payload.len(), "{case}");
        assert_eq!(received, payload, "{case}");
        assert_eq!(pipeline.pending_segments(), 0, "{case}");
        let reply = peer.next_line();
        if fec {
            assert_eq!(reply, format!("echoed {}", u8::from(loss)), "{case}");
        } else {
            assert_eq!(reply, "echoed", "{case}");
        }
        peer.finish();
    }
}
