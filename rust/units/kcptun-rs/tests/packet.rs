use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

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
    fn start(executable: &std::ffi::OsStr, mode: &str, length: usize) -> Self {
        let mut child = Command::new(executable)
            .args(["echo", mode, &length.to_string()])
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
        let mut peer = GoPeer::start(&executable, mode, payload.len());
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
