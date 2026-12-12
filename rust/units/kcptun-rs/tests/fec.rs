use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use kcptun_rs::fec::{DATA_OVERHEAD, GroupCodec, Packet, Recovered, Shard};
use kcptun_rs::session::Session;
use kcptun_rs::wire::{Command as SegmentCommand, Segment};
use serde::Deserialize;

const CONVERSATION: u32 = 0xf172_a93c;

#[derive(Deserialize)]
struct FecCase {
    data_shards: usize,
    parity_shards: usize,
    udp_mtu: usize,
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
fn systematic_fec_matches_go_group_bytes_and_recovers_each_single_loss() {
    let vectors = env::var_os("KCPTUN_GO_FEC_VECTORS").map_or_else(
        || include_str!("fec-vectors.json").to_owned(),
        |path| fs::read_to_string(path).expect("read live pinned Go FEC vectors"),
    );
    let vectors: Vec<FecCase> = serde_json::from_str(&vectors).unwrap();
    assert_eq!(vectors.len(), 3);
    let mut max_udp_packet = 0;
    let mut recovered_count = 0;
    for case in vectors {
        let code = GroupCodec::new(case.data_shards, case.parity_shards).unwrap();
        let total = case.data_shards + case.parity_shards;
        let packets: Vec<_> = case
            .packets
            .iter()
            .map(|packet| decode_hex(packet))
            .collect();
        assert_eq!(packets.len() % total, 0);
        let mut rebuilt = Vec::new();
        for (block_index, group) in packets.chunks_exact(total).enumerate() {
            let start = (block_index * total) as u32;
            let mut data = Vec::new();
            for (index, packet) in group.iter().enumerate() {
                assert!(packet.len() <= case.udp_mtu);
                max_udp_packet = max_udp_packet.max(packet.len());
                let packet = Packet::decode(packet).unwrap();
                assert_eq!(packet.sequence, start + index as u32);
                match packet.shard {
                    Shard::Data(datagram) => {
                        assert!(index < case.data_shards);
                        data.push(datagram);
                        let mut remaining = datagram;
                        let segment = Segment::decode(&mut remaining).unwrap();
                        assert_eq!(segment.conversation, CONVERSATION);
                        assert_eq!(segment.command, SegmentCommand::Push);
                        assert!(remaining.is_empty());
                        rebuilt.extend_from_slice(segment.payload);
                    }
                    Shard::Parity(_) => assert!(index >= case.data_shards),
                }
            }
            assert_eq!(code.encode(start, &data).unwrap(), group);
            let data_packets: Vec<_> = group[..case.data_shards]
                .iter()
                .map(Vec::as_slice)
                .collect();
            assert!(code.recover(&data_packets).unwrap().is_empty());

            for (lost, datagram) in data.iter().enumerate() {
                let parity = case.data_shards + lost % case.parity_shards;
                let mut remaining = vec![group[parity].as_slice()];
                remaining.extend(
                    data_packets
                        .iter()
                        .enumerate()
                        .filter_map(|(index, &packet)| (index != lost).then_some(packet)),
                );
                assert_eq!(
                    code.recover(&remaining).unwrap(),
                    vec![Recovered {
                        sequence: start + lost as u32,
                        datagram: datagram.to_vec(),
                    }]
                );
                recovered_count += 1;
            }
        }
        assert_eq!(rebuilt, decode_hex(&case.payload));
    }
    assert_eq!(max_udp_packet, 1500);
    assert_eq!(recovered_count, 19);
}

struct GoPeer {
    child: Child,
    output: BufReader<ChildStdout>,
}

impl GoPeer {
    fn start(executable: &std::ffi::OsStr, length: usize) -> Self {
        let mut child = Command::new(executable)
            .args(["echo", &length.to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start pinned Go FEC peer");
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
#[ignore = "requires the pinned Go FEC peer; see README.md"]
fn pinned_go_echoes_complete_and_one_loss_rust_fec_groups() {
    let executable = env::var_os("KCPTUN_GO_FEC_PEER").expect("set KCPTUN_GO_FEC_PEER");
    let code = GroupCodec::new(3, 2).unwrap();
    let payload: Vec<_> = (0usize..209)
        .map(|index| (index * 73 + index / 16) as u8)
        .collect();
    for drop_middle in [false, true] {
        let mut peer = GoPeer::start(&executable, payload.len());
        let target: SocketAddr = peer.next_line().parse().expect("Go loopback UDP address");
        assert!(target.ip().is_loopback());
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(target).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();

        let mut session = Session::new(CONVERSATION, 128 - DATA_OVERHEAD, 4, 4).unwrap();
        assert_eq!(session.write(&payload), payload.len());
        let datagrams = session.flush(0);
        assert_eq!(datagrams.len(), 3);
        let originals: Vec<_> = datagrams.iter().map(Vec::as_slice).collect();
        let packets = code.encode(0, &originals).unwrap();
        for (index, packet) in packets.iter().enumerate() {
            if !drop_middle || index != 1 {
                assert_eq!(socket.send(packet).unwrap(), packet.len());
            }
        }

        let started = Instant::now();
        let mut input = [0; 1500];
        let mut received = Vec::new();
        let mut plaintext = [0; 256];
        while started.elapsed() < Duration::from_secs(4) {
            match socket.recv(&mut input) {
                Ok(size) => {
                    let packet = Packet::decode(&input[..size]).expect("Go FEC packet");
                    if let Shard::Data(datagram) = packet.shard {
                        session
                            .input(started.elapsed().as_millis() as u32, datagram)
                            .unwrap();
                        let count = session.read(&mut plaintext);
                        received.extend_from_slice(&plaintext[..count]);
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => panic!("read loopback UDP: {error}"),
            }
            if received.len() == payload.len() && session.pending_segments() == 0 {
                break;
            }
        }
        assert_eq!(received, payload, "withheld middle shard: {drop_middle}");
        assert_eq!(session.pending_segments(), 0);
        assert_eq!(
            peer.next_line(),
            format!("echoed {}", u8::from(drop_middle))
        );
        peer.finish();
    }
}
