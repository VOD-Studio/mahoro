use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use mahoro_kcptun::carrier::PacketSession;
use mahoro_kcptun::fec::{DATA_OVERHEAD, GroupCodec, Packet, Receiver, Recovered, Sender, Shard};
use mahoro_kcptun::packet::PacketEnvelope;
use mahoro_kcptun::session::{FlushMode, Session};
use mahoro_kcptun::wire::{Command as SegmentCommand, Segment};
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

fn load_vectors() -> Vec<FecCase> {
    let vectors = env::var_os("KCPTUN_GO_FEC_VECTORS").map_or_else(
        || include_str!("fec-vectors.json").to_owned(),
        |path| fs::read_to_string(path).expect("read live pinned Go FEC vectors"),
    );
    serde_json::from_str(&vectors).unwrap()
}

#[test]
fn systematic_fec_matches_go_group_bytes_and_recovers_each_single_loss() {
    let vectors = load_vectors();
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

fn recorded_packets() -> Vec<Vec<u8>> {
    load_vectors()[0]
        .packets
        .iter()
        .map(|packet| decode_hex(packet))
        .collect()
}

fn original(packet: &[u8]) -> &[u8] {
    let Shard::Data(datagram) = Packet::decode(packet).unwrap().shard else {
        panic!("expected original FEC shard");
    };
    datagram
}

#[test]
fn adaptive_receive_delivers_originals_during_detection_and_discards_the_deciding_group() {
    let packets = recorded_packets();
    let mut receiver = Receiver::new(10, 3).unwrap();
    receiver.enable_ratio_detection();
    let mut originals = Vec::new();
    for (index, wire) in packets[..9].iter().enumerate() {
        let result = receiver
            .input(wire, |datagram| originals.push(datagram.to_vec()))
            .unwrap();
        assert!(result.is_empty());
        if index == 0 {
            assert_eq!(receiver.pending_groups(), 1);
            assert_eq!(originals, [original(wire)]);
        }
    }
    assert_eq!(originals.len(), 6);
    assert_eq!(receiver.pending_groups(), 0);
    assert!(
        receiver
            .input(&packets[9], |_| unreachable!())
            .unwrap()
            .is_empty()
    );
    assert_eq!(receiver.pending_groups(), 1);
}

#[test]
fn fec_sender_emits_each_data_immediately_and_uses_only_the_final_gap_for_parity() {
    let packets = recorded_packets();
    let datagrams: Vec<_> = packets[..3].iter().map(|packet| original(packet)).collect();
    let code = GroupCodec::new(3, 2).unwrap();
    let mut sender = Sender::new(3, 2).unwrap();
    for (group_index, (times, has_parity)) in [
        ([0, 2000, 2499], true),
        ([2600, 2700, 3200], false),
        ([3300, 3400, 3901], false),
        ([4000, 4100, 4101], true),
    ]
    .into_iter()
    .enumerate()
    {
        let expected = code.encode(group_index as u32 * 5, &datagrams).unwrap();
        if group_index == 0 {
            assert_eq!(expected, packets[..5]);
        }
        for (index, (datagram, now)) in datagrams.iter().zip(times).enumerate() {
            let frame = sender.push(now, datagram).unwrap();
            assert_eq!(frame.data, expected[index]);
            if index == 2 && has_parity {
                assert_eq!(frame.parity, expected[3..]);
            } else {
                assert!(frame.parity.is_empty());
            }
        }
    }
}

#[test]
fn one_data_shard_sender_reserves_parity_on_the_first_group() {
    let packets = recorded_packets();
    let datagram = original(&packets[0]);
    let mut sender = Sender::new(1, 1).unwrap();
    let first = sender.push(0, datagram).unwrap();
    assert_eq!(Packet::decode(&first.data).unwrap().sequence, 0);
    assert!(first.parity.is_empty());
    let consecutive = sender.push(499, datagram).unwrap();
    assert_eq!(Packet::decode(&consecutive.data).unwrap().sequence, 2);
    assert_eq!(consecutive.parity.len(), 1);
    assert_eq!(Packet::decode(&consecutive.parity[0]).unwrap().sequence, 3);
    let paused = sender.push(999, datagram).unwrap();
    assert_eq!(Packet::decode(&paused.data).unwrap().sequence, 4);
    assert!(paused.parity.is_empty());
}

#[test]
fn receive_tracker_delivers_originals_immediately_and_recovers_only_the_missing_datagram() {
    let packets = recorded_packets();
    let mut tracker = Receiver::new(3, 2).unwrap();
    let mut received = Vec::new();
    let mut recovered = Vec::new();
    // Two groups overlap, with a duplicate original and one parity arriving before recovery.
    for slot in [0, 6, 6, 3, 5, 2, 7, 1, 4] {
        let count = received.len();
        let emitted = tracker
            .input(&packets[slot], |datagram| received.push(datagram.to_vec()))
            .unwrap();
        if [3, 4].contains(&slot) {
            assert_eq!(received.len(), count);
        } else {
            assert_eq!(received.len(), count + 1);
            assert_eq!(received.last().unwrap(), original(&packets[slot]));
        }
        assert_eq!(emitted.len(), usize::from(slot == 2));
        recovered.extend(emitted);
    }
    assert_eq!(
        recovered,
        vec![Recovered {
            sequence: 1,
            datagram: original(&packets[1]).to_vec()
        }]
    );
    assert_eq!(tracker.pending_groups(), 1);
}

#[test]
fn receive_tracker_retains_three_older_groups_and_handles_sequence_wrap() {
    let packets = recorded_packets();
    let code = GroupCodec::new(3, 2).unwrap();
    let data: Vec<_> = packets[..3].iter().map(|packet| original(packet)).collect();
    let groups: Vec<_> = (0..5)
        .map(|index| code.encode(index * 5, &data).unwrap())
        .collect();
    let mut tracker = Receiver::new(3, 2).unwrap();
    for (index, group) in groups.iter().enumerate() {
        assert!(tracker.input(&group[0], |_| {}).unwrap().is_empty());
        assert_eq!(tracker.pending_groups(), (index + 1).min(4));
    }
    let mut late_originals = 0;
    assert!(
        tracker
            .input(&groups[0][2], |_| late_originals += 1)
            .unwrap()
            .is_empty()
    );
    assert!(
        tracker
            .input(&groups[0][3], |_| panic!("parity is never an original"))
            .unwrap()
            .is_empty()
    );
    assert_eq!(late_originals, 1);
    assert_eq!(tracker.pending_groups(), 4);
    assert!(tracker.input(&groups[1][2], |_| {}).unwrap().is_empty());
    assert_eq!(
        tracker.input(&groups[1][3], |_| {}).unwrap(),
        vec![Recovered {
            sequence: 6,
            datagram: data[1].to_vec()
        }]
    );
    assert_eq!(tracker.pending_groups(), 3);

    let mut tracker = Receiver::new(3, 2).unwrap();
    let last_sequence = u32::MAX / 5 * 5 - 5;
    let last_group = code.encode(last_sequence, &data).unwrap();
    assert!(tracker.input(&last_group[0], |_| {}).unwrap().is_empty());
    assert!(tracker.input(&groups[0][0], |_| {}).unwrap().is_empty());
    assert!(tracker.input(&last_group[2], |_| {}).unwrap().is_empty());
    assert_eq!(
        tracker.input(&last_group[3], |_| {}).unwrap(),
        vec![Recovered {
            sequence: last_sequence + 1,
            datagram: data[1].to_vec()
        }]
    );
    assert_eq!(tracker.pending_groups(), 1);
}

#[test]
fn one_data_shard_completion_allows_a_later_parity_to_form_a_new_group() {
    let packets = recorded_packets();
    let data = original(&packets[0]);
    let group = GroupCodec::new(1, 1).unwrap().encode(0, &[data]).unwrap();
    let mut tracker = Receiver::new(1, 1).unwrap();
    assert!(
        tracker
            .input(&group[0], |original| assert_eq!(original, data))
            .unwrap()
            .is_empty()
    );
    assert_eq!(tracker.pending_groups(), 0);
    assert_eq!(
        tracker
            .input(&group[1], |_| panic!("parity is never an original"))
            .unwrap(),
        vec![Recovered {
            sequence: 0,
            datagram: data.to_vec()
        }]
    );
    assert_eq!(tracker.pending_groups(), 0);
}

#[test]
fn recovered_ack_advances_una_without_using_its_rtt_sample() {
    for recovered in [false, true] {
        let mut sender = Session::new(CONVERSATION, 64, 4, 4).unwrap();
        let mut receiver = Session::new(CONVERSATION, 64, 4, 4).unwrap();
        sender.tune_retransmission(false, 30, 2);
        assert_eq!(sender.write(b"first"), 5);
        receiver.input(20, &sender.flush(10)[0]).unwrap();
        let ack = receiver.flush(20);
        let flush = if recovered {
            sender.input_recovered(50, &ack[0])
        } else {
            sender.input(50, &ack[0])
        };
        assert_eq!(flush.unwrap(), Some(FlushMode::Full));
        assert_eq!(sender.pending_segments(), 0);
        assert_eq!(sender.write(b"next"), 4);
        assert_eq!(sender.flush(60).len(), 1);
        let deadline = if recovered { 260 } else { 180 };
        assert!(sender.flush(deadline - 1).is_empty());
        assert_eq!(sender.flush(deadline).len(), 1);
    }
}

#[test]
fn a_recovered_window_advertisement_leaves_the_regular_window_in_effect() {
    let mut sender = Session::new(CONVERSATION, 64, 4, 4).unwrap();
    let mut receiver = Session::new(CONVERSATION, 64, 4, 1).unwrap();
    assert_eq!(sender.write(b"fill"), 4);
    receiver.input(2, &sender.flush(1)[0]).unwrap();
    sender.input(3, &receiver.flush(2)[0]).unwrap();
    assert_eq!(sender.pending_segments(), 0);
    assert_eq!(sender.write(b"next"), 4);
    assert!(sender.flush(4).is_empty());

    let mut buffer = [0; 4];
    assert_eq!(receiver.read(&mut buffer), 4);
    assert_eq!(&buffer, b"fill");
    let reopened = receiver.flush(5);
    let mut packet = reopened[0].as_slice();
    let update = Segment::decode(&mut packet).unwrap();
    assert_eq!(update.command, SegmentCommand::WindowTell);
    assert_eq!(update.receiving_window, 1);
    sender.input_recovered(6, &reopened[0]).unwrap();
    assert!(sender.flush(6).is_empty());
    sender.input(7, &reopened[0]).unwrap();
    assert_eq!(sender.flush(7).len(), 1);
}

#[test]
fn a_recovered_selective_ack_still_triggers_fast_retransmission() {
    let mut sender = Session::new(CONVERSATION, 64, 4, 4).unwrap();
    let mut receiver = Session::new(CONVERSATION, 64, 4, 4).unwrap();
    sender.tune_retransmission(false, 30, 1);
    assert_eq!(sender.write(&[7; 80]), 80);
    let sent = sender.flush(0);
    assert_eq!(sent.len(), 2);
    receiver.input(5, &sent[1]).unwrap();
    let ack = receiver.flush(5);
    assert_eq!(
        sender.input_recovered(10, &ack[0]).unwrap(),
        Some(FlushMode::Full)
    );
    let retransmit = sender.flush(10);
    assert_eq!(retransmit.len(), 1);
    let mut packet = retransmit[0].as_slice();
    assert_eq!(Segment::decode(&mut packet).unwrap().sequence, 0);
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
fn pinned_go_and_rust_recover_authenticated_groups_after_learning_an_asymmetric_ratio() {
    #[derive(Deserialize)]
    struct AdaptiveCase {
        #[serde(flatten)]
        trace: FecCase,
        withheld_sequence: u32,
        go_recoveries: u64,
    }

    let executable = env::var_os("KCPTUN_GO_FEC_PEER").expect("set KCPTUN_GO_FEC_PEER");
    let output = Command::new(executable).arg("adaptive").output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let witness: AdaptiveCase = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        (witness.trace.data_shards, witness.trace.parity_shards),
        (3, 2)
    );
    assert_eq!(witness.trace.udp_mtu, 128);
    assert_eq!(witness.withheld_sequence, 11);
    assert_eq!(witness.go_recoveries, 1);
    assert_eq!(witness.trace.packets.len(), 20);

    let envelope = PacketEnvelope::from_crypt("aes-128-gcm", b"local-fec-ratio-fixture").unwrap();
    let mut fixed =
        PacketSession::new(CONVERSATION, 128, 32, 32, envelope.clone(), Some((10, 3))).unwrap();
    let mut adaptive =
        PacketSession::new(CONVERSATION, 128, 32, 32, envelope.clone(), Some((10, 3))).unwrap();
    adaptive.enable_receive_fec_adaptation();
    let mut without_send_fec =
        PacketSession::new(CONVERSATION, 128, 32, 32, envelope.clone(), None).unwrap();
    let mut wide_sender =
        PacketSession::new(CONVERSATION, 128, 32, 32, envelope.clone(), Some((254, 3))).unwrap();
    wide_sender.set_ack_no_delay(true);
    let first_shard = decode_hex(&witness.trace.packets[0]);
    assert!(without_send_fec.input(0, &first_shard).is_err());
    without_send_fec.enable_receive_fec_adaptation();
    without_send_fec.set_ack_no_delay(true);

    let expected = decode_hex(&witness.trace.payload);
    assert_eq!(expected.len(), 765);
    let mut decoded = Vec::new();
    let mut fixed_bytes = vec![0; expected.len()];
    let mut adaptive_bytes = vec![0; expected.len()];
    let mut lazy_bytes = vec![0; expected.len()];
    let mut wide_bytes = vec![0; expected.len()];
    let mut fixed_read = 0;
    let mut adaptive_read = 0;
    let mut lazy_read = 0;
    let mut wide_read = 0;
    let mut raw_acks = 0;
    let mut wide_acks = 0;
    for (index, encoded) in witness.trace.packets.iter().enumerate() {
        let wire = decode_hex(encoded);
        let shard = Packet::decode(envelope.decode(&wire, &mut decoded).unwrap()).unwrap();
        assert_eq!(shard.sequence as usize, index);
        assert_eq!(matches!(shard.shard, Shard::Data(_)), index % 5 < 3);
        if shard.sequence == witness.withheld_sequence {
            continue;
        }
        fixed.input(index as u64, &wire).unwrap();
        adaptive.input(index as u64, &wire).unwrap();
        for outgoing in wide_sender.input(index as u64, &wire).unwrap() {
            let body = envelope.decode(&outgoing, &mut decoded).unwrap();
            let packet = Packet::decode(body).unwrap();
            assert_eq!(packet.sequence as usize, wide_acks);
            let Shard::Data(mut ack) = packet.shard else {
                panic!("the wide group must stay open until 254 original packets");
            };
            assert_eq!(
                Segment::decode(&mut ack).unwrap().command,
                SegmentCommand::Ack
            );
            assert!(ack.is_empty());
            wide_acks += 1;
        }
        for outgoing in without_send_fec.input(index as u64, &wire).unwrap() {
            let mut body = envelope.decode(&outgoing, &mut decoded).unwrap();
            assert!(Packet::decode(body).is_none());
            while let Some(segment) = Segment::decode(&mut body) {
                raw_acks += usize::from(segment.command == SegmentCommand::Ack);
            }
            assert!(body.is_empty());
        }
        fixed_read += fixed.read(&mut fixed_bytes[fixed_read..]);
        adaptive_read += adaptive.read(&mut adaptive_bytes[adaptive_read..]);
        lazy_read += without_send_fec.read(&mut lazy_bytes[lazy_read..]);
        wide_read += wide_sender.read(&mut wide_bytes[wide_read..]);
        assert_eq!(lazy_read, adaptive_read, "at FEC sequence {index}");
        assert_eq!(wide_read, adaptive_read, "at FEC sequence {index}");
        if index == 0 {
            assert_eq!(adaptive_read, 68);
            assert_eq!(&adaptive_bytes[..68], &expected[..68]);
        }
        if index == 12 {
            assert_eq!(adaptive_read, 476);
        }
        if index == 13 {
            assert_eq!(adaptive_read, 612);
        }
    }
    assert_eq!(&fixed_bytes[..fixed_read], &expected[..476]);
    assert_eq!(adaptive_read, expected.len());
    assert_eq!(adaptive_bytes, expected);
    assert_eq!(lazy_bytes, expected);
    assert_eq!(wide_bytes, expected);
    assert!(raw_acks > 0);
    assert_eq!(wide_acks, raw_acks);

    let reply = b"ordinary KCP reply after FEC recovery";
    assert_eq!(without_send_fec.write(reply), reply.len());
    let [outgoing] = without_send_fec.flush(25).unwrap().try_into().unwrap();
    let mut body = envelope.decode(&outgoing, &mut decoded).unwrap();
    assert!(Packet::decode(body).is_none());
    let segment = Segment::decode(&mut body).unwrap();
    assert_eq!(segment.command, SegmentCommand::Push);
    assert_eq!(segment.payload, reply);
    assert!(body.is_empty());
}

#[test]
#[ignore = "requires the pinned Go FEC peer; see README.md"]
fn pinned_go_echoes_complete_and_one_loss_rust_fec_groups() {
    let executable = env::var_os("KCPTUN_GO_FEC_PEER").expect("set KCPTUN_GO_FEC_PEER");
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
        let mut sender = Sender::new(3, 2).unwrap();
        for (index, datagram) in datagrams.iter().enumerate() {
            let encoded = sender.push(index as u64, datagram).unwrap();
            if !drop_middle || index != 1 {
                assert_eq!(socket.send(&encoded.data).unwrap(), encoded.data.len());
            }
            for parity in encoded.parity {
                assert_eq!(socket.send(&parity).unwrap(), parity.len());
            }
        }

        let started = Instant::now();
        let mut input = [0; 1500];
        let mut received = Vec::new();
        let mut plaintext = [0; 256];
        let mut fec = Receiver::new(3, 2).unwrap();
        let mut withheld = None;
        let mut restored_withheld = false;
        while started.elapsed() < Duration::from_secs(4) {
            match socket.recv(&mut input) {
                Ok(size) => {
                    let packet = Packet::decode(&input[..size]).expect("Go FEC packet");
                    if drop_middle
                        && withheld.is_none()
                        && let Shard::Data(datagram) = packet.shard
                    {
                        let mut remaining = datagram;
                        if std::iter::from_fn(|| Segment::decode(&mut remaining))
                            .any(|segment| segment.command == SegmentCommand::Push)
                        {
                            withheld = Some(Recovered {
                                sequence: packet.sequence,
                                datagram: datagram.to_vec(),
                            });
                            continue;
                        }
                    }
                    let now = started.elapsed().as_millis() as u32;
                    let recovered = fec
                        .input(&input[..size], |original| {
                            session.input(now, original).unwrap();
                        })
                        .unwrap();
                    for recovered in recovered {
                        if withheld
                            .as_ref()
                            .is_some_and(|withheld| withheld.sequence == recovered.sequence)
                        {
                            assert_eq!(withheld.as_ref(), Some(&recovered));
                            restored_withheld = true;
                        }
                        session.input_recovered(now, &recovered.datagram).unwrap();
                    }
                    let count = session.read(&mut plaintext);
                    received.extend_from_slice(&plaintext[..count]);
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
        assert_eq!(restored_withheld, drop_middle);
        assert_eq!(session.pending_segments(), 0);
        assert_eq!(
            peer.next_line(),
            format!("echoed {}", u8::from(drop_middle))
        );
        peer.finish();
    }
}

#[test]
#[ignore = "requires the pinned Go FEC peer; see README.md"]
fn pinned_go_recovered_input_preserves_window_and_rtt_but_advances_ack_state() {
    let executable = env::var_os("KCPTUN_GO_FEC_PEER").expect("set KCPTUN_GO_FEC_PEER");
    let output = Command::new(executable).arg("input").output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        "recovered ACK preserves window and RTT, advances UNA, and triggers fast retry"
    );
}

#[test]
#[ignore = "requires the pinned Go FEC peer; see README.md"]
fn pinned_go_skips_parity_slots_only_after_a_long_final_gap() {
    let executable = env::var_os("KCPTUN_GO_FEC_PEER").expect("set KCPTUN_GO_FEC_PEER");
    let output = Command::new(executable).arg("timing").output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        "data 0 1 2 5 6 7; parity 8 9"
    );
}

#[test]
#[ignore = "requires the pinned Go FEC peer; see README.md"]
fn pinned_go_retains_ordered_stream_delivery_across_interleaved_fec_groups() {
    let executable = env::var_os("KCPTUN_GO_FEC_PEER").expect("set KCPTUN_GO_FEC_PEER");
    let code = GroupCodec::new(3, 2).unwrap();
    let payload: Vec<_> = (0usize..497)
        .map(|index| (index * 73 + index / 16) as u8)
        .collect();
    let mut peer = GoPeer::start(&executable, payload.len());
    let target: SocketAddr = peer.next_line().parse().expect("Go loopback UDP address");
    assert!(target.ip().is_loopback());
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(target).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(5)))
        .unwrap();

    let mut session = Session::new(CONVERSATION, 128 - DATA_OVERHEAD, 8, 8).unwrap();
    assert_eq!(session.write(&payload), payload.len());
    let datagrams = session.flush(0);
    assert_eq!(datagrams.len(), 6);
    let mut packets = Vec::new();
    for (index, group) in datagrams.as_chunks::<3>().0.iter().enumerate() {
        let originals: Vec<_> = group.iter().map(Vec::as_slice).collect();
        packets.extend(code.encode(index as u32 * 5, &originals).unwrap());
    }
    socket.send(&packets[0]).unwrap();

    let mut receiver = Receiver::new(3, 2).unwrap();
    let mut receipt = Vec::new();
    let mut input = [0; 1500];
    let mut plaintext = [0; 256];
    let mut sent_reordered = false;
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(4) {
        match socket.recv(&mut input) {
            Ok(size) => {
                let now = started.elapsed().as_millis() as u32;
                let recovered = receiver
                    .input(&input[..size], |original| {
                        session.input(now, original).unwrap();
                    })
                    .unwrap();
                assert!(recovered.is_empty());
                let count = session.read(&mut plaintext);
                receipt.extend_from_slice(&plaintext[..count]);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => panic!("read loopback UDP: {error}"),
        }
        if !sent_reordered && !receipt.is_empty() {
            // Go echoed the first original before receiving enough shards to decode a group.
            assert_eq!(receipt, payload[..96]);
            for index in [6, 3, 5, 2, 7, 1, 4] {
                socket.send(&packets[index]).unwrap();
            }
            sent_reordered = true;
        }
        if receipt.len() == payload.len() && session.pending_segments() == 0 {
            break;
        }
    }
    assert!(sent_reordered);
    assert_eq!(receipt, payload);
    assert_eq!(session.pending_segments(), 0);
    assert_eq!(peer.next_line(), "echoed 1");
    peer.finish();
}
