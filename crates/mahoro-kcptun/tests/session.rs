use std::env;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use mahoro_kcptun::Config;
use mahoro_kcptun::carrier::{PacketSession, effective_receive_window, effective_send_window};
use mahoro_kcptun::packet::PlaintextEnvelope;
use mahoro_kcptun::session::{FlushMode, Session, SessionSettings};
use mahoro_kcptun::wire::{Command as SegmentCommand, Segment};

const CONVERSATION: u32 = 0xf382_a163;

fn first_large_window_burst() -> usize {
    let send_window = effective_send_window(65_536).unwrap();
    let mut sender = Session::new(CONVERSATION, 64, send_window, 32).unwrap();
    let mut peer = Session::new(CONVERSATION, 64, 4, 3).unwrap();
    assert_eq!(peer.write(b"credit"), 6);
    sender.input(0, &peer.flush(0)[0]).unwrap();
    assert_eq!(sender.write(&[0; 200]), 200);
    sender
        .flush(0)
        .into_iter()
        .filter(|packet| {
            Segment::decode(&mut packet.as_slice()).unwrap().command == SegmentCommand::Push
        })
        .count()
}

#[test]
fn configured_send_window_stays_within_wire_credit() {
    assert_eq!(effective_send_window(0), Some(32));
    assert_eq!(effective_send_window(-1), Some(32));
    assert_eq!(effective_send_window(1), Some(1));
    assert_eq!(effective_send_window(65_535), Some(u16::MAX));
    assert_eq!(effective_send_window(65_536), Some(u16::MAX));
    assert_eq!(effective_send_window(i64::from(u32::MAX)), Some(u16::MAX));
    assert_eq!(effective_send_window(i64::from(u32::MAX) + 1), None);
    assert_eq!(first_large_window_burst(), 3);
}

#[test]
#[ignore = "requires the pinned Go session peer; see README.md"]
fn pinned_go_large_send_window_matches_the_native_peer_limited_burst() {
    let executable = env::var_os("KCPTUN_GO_SESSION_PEER").unwrap();
    let result = Command::new(executable)
        .arg("send-window")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let expected: usize = std::str::from_utf8(&result.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(first_large_window_burst(), expected);
}

#[test]
fn configured_receive_window_preserves_the_full_u32_range() {
    for (configured, expected) in [
        (-1, Some(32)),
        (0, Some(32)),
        (512, Some(512)),
        (65_535, Some(65_535)),
        (65_536, Some(65_536)),
        (65_537, Some(65_537)),
        (65_538, Some(65_538)),
        (131_072, Some(131_072)),
        (i64::from(u32::MAX), Some(u32::MAX)),
        (i64::from(u32::MAX) + 1, None),
        (i64::MAX, None),
    ] {
        assert_eq!(effective_receive_window(configured), expected);
    }
}

fn wide_receive_session(window: u32) -> io::Result<PacketSession> {
    let mut session = PacketSession::new_with_receive_window(
        CONVERSATION,
        64,
        32,
        window,
        PlaintextEnvelope::Null,
        None,
    )?;
    session.set_ack_no_delay(true);
    Ok(session)
}

fn credit_and_una(mut packet: &[u8]) -> (u16, u32) {
    let segment = Segment::decode(&mut packet).unwrap();
    (segment.receiving_window, segment.unacknowledged)
}

fn reordered_receive_credit(window: u32) -> [(u16, u32); 5] {
    let mut sender = Session::new(CONVERSATION, 64, 32, 32).unwrap();
    let mut receiver = wide_receive_session(window).unwrap();
    let first = [31; 40];
    let second = [73; 40];
    assert_eq!(sender.write(&first), first.len());
    assert_eq!(sender.write(&second), second.len());
    let packets = sender.flush(0);
    assert_eq!(packets.len(), 2);

    assert_eq!(receiver.write(b"before"), 6);
    let before = credit_and_una(&receiver.flush(0).unwrap()[0]);

    let reordered = credit_and_una(&receiver.input(1, &packets[1]).unwrap()[0]);
    let mut read = [0; 40];
    assert_eq!(receiver.read(&mut read), 0);

    let filled = credit_and_una(&receiver.input(2, &packets[0]).unwrap()[0]);
    assert_eq!(receiver.read(&mut read), first.len());
    assert_eq!(read, first);
    assert_eq!(receiver.write(b"after first complete read"), 25);
    let one = credit_and_una(&receiver.flush(3).unwrap()[0]);

    assert_eq!(receiver.read(&mut read), second.len());
    assert_eq!(read, second);
    assert_eq!(receiver.write(b"drained"), 7);
    let drained = credit_and_una(&receiver.flush(4).unwrap()[0]);
    [before, reordered, filled, one, drained]
}

#[test]
fn wide_receive_windows_preserve_reordering_and_narrow_only_the_wire_credit() {
    assert_eq!(
        reordered_receive_credit(65_535),
        [
            (65_535, 0),
            (65_535, 0),
            (65_533, 2),
            (65_534, 2),
            (65_535, 2)
        ]
    );
    assert_eq!(
        reordered_receive_credit(65_536),
        [(0, 0), (0, 0), (65_534, 2), (65_535, 2), (0, 2)]
    );
    assert_eq!(
        reordered_receive_credit(65_537),
        [(1, 0), (1, 0), (65_535, 2), (0, 2), (1, 2)]
    );
    assert_eq!(
        reordered_receive_credit(65_538),
        [(2, 0), (2, 0), (0, 2), (1, 2), (2, 2)]
    );
    for window in [131_072, 1_048_583, 2_147_483_647, 2_147_483_648] {
        let free = window as u16;
        assert_eq!(
            reordered_receive_credit(window),
            [
                (free, 0),
                (free, 0),
                (free.wrapping_sub(2), 2),
                (free.wrapping_sub(1), 2),
                (free, 2)
            ]
        );
    }
    assert!(matches!(
        wide_receive_session(0),
        Err(error) if error.kind() == io::ErrorKind::InvalidInput
    ));
}

fn push_sequence(receiver: &mut PacketSession, sequence: u32) -> Vec<Vec<u8>> {
    let mut datagram = Vec::new();
    Segment {
        conversation: CONVERSATION,
        command: SegmentCommand::Push,
        fragment: 0,
        receiving_window: 32,
        timestamp: 1,
        sequence,
        unacknowledged: 0,
        payload: &[sequence as u8],
    }
    .encode(&mut datagram)
    .unwrap();
    receiver.input(1, &datagram).unwrap()
}

fn configured_session(send: i64, receive: i64) -> PacketSession {
    let mut config = Config {
        snd_wnd: send,
        rcv_wnd: receive,
        ack_no_delay: true,
        ..Config::default()
    };
    config.fill_defaults();
    PacketSession::with_settings(
        CONVERSATION,
        64,
        SessionSettings::configured(&config),
        PlaintextEnvelope::Null,
        None,
    )
    .unwrap()
}

#[test]
fn positive_windows_can_wrap_to_zero_without_enabling_the_default_window() {
    let mut sender = configured_session(1 << 32, 1);
    assert_eq!(sender.write(b"blocked"), 0);
    assert_eq!(credit_and_una(&push_sequence(&mut sender, 0)[0]), (0, 1));
    assert_eq!(sender.read(&mut [0]), 1);
    let mut receiver = configured_session((1 << 32) + 1, 1 << 32);
    assert!(push_sequence(&mut receiver, 0).is_empty());
    assert_eq!(receiver.read(&mut [0]), 0);
    assert_eq!(receiver.write(&[7; 120]), 40);
    assert_eq!(credit_and_una(&receiver.flush(2).unwrap()[0]), (0, 0));
}

#[test]
fn a_large_window_accepts_a_far_segment_and_more_than_one_full_u16_queue() {
    let window = 65_541;
    let mut receiver = wide_receive_session(window).unwrap();
    assert!(push_sequence(&mut receiver, window).is_empty());
    assert_eq!(
        credit_and_una(&push_sequence(&mut receiver, window - 1)[0]),
        (5, 0)
    );
    for sequence in 0..window - 1 {
        let ack = push_sequence(&mut receiver, sequence);
        let next = if sequence == window - 2 {
            window
        } else {
            sequence + 1
        };
        assert_eq!(credit_and_una(&ack[0]), ((window - next) as u16, next));
    }
    let mut payload = vec![0; window as usize];
    assert_eq!(receiver.read(&mut payload), payload.len());
    assert!(
        payload
            .iter()
            .enumerate()
            .all(|(index, &byte)| byte == index as u8)
    );
    assert_eq!(credit_and_una(&receiver.flush(2).unwrap()[0]), (5, window));
}

#[test]
#[ignore = "requires the pinned Go session peer; see README.md"]
fn pinned_go_receive_sequence_comparisons_include_the_signed_half_space_boundary() {
    use std::fmt::Write as _;
    let executable = env::var_os("KCPTUN_GO_SESSION_PEER").unwrap();
    let result = Command::new(executable)
        .arg("receive-edge")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let mut actual = String::new();
    for window in [
        65_538,
        1_048_583,
        2_147_483_647,
        2_147_483_648,
        2_147_483_649,
        i64::from(u32::MAX),
        1 << 32,
        (1 << 32) + 65_538,
        i64::MAX,
    ] {
        for sequence in [
            0,
            1,
            65_537,
            (window - 1) as u32,
            window as u32,
            0x7fff_ffff,
            0x8000_0000,
            u32::MAX,
        ] {
            let mut receiver = if let Ok(window) = u32::try_from(window) {
                wide_receive_session(window).unwrap()
            } else {
                configured_session(32, window)
            };
            let packets = push_sequence(&mut receiver, sequence);
            let ack = match packets.as_slice() {
                [] => "-".to_owned(),
                [packet] => {
                    let (credit, una) = credit_and_una(packet);
                    format!("{credit}/{una}")
                }
                _ => panic!("more than one ACK for a single segment"),
            };
            let size = match receiver.read(&mut [0]) {
                0 => -1,
                n => n as i32,
            };
            writeln!(actual, "{window} {sequence} {ack} {size}").unwrap();
        }
    }
    assert_eq!(actual.as_bytes(), result.stdout);
}

#[test]
fn a_wrapped_zero_credit_reopens_on_the_next_probe_after_reading() {
    let mut sender = Session::new(CONVERSATION, 64, 32, 32).unwrap();
    let mut receiver = wide_receive_session(65_537).unwrap();
    assert_eq!(sender.write(b"first"), 5);
    let pushed = sender.flush(0);
    let closed = receiver.input(1, &pushed[0]).unwrap();
    assert_eq!(credit_and_una(&closed[0]), (0, 1));
    sender.input(1, &closed[0]).unwrap();
    assert_eq!(sender.write(b"next"), 4);
    assert!(sender.flush(1).is_empty());

    let mut read = [0; 5];
    assert_eq!(receiver.read(&mut read), 5);
    assert_eq!(&read, b"first");
    // Reading did not reopen a full logical queue. The peer asks on its timer.
    assert!(receiver.flush(2).unwrap().is_empty());
    assert!(sender.flush(500).is_empty());
    let probe = sender.flush(501);
    let request = Segment::decode(&mut probe[0].as_slice()).unwrap();
    assert_eq!(request.command, SegmentCommand::WindowAsk);
    assert!(receiver.input(501, &probe[0]).unwrap().is_empty());
    let response = receiver.flush(501).unwrap();
    let advertisement = Segment::decode(&mut response[0].as_slice()).unwrap();
    assert_eq!(advertisement.command, SegmentCommand::WindowTell);
    assert_eq!(advertisement.receiving_window, 1);
    sender.input(502, &response[0]).unwrap();

    let next = sender.flush(502);
    receiver.input(503, &next[0]).unwrap();
    assert_eq!(receiver.read(&mut read), 4);
    assert_eq!(&read[..4], b"next");
}

#[test]
#[ignore = "requires the pinned Go session peer; see README.md"]
fn pinned_go_wide_receive_window_matches_native_reordering_and_wire_credit() {
    let executable = env::var_os("KCPTUN_GO_SESSION_PEER").unwrap();
    let result = Command::new(executable)
        .arg("receive-window")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let mut actual = String::new();
    use std::fmt::Write as _;
    for window in [
        65_535,
        65_536,
        65_537,
        65_538,
        131_072,
        1_048_583,
        2_147_483_647,
        2_147_483_648,
    ] {
        write!(actual, "{window}").unwrap();
        for (credit, una) in reordered_receive_credit(window) {
            write!(actual, " {credit}/{una}").unwrap();
        }
        writeln!(actual).unwrap();
    }
    assert_eq!(actual.as_bytes(), result.stdout);
}

#[test]
fn fills_the_window_and_retransmits_at_initial_timeout_without_ack_feedback() {
    let mut sender = Session::new(CONVERSATION, 64, 2, 2).unwrap();
    let mut receiver = Session::new(CONVERSATION, 64, 2, 2).unwrap();
    let mut plain = [0; 80];
    for (index, byte) in plain.iter_mut().enumerate() {
        *byte = index as u8;
    }
    assert_eq!(sender.write(&plain[..10]), 10);
    assert_eq!(sender.write(&plain[10..]), 70);
    assert_eq!(sender.write(b"next"), 0);
    let first = sender.flush(0);
    assert_eq!(first.len(), 2);
    receiver.input(5, &first[1]).unwrap();
    let mut received = [0; 80];
    assert_eq!(receiver.read(&mut received), 0);
    assert_eq!(sender.pending_segments(), 2);
    assert!(sender.flush(199).is_empty());
    let retry = sender.flush(200);
    assert_eq!(retry.len(), 2);
    for packet in retry {
        receiver.input(205, &packet).unwrap();
    }
    assert_eq!(receiver.read(&mut received[..17]), 17);
    assert_eq!(receiver.read(&mut received[17..]), 63);
    assert_eq!(received, plain);
    for ack in receiver.flush(205) {
        sender.input(210, &ack).unwrap();
    }
    assert_eq!(sender.pending_segments(), 0);
}

#[test]
fn advertises_window_reopening_after_a_partial_read_and_discards_duplicates() {
    let mut sender = Session::new(CONVERSATION, 64, 1, 1).unwrap();
    let mut receiver = Session::new(CONVERSATION, 64, 1, 1).unwrap();
    assert_eq!(sender.write(b"one"), 3);
    let initial = sender.flush(0);
    receiver.input(1, &initial[0]).unwrap();
    let close_window = receiver.flush(1);
    let mut packet = close_window[0].as_slice();
    assert_eq!(Segment::decode(&mut packet).unwrap().receiving_window, 0);
    sender.input(2, &close_window[0]).unwrap();
    assert_eq!(sender.write(b"two"), 3);
    assert!(sender.flush(2).is_empty());

    let mut received = [0; 3];
    assert_eq!(receiver.read(&mut received[..2]), 2);
    assert!(receiver.flush(3).is_empty());
    assert_eq!(receiver.read(&mut received[2..]), 1);
    assert_eq!(&received, b"one");
    let open_window = receiver.flush(4);
    let mut packet = open_window[0].as_slice();
    let advertisement = Segment::decode(&mut packet).unwrap();
    assert_eq!(advertisement.command, SegmentCommand::WindowTell);
    assert_eq!(advertisement.receiving_window, 1);
    sender.input(5, &open_window[0]).unwrap();

    receiver.input(5, &initial[0]).unwrap();
    assert_eq!(receiver.read(&mut received), 0);
    let next = sender.flush(5);
    receiver.input(6, &next[0]).unwrap();
    assert_eq!(receiver.read(&mut received), 3);
    assert_eq!(&received, b"two");
}

#[test]
fn ack_samples_smooth_the_timeout_and_no_delay_halves_timeout_backoff() {
    let mut sender = Session::new(CONVERSATION, 64, 2, 2).unwrap();
    let mut receiver = Session::new(CONVERSATION, 64, 2, 2).unwrap();
    sender.tune_retransmission(true, 20, 2);
    for (sent_at, sample) in [(100, 40), (200, 8), (300, 80)] {
        assert_eq!(sender.write(b"ack"), 3);
        receiver.input(sent_at, &sender.flush(sent_at)[0]).unwrap();
        let mut payload = [0; 3];
        assert_eq!(receiver.read(&mut payload), 3);
        sender
            .input(sent_at + sample, &receiver.flush(sent_at)[0])
            .unwrap();
        assert_eq!(sender.pending_segments(), 0);
    }
    // The samples yield SRTT 41 ms and variance 26 ms, for a 145 ms RTO.
    assert_eq!(sender.write(b"timeout"), 7);
    assert_eq!(sender.flush(400).len(), 1);
    assert!(sender.flush(544).is_empty());
    assert_eq!(sender.flush(545).len(), 1);
    assert!(sender.flush(761).is_empty());
    assert_eq!(sender.flush(762).len(), 1);
}

#[test]
fn wrapped_nodelay_uses_the_short_minimum_but_full_timeout_backoff() {
    let mut config = Config {
        mode: "manual".into(),
        no_delay: 1 << 32,
        no_congestion: (1 << 32) + 1,
        interval: 10,
        ..Config::default()
    };
    config.fill_defaults();
    let mut sender = PacketSession::with_settings(
        CONVERSATION,
        64,
        SessionSettings::configured(&config),
        PlaintextEnvelope::Null,
        None,
    )
    .unwrap();
    let mut receiver = Session::new(CONVERSATION, 64, 2, 2).unwrap();
    assert_eq!(sender.write(b"ack"), 3);
    receiver.input(10, &sender.flush(10).unwrap()[0]).unwrap();
    sender.input(11, &receiver.flush(11)[0]).unwrap();
    assert_eq!(sender.write(b"timeout"), 7);
    assert_eq!(sender.flush(20).unwrap().len(), 1);
    assert!(sender.flush(49).unwrap().is_empty());
    assert_eq!(sender.flush(50).unwrap().len(), 1);
    assert!(sender.flush(109).unwrap().is_empty());
    assert_eq!(sender.flush(110).unwrap().len(), 1);
}

#[test]
fn reordered_acks_trigger_fast_retransmit_once_before_the_timeout() {
    let mut sender = Session::new(CONVERSATION, 64, 4, 4).unwrap();
    let mut receiver = Session::new(CONVERSATION, 64, 4, 4).unwrap();
    sender.tune_retransmission(false, 30, 2);
    let mut plain = [0; 120];
    for (index, byte) in plain.iter_mut().enumerate() {
        *byte = index as u8;
    }
    assert_eq!(sender.write(&plain), plain.len());
    let first = sender.flush(0);
    assert_eq!(first.len(), 3);
    receiver.input(10, &first[1]).unwrap();
    let first_ack = receiver.flush(10);
    assert_eq!(sender.input(10, &first_ack[0]).unwrap(), None);
    receiver.input(20, &first[2]).unwrap();
    let second_ack = receiver.flush(20);
    assert_eq!(
        sender.input(20, &second_ack[0]).unwrap(),
        Some(FlushMode::Full)
    );
    assert_eq!(sender.write(&[0; 40]), 40);
    let retransmission = sender.flush(20);
    // The fast threshold resends the missing segment even when this flush sends new data.
    assert_eq!(retransmission.len(), 2);
    let mut packet = retransmission[0].as_slice();
    assert_eq!(Segment::decode(&mut packet).unwrap().sequence, 0);
    let mut packet = retransmission[1].as_slice();
    assert_eq!(Segment::decode(&mut packet).unwrap().sequence, 3);

    sender.input(21, &first_ack[0]).unwrap();
    sender.input(22, &second_ack[0]).unwrap();
    assert!(sender.flush(22).is_empty());
    receiver.input(23, &retransmission[0]).unwrap();
    let mut output = [0; 120];
    assert_eq!(receiver.read(&mut output), output.len());
    assert_eq!(output, plain);
    sender.input(24, &receiver.flush(23)[0]).unwrap();
    assert_eq!(sender.pending_segments(), 1);
    receiver.input(25, &retransmission[1]).unwrap();
    assert_eq!(receiver.read(&mut output), 40);
    assert_eq!(&output[..40], &[0; 40]);
    sender.input(26, &receiver.flush(25)[0]).unwrap();
    assert_eq!(sender.pending_segments(), 0);
}

#[test]
fn a_periodic_flush_resends_early_below_the_fast_threshold() {
    let mut sender = Session::new(CONVERSATION, 64, 2, 2).unwrap();
    let mut receiver = Session::new(CONVERSATION, 64, 2, 2).unwrap();
    sender.tune_retransmission(false, 30, 2);
    assert_eq!(sender.write(&[7; 80]), 80);
    let sent = sender.flush(0);
    receiver.input(10, &sent[1]).unwrap();
    assert_eq!(sender.input(12, &receiver.flush(10)[0]).unwrap(), None);
    let early = sender.flush(30);
    assert_eq!(early.len(), 1);
    let mut packet = early[0].as_slice();
    assert_eq!(Segment::decode(&mut packet).unwrap().sequence, 0);
    assert!(sender.flush(31).is_empty());
}

#[test]
fn zero_window_probes_back_off_across_clock_wrap_and_reset_when_the_window_reopens() {
    let mut sender = Session::new(CONVERSATION, 64, 1, 1).unwrap();
    let mut receiver = Session::new(CONVERSATION, 64, 1, 1).unwrap();
    let mut now = u32::MAX - 250;
    assert_eq!(sender.write(b"one"), 3);
    receiver.input(now, &sender.flush(now)[0]).unwrap();
    sender.input(now, &receiver.flush(now)[0]).unwrap();
    assert_eq!(sender.write(b"two"), 3);
    assert!(sender.flush(now).is_empty());

    for wait in [
        500, 750, 1125, 1687, 2530, 3795, 5692, 8538, 12807, 19210, 28815, 43222, 64833, 97249,
        120_000, 120_000,
    ] {
        now = now.wrapping_add(wait);
        assert!(sender.flush(now.wrapping_sub(1)).is_empty());
        let probe = sender.flush_with_mode(now, FlushMode::AckOnly);
        assert_eq!(probe.len(), 1);
        let mut packet = probe[0].as_slice();
        assert_eq!(
            Segment::decode(&mut packet).unwrap().command,
            SegmentCommand::WindowAsk
        );
        assert!(packet.is_empty());
        receiver.input(now, &probe[0]).unwrap();
        let reply = receiver.flush(now);
        let mut packet = reply[0].as_slice();
        let advertisement = Segment::decode(&mut packet).unwrap();
        assert_eq!(advertisement.command, SegmentCommand::WindowTell);
        assert_eq!(advertisement.receiving_window, 0);
        sender.input(now, &reply[0]).unwrap();
        assert!(sender.flush(now).is_empty());
    }

    let mut text = [0; 3];
    assert_eq!(receiver.read(&mut text), 3);
    assert_eq!(&text, b"one");
    sender.input(now, &receiver.flush(now)[0]).unwrap();
    let next = sender.flush(now);
    assert_eq!(next.len(), 1);
    receiver.input(now, &next[0]).unwrap();
    sender.input(now, &receiver.flush(now)[0]).unwrap();
    assert!(sender.flush(now).is_empty());
    assert!(sender.flush(now.wrapping_add(499)).is_empty());
    let restarted = sender.flush(now.wrapping_add(500));
    let mut packet = restarted[0].as_slice();
    assert_eq!(
        Segment::decode(&mut packet).unwrap().command,
        SegmentCommand::WindowAsk
    );
}

#[test]
fn dead_link_latches_after_twenty_sends_and_leaves_data_processing_active() {
    let mut sender = Session::new(CONVERSATION, 64, 1, 1).unwrap();
    let mut receiver = Session::new(CONVERSATION, 64, 1, 1).unwrap();
    let mut now = 0;
    assert_eq!(sender.write(b"held"), 4);
    for transmission in 1..=21 {
        if transmission > 1 {
            now += 200 * (transmission - 1);
            assert!(sender.flush(now - 1).is_empty());
        }
        let packet = sender.flush(now);
        assert_eq!(packet.len(), 1);
        assert_eq!(sender.is_dead_link(), transmission >= 20);
        if transmission == 21 {
            receiver.input(now, &packet[0]).unwrap();
        }
    }
    let mut received = [0; 4];
    assert_eq!(receiver.read(&mut received), 4);
    assert_eq!(&received, b"held");
    sender.input(now, &receiver.flush(now)[0]).unwrap();
    assert_eq!(sender.pending_segments(), 0);
    assert!(sender.is_dead_link());
    assert_eq!(sender.write(b"next"), 4);
    receiver.input(now + 1, &sender.flush(now + 1)[0]).unwrap();
    assert_eq!(receiver.read(&mut received), 4);
    assert_eq!(&received, b"next");
}

#[test]
fn ack_only_clocks_at_the_mtu_threshold_and_stages_data_without_starting_its_timer() {
    let mut sender = Session::new(CONVERSATION, 64, 4, 4).unwrap();
    let mut receiver = Session::new(CONVERSATION, 64, 4, 4).unwrap();
    assert_eq!(sender.write(&[7; 80]), 80);
    let packets = sender.flush(0);
    assert_eq!(packets.len(), 2);
    assert_eq!(receiver.write(b"queued"), 6);
    assert_eq!(receiver.input(5, &packets[0]).unwrap(), None);
    let mode = receiver.input(7, &packets[1]).unwrap();
    assert_eq!(mode, Some(FlushMode::AckOnly));
    let acknowledgments = receiver.flush_with_mode(7, mode.unwrap());
    let mut packet = acknowledgments[0].as_slice();
    let ack = Segment::decode(&mut packet).unwrap();
    assert_eq!(ack.command, SegmentCommand::Ack);
    assert_eq!(ack.sequence, 1);
    assert_eq!(ack.unacknowledged, 2);
    assert!(packet.is_empty());

    assert_eq!(receiver.write(b"later"), 5);
    assert!(receiver.flush_with_mode(200, FlushMode::AckOnly).is_empty());
    let full = receiver.flush(201);
    assert_eq!(full.len(), 1);
    let mut packet = full[0].as_slice();
    for (index, expected) in [b"queued".as_slice(), b"later"].into_iter().enumerate() {
        let push = Segment::decode(&mut packet).unwrap();
        assert_eq!(push.command, SegmentCommand::Push);
        assert_eq!(push.sequence, index as u32);
        assert_eq!(push.timestamp, 201);
        assert_eq!(push.payload, expected);
    }
    assert!(packet.is_empty());
    assert!(receiver.flush(400).is_empty());
    assert!(receiver.flush_with_mode(401, FlushMode::AckOnly).is_empty());
    assert_eq!(receiver.flush(401).len(), 1);
}

#[test]
fn cumulative_ack_progress_requests_full_flush_over_ack_no_delay() {
    let mut left = Session::new(CONVERSATION, 64, 4, 4).unwrap();
    let mut right = Session::new(CONVERSATION, 64, 4, 4).unwrap();
    left.set_ack_no_delay(true);
    assert_eq!(left.write(b"first"), 5);
    right.input(2, &left.flush(0)[0]).unwrap();
    assert_eq!(right.write(b"reply"), 5);
    let reply = right.flush(3);
    assert_eq!(reply.len(), 1);
    assert_eq!(left.input(4, &reply[0]).unwrap(), Some(FlushMode::Full));
    assert_eq!(left.pending_segments(), 0);
    let mut received = [0; 5];
    assert_eq!(left.read(&mut received), 5);
    assert_eq!(&received, b"reply");
}

fn acknowledge_congestion_batch(
    sender: &mut Session,
    receiver: &mut Session,
    batch: &[Vec<u8>],
    now: u32,
) {
    for packet in batch {
        receiver.input(now, packet).unwrap();
    }
    let mut bytes = [0; 160];
    assert_eq!(receiver.read(&mut bytes), batch.len() * 40);
    let acknowledgments = receiver.flush(now);
    assert_eq!(acknowledgments.len(), 1);
    assert_eq!(
        sender.input(now + 1, &acknowledgments[0]).unwrap(),
        Some(FlushMode::Full)
    );
}

fn warm_congestion_window(fast_resend: u32) -> (Session, Session) {
    let mut sender = Session::new(CONVERSATION, 64, 12, 12).unwrap();
    let mut receiver = Session::new(CONVERSATION, 64, 12, 12).unwrap();
    sender.set_congestion_control(true);
    sender.tune_retransmission(false, 10, fast_resend);
    assert_eq!(sender.write(&[7; 480]), 480);
    assert!(sender.flush(0).is_empty());

    // Each batch returns one cumulative ACK, even when it advances over several sends.
    for (index, count) in [1, 2, 2, 2].into_iter().enumerate() {
        let now = (index as u32 + 1) * 10;
        let batch = sender.flush(now);
        assert_eq!(batch.len(), count);
        acknowledge_congestion_batch(&mut sender, &mut receiver, &batch, now + 1);
    }
    assert_eq!(sender.write(&[7; 280]), 280);
    (sender, receiver)
}

#[test]
fn congestion_uses_slow_start_then_avoidance_and_restarts_after_timeout() {
    let (mut sender, mut receiver) = warm_congestion_window(2);
    assert_eq!(sender.flush(50).len(), 4);
    assert!(sender.flush(149).is_empty());
    let retransmissions = sender.flush(150);
    assert_eq!(retransmissions.len(), 4);
    acknowledge_congestion_batch(&mut sender, &mut receiver, &retransmissions, 151);
    assert_eq!(sender.flush(152).len(), 2);
}

#[test]
fn fast_recovery_halves_the_flight_and_disabling_congestion_restores_the_flow_window() {
    let (mut sender, mut receiver) = warm_congestion_window(1);
    let batch = sender.flush(50);
    assert_eq!(batch.len(), 4);
    receiver.input(51, &batch[1]).unwrap();
    let selective_ack = receiver.flush(51);
    assert_eq!(
        sender.input(52, &selective_ack[0]).unwrap(),
        Some(FlushMode::Full)
    );
    let fast_retransmission = sender.flush(52);
    assert_eq!(fast_retransmission.len(), 1);
    let mut packet = fast_retransmission[0].as_slice();
    assert_eq!(Segment::decode(&mut packet).unwrap().sequence, 7);

    receiver.input(53, &fast_retransmission[0]).unwrap();
    assert_eq!(receiver.read(&mut [0; 80]), 80);
    let acknowledgment = receiver.flush(53);
    sender.input(54, &acknowledgment[0]).unwrap();
    // Two original segments remain outstanding, with one available slot in cwnd=3.
    assert_eq!(sender.flush(54).len(), 1);
    sender.set_congestion_control(false);
    assert_eq!(sender.flush(55).len(), 7);
}

struct GoPeer {
    child: Child,
    output: BufReader<ChildStdout>,
}

impl GoPeer {
    fn start(executable: &std::ffi::OsStr, argument: &str) -> Self {
        let mut child = Command::new(executable)
            .arg(argument)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start pinned Go UDP echo peer");
        let output = BufReader::new(child.stdout.take().unwrap());
        Self { child, output }
    }

    fn next_line(&mut self) -> String {
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        line.trim_end().to_owned()
    }

    fn write_command(&mut self, command: &[u8]) {
        self.child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(command)
            .unwrap();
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

fn receive_matching(socket: &UdpSocket, mut matches: impl FnMut(Segment<'_>) -> bool) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut buffer = [0; 1500];
    while Instant::now() < deadline {
        match socket.recv(&mut buffer) {
            Ok(size) => {
                let mut packet = &buffer[..size];
                while let Some(segment) = Segment::decode(&mut packet) {
                    if matches(segment) {
                        return buffer[..size].to_vec();
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => panic!("read loopback UDP: {error}"),
        }
    }
    panic!("timed out waiting for expected pinned Go datagram");
}

#[test]
#[ignore = "requires the pinned Go peer; see README.md"]
fn pinned_go_window_probe_recovers_a_withheld_reopening_update() {
    let executable = env::var_os("KCPTUN_GO_SESSION_PEER").expect("set KCPTUN_GO_SESSION_PEER");
    let mut peer = GoPeer::start(&executable, "window");
    let target: SocketAddr = peer.next_line().parse().expect("Go loopback UDP address");
    assert!(target.ip().is_loopback());
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(target).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(10)))
        .unwrap();
    let mut session = Session::new(CONVERSATION, 128, 1, 1).unwrap();

    assert_eq!(session.write(b"warm"), 4);
    socket.send(&session.flush(0)[0]).unwrap();
    assert_eq!(peer.next_line(), "ready");
    let warm = receive_matching(&socket, |segment| {
        segment.unacknowledged == 1 && segment.receiving_window > 0
    });
    session.input(10, &warm).unwrap();
    assert_eq!(session.pending_segments(), 0);

    assert_eq!(session.write(b"one"), 3);
    socket.send(&session.flush(20)[0]).unwrap();
    let closed = receive_matching(&socket, |segment| {
        segment.command == SegmentCommand::Ack
            && segment.sequence == 1
            && segment.receiving_window == 0
    });
    session.input(30, &closed).unwrap();
    assert_eq!(session.write(b"two"), 3);
    assert!(session.flush(30).is_empty());
    assert!(session.flush(529).is_empty());
    socket.send(&session.flush(530)[0]).unwrap();
    let zero_window = receive_matching(&socket, |segment| {
        segment.command == SegmentCommand::WindowTell && segment.receiving_window == 0
    });
    session.input(531, &zero_window).unwrap();

    peer.write_command(b"drain\n");
    assert_eq!(peer.next_line(), "drained");
    // Observe Go's unsolicited reopening message without giving it to the Rust sender.
    receive_matching(&socket, |segment| {
        segment.command == SegmentCommand::WindowTell && segment.receiving_window == 1
    });
    assert!(session.flush(1279).is_empty());
    socket.send(&session.flush(1280)[0]).unwrap();
    let reopened = receive_matching(&socket, |segment| {
        segment.command == SegmentCommand::WindowTell && segment.receiving_window == 1
    });
    session.input(1281, &reopened).unwrap();
    let send = session.flush(1281);
    assert_eq!(send.len(), 1);
    socket.send(&send[0]).unwrap();

    let mut output = [0; 6];
    let mut count = 0;
    for now in 1282..1294 {
        let packet = receive_matching(&socket, |_| true);
        session.input(now, &packet).unwrap();
        count += session.read(&mut output[count..]);
        for packet in session.flush(now) {
            socket.send(&packet).unwrap();
        }
        if count == output.len() && session.pending_segments() == 0 {
            break;
        }
    }
    assert_eq!(count, 6);
    assert_eq!(&output, b"onetwo");
    assert_eq!(session.pending_segments(), 0);
    assert_eq!(peer.next_line(), "echoed");
    peer.finish();
}

#[test]
#[ignore = "requires the pinned Go peer; see README.md"]
fn pinned_go_dead_link_marks_the_twentieth_send_and_allows_follow_up_data() {
    let executable = env::var_os("KCPTUN_GO_SESSION_PEER").expect("set KCPTUN_GO_SESSION_PEER");
    let output = Command::new(executable).arg("dead").output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        "dead at 20 transmissions; ACK and follow-up data leave the flag latched"
    );
}

#[test]
#[ignore = "requires the pinned Go peer; see README.md"]
fn pinned_go_push_clocks_an_ack_before_rust_sends_its_queued_data() {
    let executable = env::var_os("KCPTUN_GO_SESSION_PEER").expect("set KCPTUN_GO_SESSION_PEER");
    let mut peer = GoPeer::start(&executable, "ack");
    let target: SocketAddr = peer.next_line().parse().expect("Go loopback UDP address");
    assert!(target.ip().is_loopback());
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(target).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(10)))
        .unwrap();
    let mut session = Session::new(CONVERSATION, 128, 4, 4).unwrap();
    session.set_ack_no_delay(true);

    assert_eq!(session.write(b"warm"), 4);
    socket.send(&session.flush(0)[0]).unwrap();
    assert_eq!(peer.next_line(), "ready");
    let warm = receive_matching(&socket, |segment| segment.unacknowledged == 1);
    assert_eq!(session.input(10, &warm).unwrap(), Some(FlushMode::Full));
    assert_eq!(session.pending_segments(), 0);

    assert_eq!(session.write(b"queued"), 6);
    peer.write_command(b"send\n");
    let first = receive_matching(&socket, |segment| {
        segment.command == SegmentCommand::Push && segment.payload == b"peer-first"
    });
    let mode = session.input(20, &first).unwrap();
    assert_eq!(mode, Some(FlushMode::AckOnly));
    let ack = session.flush_with_mode(20, mode.unwrap());
    assert_eq!(ack.len(), 1);
    let mut packet = ack[0].as_slice();
    assert_eq!(
        Segment::decode(&mut packet).unwrap().command,
        SegmentCommand::Ack
    );
    assert!(packet.is_empty());
    socket.send(&ack[0]).unwrap();
    let mut incoming = [0; 10];
    assert_eq!(session.read(&mut incoming), 10);
    assert_eq!(&incoming, b"peer-first");

    let full = session.flush(21);
    assert_eq!(full.len(), 1);
    socket.send(&full[0]).unwrap();
    let reply = receive_matching(&socket, |segment| {
        segment.command == SegmentCommand::Push && segment.payload == b"queued"
    });
    session.input(22, &reply).unwrap();
    assert_eq!(session.pending_segments(), 0);
    let mut echoed = [0; 6];
    assert_eq!(session.read(&mut echoed), 6);
    assert_eq!(&echoed, b"queued");
    for packet in session.flush(22) {
        socket.send(&packet).unwrap();
    }
    assert_eq!(peer.next_line(), "echoed");
    peer.finish();
}

#[test]
#[ignore = "requires the pinned Go peer; see README.md"]
fn pinned_go_congestion_trace_has_the_same_bursts_and_loss_transitions() {
    let executable = env::var_os("KCPTUN_GO_SESSION_PEER").expect("set KCPTUN_GO_SESSION_PEER");
    for (argument, expected) in [
        (
            "congestion",
            "bursts 1 2 2 2 4; timeout resets to 1; next burst 2",
        ),
        (
            "congestion-fast",
            "bursts 1 2 2 2 4; fast recovery reduces to 3; next burst 1",
        ),
    ] {
        let output = Command::new(&executable).arg(argument).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), expected);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Transfer {
    Clean,
    Congestion,
    InitialTimeout,
    FastFeedback,
    AdaptiveTimeout,
    DelayedAdaptiveTimeout,
}

impl Transfer {
    fn withheld_sequence(self) -> Option<u32> {
        match self {
            Self::Clean | Self::Congestion => None,
            Self::InitialTimeout | Self::FastFeedback => Some(0),
            Self::AdaptiveTimeout | Self::DelayedAdaptiveTimeout => Some(1),
        }
    }

    fn send_limit(self, length: usize, warm_ack: Option<u32>, retry: Option<u32>) -> usize {
        const MAX_PAYLOAD: usize = 104;
        match self {
            Self::InitialTimeout if retry.is_none() => MAX_PAYLOAD,
            Self::AdaptiveTimeout | Self::DelayedAdaptiveTimeout if warm_ack.is_none() => {
                MAX_PAYLOAD
            }
            Self::AdaptiveTimeout | Self::DelayedAdaptiveTimeout if retry.is_none() => {
                2 * MAX_PAYLOAD
            }
            _ => length,
        }
    }
}

fn echo_with_pinned_go(executable: &std::ffi::OsStr, transfer: Transfer) {
    let plain: Vec<_> = (0usize..5918)
        .map(|index| (index * 73 + index / 16) as u8)
        .collect();
    let argument = if transfer == Transfer::Congestion {
        format!("cw:{}", plain.len())
    } else {
        plain.len().to_string()
    };
    let mut peer = GoPeer::start(executable, &argument);
    let target: SocketAddr = peer.next_line().parse().expect("Go loopback UDP address");
    assert!(target.ip().is_loopback());
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(target).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(5)))
        .unwrap();

    let mut session = Session::new(CONVERSATION, 128, 4, 4).unwrap();
    session.tune_retransmission(false, 30, 2);
    session.set_congestion_control(transfer == Transfer::Congestion);
    let mut sent = 0;
    let mut received = Vec::new();
    let mut packet_buffer = [0; 1500];
    let mut receive_buffer = [0; 117];
    let started = Instant::now();
    let mut withheld_at = None;
    let mut sent_later_sequence = false;
    let mut retry_at = None;
    let mut warm_ack = None;
    let mut fast_feedback = false;
    let mut higher_acks = Vec::new();
    while started.elapsed() < Duration::from_secs(5) {
        let limit = transfer.send_limit(plain.len(), warm_ack, retry_at);
        sent += session.write(&plain[sent..limit]);
        let now = started.elapsed().as_millis() as u32;
        let wait_for_fast_feedback = transfer == Transfer::FastFeedback
            && withheld_at.is_some()
            && retry_at.is_none()
            && !fast_feedback;
        let packets = if wait_for_fast_feedback {
            Vec::new()
        } else {
            session.flush(now)
        };
        for packet in packets {
            let mut remaining = packet.as_slice();
            let mut contains_withheld = false;
            while let Some(segment) = Segment::decode(&mut remaining) {
                if segment.command == SegmentCommand::Push {
                    contains_withheld |= Some(segment.sequence) == transfer.withheld_sequence();
                    if withheld_at.is_some() && retry_at.is_none() && segment.sequence > 0 {
                        sent_later_sequence = true;
                    }
                }
            }
            if contains_withheld {
                if withheld_at.is_none() {
                    withheld_at = Some(now);
                    continue;
                }
                retry_at.get_or_insert(now);
            }
            assert_eq!(socket.send(&packet).unwrap(), packet.len());
        }
        if received.len() == plain.len() && session.pending_segments() == 0 {
            break;
        }
        match socket.recv(&mut packet_buffer) {
            Ok(size) => {
                let packet = &packet_buffer[..size];
                let mut remaining = packet;
                let mut warm_timestamp = None;
                while let Some(segment) = Segment::decode(&mut remaining) {
                    if segment.command == SegmentCommand::Ack {
                        if segment.sequence == 0 && withheld_at.is_none() {
                            warm_timestamp = Some(segment.timestamp);
                        }
                        if segment.sequence > 0
                            && transfer == Transfer::FastFeedback
                            && retry_at.is_none()
                            && !higher_acks.contains(&segment.sequence)
                        {
                            higher_acks.push(segment.sequence);
                        }
                    }
                }
                if warm_timestamp.is_some()
                    && warm_ack.is_none()
                    && transfer == Transfer::DelayedAdaptiveTimeout
                {
                    std::thread::sleep(Duration::from_millis(45));
                }
                let arrival = started.elapsed().as_millis() as u32;
                if let Some(timestamp) = warm_timestamp {
                    warm_ack = Some(arrival - timestamp);
                }
                let flush_now = session.input(arrival, packet).unwrap() == Some(FlushMode::Full);
                if withheld_at.is_some() && retry_at.is_none() {
                    fast_feedback |= flush_now;
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => panic!("read loopback UDP: {error}"),
        }
        let size = session.read(&mut receive_buffer);
        received.extend_from_slice(&receive_buffer[..size]);
    }
    assert_eq!(sent, plain.len());
    assert_eq!(received.len(), plain.len());
    assert_eq!(received, plain);
    assert_eq!(session.pending_segments(), 0);
    assert_eq!(peer.next_line(), "echoed");
    peer.finish();
    if let Some(withheld_at) = withheld_at {
        let elapsed = retry_at.expect("withheld payload retransmitted") - withheld_at;
        match transfer {
            Transfer::FastFeedback => {
                assert!(sent_later_sequence && higher_acks.len() >= 2 && fast_feedback);
                assert!(elapsed < 200, "fast retransmission waited {elapsed} ms");
            }
            Transfer::AdaptiveTimeout | Transfer::DelayedAdaptiveTimeout => {
                let sample = warm_ack.expect("actual Go ACK for the initial send");
                let rto = (sample + 30.max((sample / 2) * 4)).clamp(100, 60_000);
                if transfer == Transfer::DelayedAdaptiveTimeout {
                    assert!(rto > 100, "delay must raise the RTO above its floor");
                }
                assert!(
                    (rto..rto + 100).contains(&elapsed),
                    "{sample} ms RTT gives {rto} ms RTO, retried after {elapsed} ms"
                );
            }
            Transfer::InitialTimeout => assert!((200..300).contains(&elapsed)),
            Transfer::Clean | Transfer::Congestion => unreachable!(),
        }
        eprintln!(
            "{transfer:?}: retransmitted after {elapsed} ms, warm RTT {warm_ack:?}, {} higher ACKs",
            higher_acks.len()
        );
    } else {
        assert!(matches!(transfer, Transfer::Clean | Transfer::Congestion));
    }
}

#[test]
#[ignore = "requires the pinned Go peer; see README.md"]
fn pinned_go_stream_echo_drives_adaptive_and_fast_resends() {
    let executable = env::var_os("KCPTUN_GO_SESSION_PEER").expect("set KCPTUN_GO_SESSION_PEER");
    for transfer in [
        Transfer::Clean,
        Transfer::Congestion,
        Transfer::InitialTimeout,
        Transfer::FastFeedback,
        Transfer::AdaptiveTimeout,
        Transfer::DelayedAdaptiveTimeout,
    ] {
        echo_with_pinned_go(&executable, transfer);
    }
}
