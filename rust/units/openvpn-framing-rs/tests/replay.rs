use std::time::{Duration, Instant};

use openvpn_framing_rs::replay::ReplayWindow;
use openvpn_framing_rs::tls_crypt::{Role, TlsCrypt};
use openvpn_framing_rs::{ControlOpcode, ControlPacket};

#[test]
fn protected_reordering_and_retransmission_match_pinned_go() {
    let key = std::array::from_fn(|index| index as u8);
    let sender = TlsCrypt::new(&key, Role::Server);
    let receiver = TlsCrypt::new(&key, Role::Client);
    let mut replay = ReplayWindow::default();
    let packet = ControlPacket {
        opcode: ControlOpcode::Control,
        key_id: 0,
        local_session: [8, 7, 6, 5, 4, 3, 2, 1],
        ack_ids: Vec::new(),
        ack_remote_session: [0; 8],
        message_id: 0,
        payload: &[0x5a],
    };
    let start = Instant::now();
    let mut count = 0;
    for row in include_str!("go-replay.tsv").lines() {
        let fields: Vec<_> = row.split('\t').collect();
        let [step, id, timestamp, expected] = fields.as_slice() else {
            panic!("invalid Go fixture line: {row}");
        };
        let protected = sender
            .protect(&packet, id.parse().unwrap(), timestamp.parse().unwrap())
            .unwrap();
        let opened = receiver.unprotect(&protected).unwrap();
        assert_eq!(
            replay.admit(
                opened.packet_id,
                opened.unix_time,
                start + Duration::from_millis(count)
            ),
            expected.parse::<bool>().unwrap(),
            "{step}"
        );
        count += 1;
    }
    assert_eq!(count, 10);
}

#[test]
fn disallows_expired_holes_and_tracks_the_exact_window_boundary() {
    let start = Instant::now();
    let mut replay = ReplayWindow::default();
    assert!(!replay.admit(0, 100, start));
    assert!(replay.admit(10, 100, start));
    assert!(replay.admit(12, 100, start + Duration::from_secs(2)));
    assert!(replay.admit(11, 100, start + Duration::from_secs(15)));
    let after_expiration = start + Duration::from_millis(15_001);
    assert!(!replay.admit(9, 100, after_expiration));
    assert!(replay.admit(13, 100, after_expiration));
    assert!(!replay.admit(10, 100, after_expiration));

    assert!(replay.admit(70, 101, after_expiration));
    assert!(replay.admit(7, 101, after_expiration));
    assert!(!replay.admit(6, 101, after_expiration));
    assert!(!replay.admit(69, 100, after_expiration));
    assert!(replay.admit(200, 101, after_expiration));
    assert!(replay.admit(137, 101, after_expiration));
    assert!(!replay.admit(136, 101, after_expiration));
}
