mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::protection_cases;
use mahoro_openvpn::client_control::{ClientControl, Event, MAX_CONTROL_PAYLOAD};

#[test]
#[ignore = "set OPENVPN_CONTROL_GO_PEER to the pinned control peer"]
fn initial_control_session_recovers_loss_and_reordering_with_go() {
    let peer = std::env::var_os("OPENVPN_CONTROL_GO_PEER").unwrap();
    for (mode, protection) in protection_cases() {
        let local = [1, 2, 3, 4, 5, 6, 7, 8];
        let remote = [8, 7, 6, 5, 4, 3, 2, 1];
        let mut controller = ClientControl::new(local, protection, 1_700_000_000).unwrap();
        let mut go = Command::new(&peer)
            .arg(mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = go.stdin.take().unwrap();
        let mut output = BufReader::new(go.stdout.take().unwrap());

        let initial = controller.send_reset().unwrap();
        let resend = controller.retransmit().unwrap();
        assert_eq!(resend.len(), 1, "{mode} reset retry");
        assert_eq!(initial == resend[0], mode == "plain", "{mode} packet ID");
        send(&mut input, &resend[0]);
        controller
            .input(&read(&mut output), Instant::now())
            .unwrap();
        assert_eq!(
            controller.pop_event(),
            Some(Event::ServerReset(remote)),
            "{mode}"
        );
        assert_eq!(controller.pending_messages(), 0, "{mode} reset ACK");

        let first = controller
            .send_control(vec![0x3a; MAX_CONTROL_PAYLOAD])
            .unwrap();
        let second = controller.send_control(b"client second".to_vec()).unwrap();
        send(&mut input, &second);
        let retry = controller.retransmit().unwrap();
        assert_eq!(retry.len(), 2, "{mode}");
        assert_eq!(first == retry[0], mode == "plain", "{mode} packet ID");
        send(&mut input, &retry[0]);

        let reply1 = read(&mut output);
        let reply2 = read(&mut output);
        controller.input(&reply2, Instant::now()).unwrap();
        assert!(controller.pop_event().is_none(), "{mode}");
        controller.input(&reply1, Instant::now()).unwrap();
        assert_eq!(
            controller.pop_event(),
            Some(Event::Payload(vec![0xbe; 32])),
            "{mode}"
        );
        assert_eq!(
            controller.pop_event(),
            Some(Event::Payload(b"server second".to_vec())),
            "{mode}"
        );
        controller.input(&reply1, Instant::now()).unwrap();
        assert!(controller.pop_event().is_none(), "{mode} duplicate");
        assert_eq!(controller.pending_messages(), 0, "{mode} application ACKs");
        send(&mut input, &controller.take_ack().unwrap().unwrap());
        drop(input);
        assert!(go.wait().unwrap().success(), "{mode}");
    }
}

fn send(mut writer: impl Write, bytes: &[u8]) {
    writeln!(writer, "{}", hex::encode(bytes)).unwrap();
}

fn read(mut reader: impl BufRead) -> Vec<u8> {
    let mut line = String::new();
    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
    hex::decode(line.trim_end()).unwrap()
}

#[test]
#[ignore = "set OPENVPN_CONTROL_GO_PEER to the pinned control peer"]
fn accepts_two_pinned_soft_resets_and_exchanges_new_epoch_control_packets() {
    let peer = std::env::var_os("OPENVPN_CONTROL_GO_PEER").unwrap();
    for (mode, protection) in protection_cases() {
        let local = [1, 2, 3, 4, 5, 6, 7, 8];
        let remote = [8, 7, 6, 5, 4, 3, 2, 1];
        let mut controller = ClientControl::new(local, protection, 1_700_000_000).unwrap();
        let mut go = Command::new(&peer)
            .args([mode, "rekey"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = go.stdin.take().unwrap();
        let mut output = BufReader::new(go.stdout.take().unwrap());

        send(&mut input, &controller.send_reset().unwrap());
        controller
            .input(&read(&mut output), Instant::now())
            .unwrap();
        assert_eq!(
            controller.pop_event(),
            Some(Event::ServerReset(remote)),
            "{mode}"
        );
        for epoch in 1..=2 {
            let old = read(&mut output);
            let reset = read(&mut output);
            let retry = read(&mut output);
            let received_at = Instant::now();
            let after = received_at + Duration::from_millis(1);
            controller.input(&reset, received_at).unwrap();
            controller.input(&retry, after).unwrap();
            let pending = controller.pending_peer_reset().unwrap();
            assert_eq!(pending.key_id, epoch, "{mode}");
            assert_eq!(pending.received_at, received_at, "{mode}");
            controller.input(&old, after).unwrap();
            assert_eq!(
                controller.pop_event(),
                Some(Event::Payload(b"retiring TLS data".to_vec())),
                "{mode}"
            );

            let response = controller.respond_to_peer_reset().unwrap();
            assert!(controller.pending_peer_reset().is_none(), "{mode}");
            let resend = controller.retransmit().unwrap();
            assert_eq!(resend.len(), 1, "{mode}");
            assert_eq!(response == resend[0], mode == "plain", "{mode}");
            send(&mut input, &resend[0]);
            send(
                &mut input,
                &controller
                    .send_control(b"new client TLS data".to_vec())
                    .unwrap(),
            );
            controller.input(&old, after).unwrap();
            assert!(controller.pop_event().is_none(), "{mode}");
            let first = read(&mut output);
            let second = read(&mut output);
            controller.input(&second, after).unwrap();
            assert!(controller.pop_event().is_none(), "{mode}");
            controller.input(&first, after).unwrap();
            for text in ["server TLS 1", "server TLS 2"] {
                assert_eq!(
                    controller.pop_event(),
                    Some(Event::Payload(text.as_bytes().to_vec())),
                    "{mode}"
                );
            }
            send(
                &mut input,
                &controller
                    .send_control(b"new epoch confirmed".to_vec())
                    .unwrap(),
            );
            controller.input(&read(&mut output), after).unwrap();
            assert_eq!(controller.pending_messages(), 0, "{mode}");
        }
        drop(input);
        assert!(go.wait().unwrap().success(), "{mode}");
    }
}
