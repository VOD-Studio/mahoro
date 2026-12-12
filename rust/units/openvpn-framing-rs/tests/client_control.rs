use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::Instant;

use openvpn_framing_rs::client_control::{ClientControl, Event, MAX_CONTROL_PAYLOAD, Protection};
use openvpn_framing_rs::tls_auth::TlsAuth;
use openvpn_framing_rs::tls_crypt::{Role, TlsCrypt};
use openvpn_framing_rs::tls_crypt_v2::TlsCryptV2;

#[test]
#[ignore = "set OPENVPN_CONTROL_GO_PEER to the pinned control peer"]
fn initial_control_session_recovers_loss_and_reordering_with_go() {
    let peer = std::env::var_os("OPENVPN_CONTROL_GO_PEER").unwrap();
    let key = std::array::from_fn(|index| index as u8);
    let mut body = key.to_vec();
    body.extend_from_slice(b"wrapped-client-key-fixture");
    let pem = pem::encode(&pem::Pem::new("OpenVPN tls-crypt-v2 client key", body));
    for (mode, protection) in [
        ("plain", Protection::Plain),
        (
            "auth",
            Protection::Auth(TlsAuth::new(&key, "1", "SHA384").unwrap()),
        ),
        (
            "crypt",
            Protection::Crypt(TlsCrypt::new(&key, Role::Client)),
        ),
        (
            "crypt-v2",
            Protection::CryptV2(TlsCryptV2::from_pem(pem.as_bytes()).unwrap()),
        ),
    ] {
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
