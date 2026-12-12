use std::io::Write;
use std::process::{Command, Stdio};

use openvpn_framing_rs::cipher_policy::DataCipher;
use openvpn_framing_rs::data_cbc::DataChannel;
use openvpn_framing_rs::key_method::{RandomPair, SessionKeys, derive_client_keys};
use openvpn_framing_rs::push::PEER_ID_UNSET;

fn keys(suite: DataCipher) -> SessionKeys {
    derive_client_keys(
        &std::array::from_fn(|i| i as u8 + 1),
        &RandomPair {
            first: std::array::from_fn(|i| i as u8 + 2),
            second: std::array::from_fn(|i| i as u8 + 3),
        },
        &RandomPair {
            first: std::array::from_fn(|i| i as u8 + 4),
            second: std::array::from_fn(|i| i as u8 + 5),
        },
        *b"client01",
        *b"server01",
        suite.key_length(),
    )
    .unwrap()
}

#[test]
fn authentication_failure_does_not_advance_cbc_replay_state() {
    let suite = DataCipher::Aes128Cbc;
    let keys = keys(suite);
    let mut sender = DataChannel::new(&keys, suite, "SHA256", Some(1), 0).unwrap();
    let reversed = SessionKeys {
        send: keys.receive,
        receive: keys.send,
    };
    let mut receiver = DataChannel::new(&reversed, suite, "SHA256", Some(1), 0).unwrap();
    let authentic = sender.encrypt(b"OpenVPN data").unwrap();
    let mut damaged = authentic.clone();
    damaged[4] ^= 1;
    assert!(receiver.decrypt(&damaged).is_err());
    assert_eq!(receiver.decrypt(&authentic).unwrap(), b"OpenVPN data");
    assert!(receiver.decrypt(&authentic).is_err());
}

#[test]
#[ignore = "requires OPENVPN_DATA_CBC_GO_PEER built against the pinned reference"]
fn all_cbc_ciphers_and_digests_interoperate_with_pinned_go() {
    let binary = std::env::var_os("OPENVPN_DATA_CBC_GO_PEER").unwrap();
    for suite in [
        DataCipher::Aes128Cbc,
        DataCipher::Aes192Cbc,
        DataCipher::Aes256Cbc,
    ] {
        for auth in ["MD5", "SHA1", "SHA256", "SHA384", "SHA512"] {
            for peer_id in [None, Some(0x010203)] {
                let mut rust = DataChannel::new(&keys(suite), suite, auth, peer_id, 3).unwrap();
                let packets = [0, 12, 1170, 12]
                    .map(|size| hex::encode(rust.encrypt(&vec![0x45; size]).unwrap()));
                let mut peer = Command::new(&binary)
                    .args([
                        suite.name(),
                        auth,
                        &suite.key_length().to_string(),
                        &peer_id.unwrap_or(PEER_ID_UNSET).to_string(),
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                {
                    let mut input = peer.stdin.take().unwrap();
                    for i in [2, 0, 1, 3, 1] {
                        writeln!(input, "{}", packets[i]).unwrap();
                    }
                }
                let output = peer.wait_with_output().unwrap();
                assert!(
                    output.status.success(),
                    "{suite:?}/{auth}/{peer_id:?}: {}",
                    String::from_utf8_lossy(&output.stderr),
                );
                let output = String::from_utf8(output.stdout).unwrap();
                let mut records = output.lines().map(|line| hex::decode(line).unwrap());
                for size in [1170, 0, 12, 12] {
                    let packet = records.next().unwrap();
                    assert_eq!(rust.decrypt(&packet).unwrap(), vec![0x60; size]);
                }
                assert!(rust.decrypt(&records.next().unwrap()).is_err());
                assert!(records.next().is_none());
            }
        }
    }
}
