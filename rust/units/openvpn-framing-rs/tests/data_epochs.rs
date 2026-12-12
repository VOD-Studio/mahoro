use std::io::ErrorKind;
use std::time::{Duration, Instant};

use openvpn_framing_rs::cipher_policy::DataCipher;
use openvpn_framing_rs::data_channel::DataChannel;
use openvpn_framing_rs::data_epochs::{DataEpochs, next_key_id};
use openvpn_framing_rs::key_method::{DirectionKeys, SessionKeys};
use zeroize::Zeroizing;

const BODY: [u8; 4] = [0x45, 0, 0, 20];

fn channel(cipher: DataCipher, id: u8, peer: bool) -> DataChannel {
    let make_keys = |seed| DirectionKeys {
        cipher: Zeroizing::new(vec![seed; cipher.key_length()]),
        hmac: Zeroizing::new([seed + 0x20; 64]),
    };
    let local = make_keys(id + 0x10);
    let remote = make_keys(id + 0x20);
    let (send, receive) = if peer {
        (remote, local)
    } else {
        (local, remote)
    };
    DataChannel::new(
        &SessionKeys { send, receive },
        cipher,
        "SHA256",
        Some(7),
        id,
    )
    .unwrap()
}

#[test]
fn retiring_data_channel_selection_matches_the_pinned_client() {
    let now = Instant::now() + Duration::from_secs(180);
    let mut rows = include_str!("go-data-epochs.tsv").lines().peekable();
    let mut observations = 0;
    while let Some(profile) = rows.next() {
        let columns: Vec<_> = profile.split('\t').collect();
        let ["profile", cipher, window] = columns.as_slice() else {
            panic!("unexpected profile: {profile}");
        };
        let cipher = DataCipher::parse(cipher).unwrap();
        let window = Duration::from_secs(window.parse().unwrap());
        assert_eq!(rows.next().unwrap(), "install\t0");
        let mut client = DataEpochs::new(channel(cipher, 0, false), window);
        let mut peers: Vec<_> = (0..=7).map(|id| channel(cipher, id, true)).collect();
        while rows.peek().is_some_and(|row| !row.starts_with("profile\t")) {
            let row = rows.next().unwrap();
            let fields: Vec<_> = row.split('\t').collect();
            match fields.as_slice() {
                ["stage", age] => {
                    let accepted = now - Duration::from_secs(age.parse().unwrap());
                    client.prepare_rekey(accepted).unwrap();
                }
                ["install", key] => {
                    let id = key.parse().unwrap();
                    client.install(channel(cipher, id, false), now).unwrap();
                }
                ["send", "paused"] => {
                    let error = client.encrypt(&BODY, now).unwrap_err();
                    assert_eq!(error.kind(), ErrorKind::WouldBlock, "{profile}");
                    observations += 1;
                }
                ["send", key] => {
                    let id: usize = key.parse().unwrap();
                    let wire = client.encrypt(&BODY, now).unwrap();
                    assert_eq!((wire[0] & 7) as usize, id, "{profile}");
                    assert_eq!(peers[id].decrypt(&wire).unwrap(), BODY, "{profile}");
                    observations += 1;
                }
                ["receive", key, result] => {
                    let id: usize = key.parse().unwrap();
                    let wire = peers[id].encrypt(&BODY).unwrap();
                    let decoded = client.decrypt(&wire, now);
                    if *result == "accepted" {
                        assert_eq!(decoded.unwrap(), BODY, "{profile}");
                    } else {
                        assert_eq!(*result, "rejected");
                        assert_eq!(decoded.unwrap_err().kind(), ErrorKind::InvalidData);
                    }
                    observations += 1;
                }
                _ => panic!("unexpected Go observation: {row}"),
            }
        }
    }
    assert_eq!(observations, 28);
}

#[test]
fn repeated_stage_does_not_extend_retirement_or_reset_key_ids() {
    assert_eq!(
        (0..=7).map(next_key_id).collect::<Vec<_>>(),
        [1, 2, 3, 4, 5, 6, 7, 1]
    );
    let cipher = DataCipher::Aes128Gcm;
    let start = Instant::now();
    let window = Duration::from_secs(5);
    let mut client = DataEpochs::new(channel(cipher, 7, false), window);
    client.prepare_rekey(start).unwrap();
    client.prepare_rekey(start + window).unwrap();
    assert_eq!(client.encrypt(&BODY, start + window).unwrap()[0] & 7, 7);
    let after = start + window + Duration::from_nanos(1);
    assert_eq!(
        client.encrypt(&BODY, after).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert!(client.install(channel(cipher, 0, false), after).is_err());
    assert_eq!(
        client.encrypt(&BODY, after).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    client.install(channel(cipher, 1, false), after).unwrap();
    assert_eq!(client.encrypt(&BODY, after).unwrap()[0] & 7, 1);
}
