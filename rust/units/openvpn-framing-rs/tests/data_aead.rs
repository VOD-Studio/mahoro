use openvpn_framing_rs::data_aead::{DataChannel, Suite};
use openvpn_framing_rs::key_method::{RandomPair, SessionKeys, derive_client_keys};

#[test]
fn both_aead_data_headers_and_all_cipher_suites_match_pinned_go() {
    let pre_master = std::array::from_fn(|index| index as u8 + 1);
    let client_random = RandomPair {
        first: std::array::from_fn(|index| index as u8 + 2),
        second: std::array::from_fn(|index| index as u8 + 3),
    };
    let server_random = RandomPair {
        first: std::array::from_fn(|index| index as u8 + 4),
        second: std::array::from_fn(|index| index as u8 + 5),
    };
    let mut rows = include_str!("go-data-aead.tsv").lines();
    let mut count = 0;
    while let Some(row) = rows.next() {
        let fields: Vec<_> = row.split('\t').collect();
        let ["profile", name, size, peer, key_id] = fields.as_slice() else {
            panic!("invalid Go fixture row: {row}");
        };
        let suite = match *name {
            "AES-128-GCM" => Suite::Aes128Gcm,
            "AES-192-GCM" => Suite::Aes192Gcm,
            "AES-256-GCM" => Suite::Aes256Gcm,
            "CHACHA20-POLY1305" => Suite::ChaCha20Poly1305,
            _ => panic!("unexpected cipher suite: {name}"),
        };
        let key_id = key_id.parse().unwrap();
        let peer = peer.parse().unwrap();
        let peer = (peer != 0x00ff_ffff).then_some(peer);
        let keys = derive_client_keys(
            &pre_master,
            &client_random,
            &server_random,
            *b"client01",
            *b"server01",
            size.parse().unwrap(),
        )
        .unwrap();
        let mut client = DataChannel::new(&keys, suite, peer, key_id).unwrap();
        let reversed = SessionKeys {
            send: keys.receive,
            receive: keys.send,
        };
        let mut server = DataChannel::new(&reversed, suite, peer, key_id).unwrap();
        for role in ["client", "server"] {
            let (sender, receiver) = if role == "client" {
                (&mut client, &mut server)
            } else {
                (&mut server, &mut client)
            };
            let mut packets = Vec::new();
            for row in rows.by_ref().take(3) {
                let fields: Vec<_> = row.split('\t').collect();
                let [actual_role, payload, encrypted] = fields.as_slice() else {
                    panic!("invalid Go fixture row: {row}");
                };
                assert_eq!(*actual_role, role);
                let payload = hex::decode(payload).unwrap();
                let encrypted = hex::decode(encrypted).unwrap();
                assert_eq!(
                    sender.encrypt(&payload).unwrap(),
                    encrypted,
                    "{name} {role}"
                );
                packets.push((payload, encrypted));
                count += 1;
            }
            assert_eq!(packets.len(), 3);
            for i in [2, 0, 1] {
                let (payload, encrypted) = &packets[i];
                assert_eq!(
                    receiver.decrypt(encrypted).unwrap(),
                    *payload,
                    "{name} {role}"
                );
            }
            assert!(receiver.decrypt(&packets[1].1).is_err(), "{name} {role}");
        }
    }
    assert_eq!(count, 48);
}
