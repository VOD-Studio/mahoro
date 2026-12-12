use openvpn_framing_rs::key_method::{RandomPair, derive_client_keys};

#[test]
fn both_data_channel_key_directions_match_pinned_go() {
    let pre_master = std::array::from_fn(|index| index as u8 + 1);
    let client = RandomPair {
        first: std::array::from_fn(|index| index as u8 + 2),
        second: std::array::from_fn(|index| index as u8 + 3),
    };
    let server = RandomPair {
        first: std::array::from_fn(|index| index as u8 + 4),
        second: std::array::from_fn(|index| index as u8 + 5),
    };
    let mut count = 0;
    for row in include_str!("go-key-derive.tsv").lines() {
        let fields: Vec<_> = row.split('\t').collect();
        let [
            name,
            length,
            client_id,
            server_id,
            send_key,
            send_mac,
            receive_key,
            receive_mac,
        ] = fields.as_slice()
        else {
            panic!("invalid Go fixture row: {row}");
        };
        let keys = derive_client_keys(
            &pre_master,
            &client,
            &server,
            hex::decode(client_id).unwrap().try_into().unwrap(),
            hex::decode(server_id).unwrap().try_into().unwrap(),
            length.parse().unwrap(),
        )
        .unwrap();
        assert_eq!(
            keys.send.cipher.as_slice(),
            hex::decode(send_key).unwrap(),
            "{name}"
        );
        assert_eq!(
            keys.send.hmac.as_slice(),
            hex::decode(send_mac).unwrap(),
            "{name}"
        );
        assert_eq!(
            keys.receive.cipher.as_slice(),
            hex::decode(receive_key).unwrap(),
            "{name}"
        );
        assert_eq!(
            keys.receive.hmac.as_slice(),
            hex::decode(receive_mac).unwrap(),
            "{name}"
        );
        count += 1;
    }
    assert_eq!(count, 4);
    assert!(derive_client_keys(&pre_master, &client, &server, [1; 8], [2; 8], 15).is_err());
}
