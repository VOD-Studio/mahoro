use openvpn_framing_rs::ControlPacket;
use openvpn_framing_rs::tls_crypt::{Role, TlsCrypt};

#[test]
fn control_packets_match_pinned_go_in_both_directions() {
    let key = std::array::from_fn(|index| index as u8);
    let client = TlsCrypt::new(&key, Role::Client);
    let server = TlsCrypt::new(&key, Role::Server);
    let mut count = 0;
    for row in include_str!("go-tls-crypt.tsv").lines() {
        let fields: Vec<_> = row.split('\t').collect();
        let [name, role, id, stamp, plain, protected] = fields.as_slice() else {
            panic!("invalid Go fixture row: {row}");
        };
        let (sender, receiver) = match *role {
            "client" => (&client, &server),
            "server" => (&server, &client),
            _ => panic!("unknown sender: {role}"),
        };
        let packet_id = id.parse().unwrap();
        let unix_time = stamp.parse().unwrap();
        let plain = hex::decode(plain).unwrap();
        let expected = hex::decode(protected).unwrap();
        let control = ControlPacket::decode(&plain).unwrap();
        assert_eq!(
            sender.protect(&control, packet_id, unix_time).unwrap(),
            expected,
            "{name}"
        );
        let opened = receiver.unprotect(&expected).unwrap();
        assert_eq!(opened.packet_id, packet_id, "{name}");
        assert_eq!(opened.unix_time, unix_time, "{name}");
        assert_eq!(opened.packet().unwrap(), control, "{name}");
        assert!(sender.unprotect(&expected).is_err(), "{name}");
        count += 1;
    }
    assert_eq!(count, 6);
}
