use openvpn_framing_rs::ControlPacket;
use openvpn_framing_rs::tls_auth::TlsAuth;

#[test]
fn all_pinned_digests_match_go_in_each_key_direction() {
    let key = std::array::from_fn(|index| index as u8);
    let mut count = 0;
    for row in include_str!("go-tls-auth.tsv").lines() {
        let fields: Vec<_> = row.split('\t').collect();
        let [digest, send, receive, size, id, stamp, plain, protected] = fields.as_slice() else {
            panic!("invalid Go fixture row: {row}");
        };
        let sender = TlsAuth::new(&key, send, digest).unwrap();
        let receiver = TlsAuth::new(&key, receive, digest).unwrap();
        assert_eq!(sender.tag_size(), size.parse::<usize>().unwrap());
        let packet_id = id.parse().unwrap();
        let unix_time = stamp.parse().unwrap();
        let plain = hex::decode(plain).unwrap();
        let expected = hex::decode(protected).unwrap();
        let control = ControlPacket::decode(&plain).unwrap();
        assert_eq!(
            sender.protect(&control, packet_id, unix_time).unwrap(),
            expected,
            "{digest}/{send}"
        );
        let opened = receiver.unprotect(&expected).unwrap();
        assert_eq!(opened.packet_id, packet_id);
        assert_eq!(opened.unix_time, unix_time);
        assert_eq!(opened.packet().unwrap(), control);
        count += 1;
    }
    assert_eq!(count, 15);
    assert!(TlsAuth::new(&key, "2", "SHA256").is_err());
    assert!(TlsAuth::new(&key, "", "unsupported").is_err());
}
