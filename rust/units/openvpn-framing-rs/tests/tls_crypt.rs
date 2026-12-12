use openvpn_framing_rs::ControlPacket;
use openvpn_framing_rs::tls_crypt::{Role, TlsCrypt, decode_static_key};
use sha2::{Digest, Sha256};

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

#[test]
fn static_key_files_match_the_pinned_go_parser() {
    let original = std::array::from_fn::<_, 256, _>(|index| index as u8);
    let raw = hex::encode(original);
    let mut block = String::from("  # fixture\r\n-----BEGIN OpenVPN Static key V1-----\r\n\r\n");
    for line in raw.as_bytes().as_chunks::<32>().0 {
        block.push_str("  ");
        block.push_str(&std::str::from_utf8(line).unwrap().to_ascii_uppercase());
        block.push_str("  \r\n");
    }
    block.push_str("-----END OpenVPN Static key V1-----\r\n");
    let parsed = [
        ("raw", raw.clone()),
        ("block", block.clone()),
        (
            "split-nibble",
            format!("{}\n   # between lines\n{}", &raw[..33], &raw[33..]),
        ),
        (
            "block-suffix",
            block.replace("Static key V1", "Static key V1 fixture"),
        ),
    ];
    let mut output = String::new();
    for (name, input) in parsed {
        use std::fmt::Write as _;
        let decoded = decode_static_key(&input).unwrap();
        assert_eq!(*decoded, original, "{name}");
        let digest = hex::encode(Sha256::digest(decoded.as_slice()));
        writeln!(output, "{name}\t{digest}").unwrap();
    }
    assert_eq!(output, include_str!("go-static-key.tsv"));
    assert!(decode_static_key(&raw[..511]).is_err());
    assert!(decode_static_key(&raw.replacen('0', "z", 1)).is_err());
}
