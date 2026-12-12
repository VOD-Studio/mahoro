use openvpn_framing_rs::cipher_policy::{CipherPolicy, DataCipher};
use openvpn_framing_rs::push::PushReply;

#[test]
fn negotiated_cipher_order_and_fallback_match_pinned_go() {
    let mut count = 0;
    for row in include_str!("go-cipher-policy.tsv").lines() {
        let fields: Vec<_> = row.split('\t').collect();
        let [name, primary, preferred, fallback, list, legacy, expected] = fields.as_slice() else {
            panic!("invalid Go fixture row: {row}");
        };
        let preferred = preferred
            .split(':')
            .filter(|name| *name != "-")
            .map(|name| DataCipher::parse(name).unwrap())
            .collect::<Vec<_>>();
        let policy = CipherPolicy {
            primary: DataCipher::parse(primary).unwrap(),
            preferred: &preferred,
            fallback: DataCipher::parse(fallback),
        };
        let mut message = String::from("PUSH_REPLY");
        if *list != "-" {
            message.push_str(",data-ciphers ");
            message.push_str(list);
        }
        if *legacy != "-" {
            message.push_str(",cipher ");
            message.push_str(legacy);
        }
        let push = PushReply::parse_segment(&message).unwrap();
        match policy.negotiate(&push) {
            Ok(cipher) => assert_eq!(cipher.name(), *expected, "{name}"),
            Err(_) => assert_eq!(*expected, "none", "{name}"),
        }
        count += 1;
    }
    assert_eq!(count, 13);
}
