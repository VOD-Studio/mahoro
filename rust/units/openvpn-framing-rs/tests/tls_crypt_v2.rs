use openvpn_framing_rs::ControlPacket;
use openvpn_framing_rs::tls_crypt_v2::TlsCryptV2;

const LABEL: &str = "OpenVPN tls-crypt-v2 client key";
const WRAPPED: &[u8] = b"wrapped-client-key-fixture";

#[test]
fn initial_reset_and_retransmission_match_pinned_go() {
    let mut body: Vec<_> = (0..=255u8).collect();
    let no_wrapped = pem::encode(&pem::Pem::new(LABEL, body.clone()));
    assert!(TlsCryptV2::from_pem(no_wrapped.as_bytes()).is_err());
    body.extend_from_slice(WRAPPED);
    let key = pem::encode(&pem::Pem::new(LABEL, body));
    let client = TlsCryptV2::from_pem(key.as_bytes()).unwrap();
    let mut count = 0;
    for row in include_str!("go-tls-crypt-v2.tsv").lines() {
        let fields: Vec<_> = row.split('\t').collect();
        let [name, id, stamp, plain, protected] = fields.as_slice() else {
            panic!("invalid Go fixture row: {row}");
        };
        let packet_id = id.parse().unwrap();
        let unix_time = stamp.parse().unwrap();
        let plain = hex::decode(plain).unwrap();
        let control = ControlPacket::decode(&plain).unwrap();
        let expected = hex::decode(protected).unwrap();
        match *name {
            "reset" | "retry" | "control" => {
                let actual = client.protect(&control, packet_id, unix_time).unwrap();
                assert_eq!(actual, expected, "{name}");
                assert_eq!(actual.ends_with(WRAPPED), *name != "control", "{name}");
            }
            "reply" => {
                let opened = client.unprotect(&expected).unwrap();
                assert_eq!(opened.packet_id, packet_id);
                assert_eq!(opened.unix_time, unix_time);
                assert_eq!(opened.packet().unwrap(), control);
            }
            _ => panic!("unknown fixture: {name}"),
        }
        count += 1;
    }
    assert_eq!(count, 4);
}
