use openvpn_framing_rs::key_method::{ClientRecord, RandomPair, ServerRecord};
use sha2::{Digest, Sha256};

#[test]
fn key_method_records_and_following_control_text_match_go() {
    let pre_master = std::array::from_fn(|index| index as u8);
    let random = RandomPair {
        first: [0x11; 32],
        second: [0x22; 32],
    };
    let long_options = vec![b'a'; 65540];
    let mut count = 0;
    for row in include_str!("go-key-method.tsv").lines() {
        let fields: Vec<_> = row.split('\t').collect();
        match fields.as_slice() {
            ["client", name, length, digest, exact] => {
                let mut record = ClientRecord {
                    pre_master: &pre_master,
                    random: &random,
                    options: &[],
                    username: &[],
                    password: &[],
                    peer_info: &[],
                };
                match *name {
                    "empty" => (),
                    "credentials" => {
                        record.options = b"V4,dev-type tun,cipher AES-128-GCM";
                        record.username = "fixture-é".as_bytes();
                        record.password = b"local-fixture-password";
                        record.peer_info = b"IV_VER=2.6\nIV_PROTO=990\n";
                    }
                    "long-options" => record.options = &long_options,
                    _ => panic!("unknown client fixture {name}"),
                }
                let wire = record.encode();
                assert_eq!(wire.len(), length.parse::<usize>().unwrap(), "{name}");
                assert_eq!(
                    hex::encode(Sha256::digest(wire.as_slice())),
                    *digest,
                    "{name}"
                );
                if *exact != "-" {
                    assert_eq!(*wire, hex::decode(exact).unwrap(), "{name}");
                }
            }
            [
                "server",
                name,
                wire,
                complete,
                options,
                username,
                password,
                peer_info,
                tail,
            ] => {
                let wire = decode(wire);
                let (record, rest) = ServerRecord::decode(&wire).unwrap();
                assert_eq!(record.random, random, "{name}");
                assert_eq!(record.options, decode(options), "{name}");
                assert_eq!(record.username, decode(username), "{name}");
                assert_eq!(record.password, decode(password), "{name}");
                assert_eq!(record.peer_info, decode(peer_info), "{name}");
                assert_eq!(rest, decode(tail), "{name}");
                let complete = complete.parse::<usize>().unwrap();
                let expected = (complete != 0).then_some(complete);
                assert_eq!(ServerRecord::complete_length(&wire), expected, "{name}");
                for size in 0..complete {
                    assert!(
                        ServerRecord::complete_length(&wire[..size]).is_none(),
                        "{name}"
                    );
                }
            }
            _ => panic!("unexpected fixture line: {row}"),
        }
        count += 1;
    }
    assert_eq!(count, 8);
}

fn decode(field: &str) -> Vec<u8> {
    if field == "-" {
        return Vec::new();
    }
    hex::decode(field).unwrap()
}
