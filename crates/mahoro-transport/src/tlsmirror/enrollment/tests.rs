use super::*;

const WIRE: &str =
    include_str!("../../../../../rust/app-cases/fixtures/tlsmirror-wire-vectors.txt");

fn key() -> [u8; 32] {
    std::array::from_fn(|index| index as u8)
}

fn randoms() -> HandshakeRandoms {
    HandshakeRandoms {
        client: std::array::from_fn(|index| (32 + index) as u8),
        server: std::array::from_fn(|index| (64 + index) as u8),
    }
}

fn assert_error<T: std::fmt::Debug>(result: io::Result<T>, expected: &str) {
    let error = result.unwrap_err();
    if expected == "unexpected EOF" {
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    } else {
        assert_eq!(error.to_string(), expected);
    }
}

#[test]
fn enrollment_keys_and_wire_match_pinned_go() {
    let mut count = 0;
    for vector in WIRE.lines().filter(|line| line.starts_with("enrollment-")) {
        count += 1;
        let fields: Vec<_> = vector.split('|').collect();
        match fields.as_slice() {
            ["enrollment-encode", identifier, host, request_key, data] => {
                let key = key();
                let randoms = randoms();
                let secret = server_identifier(&key);
                assert_eq!(hex::encode(secret), *identifier);
                assert_eq!(server_host(&secret), *host);
                assert_eq!(hex::encode(randoms.request_key(&key)), *request_key);
                assert_eq!(hex::encode(wire::request(&secret, randoms)), *data);
            }
            ["enrollment-request", data, client, server, expected] => {
                let data = hex::decode(data).unwrap();
                let result = wire::randoms(&data);
                if expected.is_empty() {
                    let (left, right) = result.unwrap();
                    assert_eq!(hex::encode(left), *client);
                    assert_eq!(hex::encode(right), *server);
                } else {
                    assert_error(result, expected);
                }
            }
            ["enrollment-response", data, enrolled, expected] => {
                let data = hex::decode(data).unwrap();
                let result = wire::response(&data);
                if expected.is_empty() {
                    assert_eq!(result.unwrap(), enrolled.parse::<bool>().unwrap());
                } else {
                    assert_error(result, expected);
                }
            }
            _ => panic!("invalid vector: {vector}"),
        }
    }
    assert_eq!(count, 28);
}

#[test]
fn registration_is_unique_and_removed_with_its_carrier() {
    let registry = Arc::new(Registry::default());
    let key = key();
    let randoms = randoms();
    let active = registry.register(&key, randoms).unwrap();
    assert!(registry.contains(&key, randoms));
    assert!(!registry.contains(&[0; 32], randoms));
    assert!(registry.register(&key, randoms).is_none());
    drop(active);
    assert!(!registry.contains(&key, randoms));
    assert!(registry.register(&key, randoms).is_some());
}
