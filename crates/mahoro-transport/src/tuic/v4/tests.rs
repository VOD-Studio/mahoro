use std::net::SocketAddr;

use super::*;

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../rust/app-cases/fixtures/tuic-v4-wire-vectors.txt"
));

fn vectors(kind: &str) -> impl Iterator<Item = Vec<&'static str>> + '_ {
    VECTORS
        .lines()
        .map(|line| line.split('|').collect::<Vec<_>>())
        .filter(move |fields| fields[0] == kind)
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn describe(packet: &Packet) -> String {
    format!(
        "{:02x},{},{},{},{},{},{}:{}",
        packet.version,
        PACKET,
        packet.assoc_id,
        packet.len,
        hex(&packet.address.addr),
        packet.address.kind,
        packet.address.port,
        hex(&packet.data)
    )
}

fn address(text: &str) -> Address {
    Address::from_socket_addr(text.parse().unwrap())
}

#[test]
fn overhead_counts_an_ipv6_packet_header() {
    assert_eq!(
        vectors("overhead").next().unwrap()[1],
        PACKET_OVERHEAD.to_string()
    );
    let header = Packet::new(0, address("[::]:0"), Vec::new()).to_bytes();
    assert_eq!(header.len(), PACKET_OVERHEAD);
}

#[test]
fn tokens_hash_with_blake3() {
    let mut checked = 0;
    for fields in vectors("token") {
        let input = String::from_utf8(unhex(fields[1])).unwrap();
        assert_eq!(hex(&token(&input)), fields[2], "{input:?}");
        checked += 1;
    }
    assert_eq!(checked, 4);
}

#[test]
fn commands_encode_like_the_pinned_client() {
    let commands = [
        ("authenticate", authenticate(token("fixture-token"))),
        ("dissociate", dissociate(0xdead_beef)),
        ("heartbeat", heartbeat()),
        ("response-succeed", response(RESPONSE_SUCCEED)),
        ("response-failed", response(RESPONSE_FAILED)),
        (
            "packet",
            Packet::new(0x1234_5678, address("192.0.2.1:53"), b"abc".to_vec()).to_bytes(),
        ),
        (
            "packet-empty",
            Packet::new(0, address("[2001:db8::1]:443"), Vec::new()).to_bytes(),
        ),
        (
            "packet-domain",
            Packet::new(
                0xffff_ffff,
                Address::from_target("example.com", None, 80),
                b"hi".to_vec(),
            )
            .to_bytes(),
        ),
        (
            "packet-size-mismatch",
            Packet {
                len: 5,
                ..Packet::new(1, address("192.0.2.1:53"), b"abc".to_vec())
            }
            .to_bytes(),
        ),
    ];
    let expected: Vec<_> = vectors("encode").collect();
    assert_eq!(expected.len(), commands.len());
    for (name, bytes) in commands {
        let vector = expected.iter().find(|fields| fields[1] == name).unwrap();
        assert_eq!(hex(&bytes), vector[2], "{name}");
    }
}

#[test]
fn connect_targets_follow_the_metadata_address_type() {
    let mut checked = 0;
    for fields in vectors("connect") {
        let [_, host, ip, port, expected] = fields[..] else {
            panic!("malformed connect vector");
        };
        let address = Address::from_target(host, ip.parse().ok(), port.parse().unwrap());
        assert_eq!(hex(&connect(&address)), expected, "{host:?} {ip:?}");
        checked += 1;
    }
    assert_eq!(checked, 8);
}

#[test]
fn udp_targets_are_unmapped_without_zones() {
    let mut checked = 0;
    for fields in vectors("socket") {
        let [_, input, expected] = fields[..] else {
            panic!("malformed socket vector");
        };
        let input = match input.split_once('%') {
            Some((ip, rest)) => format!("{ip}{}", &rest[rest.find(']').unwrap()..]),
            None => input.to_owned(),
        };
        let mut bytes = Vec::new();
        encode_address(&address(&input), &mut bytes);
        assert_eq!(hex(&bytes), expected, "{input}");
        checked += 1;
    }
    assert_eq!(checked, 5);
}

#[test]
fn packets_decode_with_the_reference_reader() {
    let mut checked = 0;
    for fields in vectors("decode") {
        let input = unhex(fields[1]);
        match (Packet::decode(&input), fields[2]) {
            (Ok((packet, used)), "ok") => {
                assert_eq!(describe(&packet), fields[3], "{}", fields[1]);
                // The QUIC relay mode forwards packets re-encoded.
                assert_eq!(hex(&packet.to_bytes()), fields[4], "{}", fields[1]);
                assert_eq!(hex(&input[used..]), fields[5], "{}", fields[1]);
            }
            (Err(error), "err") => assert_eq!(error.to_string(), fields[3], "{}", fields[1]),
            (result, _) => panic!("{} decoded as {result:?}, expected {fields:?}", fields[1]),
        }
        checked += 1;
    }
    assert_eq!(checked, 26);
}

#[test]
fn responses_decode_with_the_reference_reader() {
    let mut checked = 0;
    for fields in vectors("response") {
        let input = unhex(fields[1]);
        match (decode_response(&input), fields[2]) {
            (Ok((reply, used)), "ok") => {
                assert_eq!(reply.to_string(), fields[3], "{}", fields[1]);
                assert_eq!(
                    (reply == RESPONSE_SUCCEED).to_string(),
                    fields[4],
                    "{}",
                    fields[1]
                );
                assert_eq!(
                    (reply == RESPONSE_FAILED).to_string(),
                    fields[5],
                    "{}",
                    fields[1]
                );
                assert_eq!(hex(&input[used..]), fields[6], "{}", fields[1]);
            }
            (Err(error), "err") => assert_eq!(error.to_string(), fields[3], "{}", fields[1]),
            (result, _) => panic!("{} decoded as {result:?}, expected {fields:?}", fields[1]),
        }
        checked += 1;
    }
    assert_eq!(checked, 9);
}

#[test]
fn addresses_keep_their_raw_bytes_for_sources() {
    let (packet, _) = Packet::decode(&unhex("04020000000400010900356162")).unwrap();
    assert_eq!(packet.address.socket_addr(), None);
    let source: SocketAddr = "192.0.2.1:53".parse().unwrap();
    assert_eq!(address("192.0.2.1:53").socket_addr(), Some(source));
}
