use std::net::SocketAddr;

use super::frag::{Defragger, fragments};
use super::*;

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/fixtures/tuic-v5-wire-vectors.txt"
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
        "{:02x},{},{},{},{},{},{},{},{},{}:{}",
        packet.version,
        PACKET,
        packet.assoc_id,
        packet.packet_id,
        packet.frag_total,
        packet.frag_id,
        packet.size,
        hex(&packet.address.addr),
        packet.address.kind,
        packet.address.port,
        hex(&packet.data)
    )
}

fn v4() -> Address {
    Address::from_socket_addr("192.0.2.1:53".parse().unwrap())
}

fn v6() -> Address {
    Address::from_socket_addr("[2001:db8::1]:443".parse().unwrap())
}

fn none() -> Address {
    Address {
        kind: ATYP_NONE,
        ..v4()
    }
}

fn packet(
    assoc_id: u16,
    packet_id: u16,
    total: u8,
    id: u8,
    size: u16,
    address: Address,
    data: &[u8],
) -> Packet {
    Packet {
        version: VERSION,
        assoc_id,
        packet_id,
        frag_total: total,
        frag_id: id,
        size,
        address,
        data: data.to_vec(),
    }
}

#[test]
fn limits_keep_the_reference_overhead() {
    let [_, overhead, max] = vectors("overhead").next().unwrap()[..] else {
        panic!("missing overhead vector");
    };
    assert_eq!(PACKET_OVERHEAD.to_string(), overhead);
    assert_eq!(MAX_FRAG_SIZE.to_string(), max);
    let unspecified = Address::from_socket_addr("[::]:0".parse().unwrap());
    // The reference's BytesLen leaves out the size field.
    assert_eq!(
        packet(0, 0, 0, 0, 0, unspecified.clone(), &[])
            .to_bytes()
            .len(),
        PACKET_OVERHEAD + 2
    );
    assert_eq!(2 + 4 + 2 + unspecified.encoded_len(), PACKET_OVERHEAD);
}

#[test]
fn commands_encode_like_the_pinned_client() {
    let uuid: [u8; 16] = std::array::from_fn(|index| (index * 17) as u8);
    let token: [u8; 32] = std::array::from_fn(|index| index as u8);
    let packets = [
        ("authenticate", authenticate(uuid, token)),
        ("dissociate", dissociate(0xbeef)),
        ("heartbeat", heartbeat()),
        (
            "packet",
            packet(0x1234, 0xabcd, 1, 0, 3, v4(), b"abc").to_bytes(),
        ),
        (
            "packet-none",
            packet(1, 2, 3, 1, 3, none(), b"abc").to_bytes(),
        ),
        (
            "packet-size-mismatch",
            packet(1, 2, 1, 0, 5, v4(), b"abc").to_bytes(),
        ),
    ];
    let expected: Vec<_> = vectors("encode").collect();
    assert_eq!(expected.len(), packets.len());
    for (name, bytes) in packets {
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
        let address = Address::from_socket_addr(input.parse::<SocketAddr>().unwrap());
        let mut bytes = Vec::new();
        address.encode(&mut bytes);
        assert_eq!(hex(&bytes), expected, "{input}");
        assert_eq!(
            address.socket_addr().map(|addr| addr.port()),
            Some(address.port)
        );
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
                assert_eq!(hex(&input[used..]), fields[4], "{}", fields[1]);
            }
            (Err(error), "err") => assert_eq!(error.to_string(), fields[3], "{}", fields[1]),
            (result, _) => panic!("{} decoded as {result:?}, expected {fields:?}", fields[1]),
        }
        checked += 1;
    }
    assert_eq!(checked, 21);
    assert_eq!(command_head(&[0x05]), Err(DecodeError::Eof));
    assert_eq!(command_head(&[0x07, HEARTBEAT, 0]), Ok((0x07, HEARTBEAT)));
}

#[test]
fn fragments_match_datagrams_sent_by_the_pinned_client() {
    let cases = [
        ("three", v4(), 10, 4),
        ("exact", v6(), 8, 4),
        ("single", v4(), 3, 4),
        ("empty", v4(), 0, 4),
    ];
    for (name, address, len, frag_size) in cases {
        let payload: Vec<u8> = (0..len).map(|index| index as u8).collect();
        let whole = packet(0x0102, 0x0304, 1, 0, len as u16, address, &payload);
        let datagrams = fragments(&whole, frag_size).unwrap();
        let summary = vectors("frags").find(|fields| fields[1] == name).unwrap();
        assert_eq!(datagrams.len().to_string(), summary[4], "{name}");
        let expected: Vec<_> = vectors("frag").filter(|fields| fields[1] == name).collect();
        assert_eq!(expected.len(), datagrams.len(), "{name}");
        for (datagram, fields) in datagrams.iter().zip(expected) {
            assert_eq!(hex(datagram), fields[2], "{name}");
        }
    }
    assert!(fragments(&packet(1, 2, 1, 0, 1, v4(), b"x"), 0).is_none());
}

#[test]
fn fragment_count_must_fit_before_any_datagram_is_built() {
    // The pinned client's "wrapped-count" snapshot encodes 257 as one and repeats
    // ID zero. Such chunks are delivered separately, not as the original packet.
    let wrapped = Packet::new(1, 2, v4(), vec![0; 257]);
    assert!(fragments(&wrapped, 1).is_none());

    for address in [v4(), v6()] {
        for count in [255, 256, 257] {
            let payload = (0..count * 4).map(|n| n as u8).collect();
            let whole = Packet::new(1, 2, address.clone(), payload);
            let result = fragments(&whole, 4);
            if count > 255 {
                assert!(result.is_none(), "{count} cannot fit in FRAG_TOTAL");
                continue;
            }
            let datagrams = result.unwrap();
            assert_eq!(datagrams.len(), count);
            let mut defragger = Defragger::default();
            for (index, datagram) in datagrams.iter().enumerate() {
                let (fragment, used) = Packet::decode(datagram).unwrap();
                assert_eq!(used, datagram.len());
                assert_eq!(fragment.frag_total, 255);
                assert_eq!(usize::from(fragment.frag_id), index);
                let delivered = defragger.feed(fragment);
                if index + 1 == count {
                    assert!(delivered.as_ref() == Some(&whole));
                } else {
                    assert!(delivered.is_none());
                }
            }
        }
    }
}

#[test]
fn defragmentation_matches_the_reference_bags() {
    let frag = |pkt, total, id, address: Address, data: &str| {
        packet(
            9,
            pkt,
            total,
            id,
            data.len() as u16,
            address,
            data.as_bytes(),
        )
    };
    let sequences = [
        (
            "single",
            vec![
                frag(1, 1, 0, v4(), "one"),
                packet(9, 1, 1, 0, 7, v4(), b"abc"),
            ],
        ),
        ("zero-total", vec![frag(1, 0, 5, v4(), "zero")]),
        (
            "ordered",
            vec![
                frag(2, 3, 0, v6(), "ab"),
                frag(2, 3, 1, none(), "cd"),
                frag(2, 3, 2, none(), "e"),
            ],
        ),
        (
            "reversed",
            vec![
                frag(3, 3, 2, none(), "e"),
                frag(3, 3, 0, v4(), "ab"),
                frag(3, 3, 1, none(), "cd"),
            ],
        ),
        (
            "duplicate",
            vec![
                frag(4, 2, 0, v4(), "ab"),
                frag(4, 2, 0, v4(), "xx"),
                frag(4, 2, 1, none(), "cd"),
            ],
        ),
        (
            "out-of-range",
            vec![frag(5, 2, 2, v4(), "ab"), frag(5, 2, 3, v4(), "cd")],
        ),
        (
            "total-change",
            vec![
                frag(6, 3, 0, v4(), "ab"),
                frag(6, 2, 1, none(), "cd"),
                frag(6, 2, 0, v6(), "xy"),
            ],
        ),
        (
            "interleaved",
            vec![
                frag(7, 2, 0, v4(), "a1"),
                frag(8, 2, 0, v6(), "b1"),
                frag(7, 2, 1, none(), "a2"),
                frag(8, 2, 1, none(), "b2"),
            ],
        ),
        (
            "reuse",
            vec![
                frag(9, 2, 0, v4(), "ab"),
                frag(9, 2, 1, none(), "cd"),
                frag(9, 2, 1, none(), "ef"),
                frag(9, 2, 0, v4(), "gh"),
            ],
        ),
        (
            "none-first",
            vec![frag(10, 2, 1, v4(), "cd"), frag(10, 2, 0, none(), "ab")],
        ),
    ];
    let mut checked = 0;
    for (name, steps) in sequences {
        let mut defragger = Defragger::default();
        let expected: Vec<_> = vectors("defrag")
            .filter(|fields| fields[1] == name)
            .collect();
        assert_eq!(expected.len(), steps.len(), "{name}");
        for (step, fields) in steps.into_iter().zip(expected) {
            let result = defragger
                .feed(step)
                .map_or_else(|| "nil".to_owned(), |packet| describe(&packet));
            assert_eq!(result, fields[3], "{name} step {}", fields[2]);
            checked += 1;
        }
    }
    assert_eq!(checked, 27);
}
