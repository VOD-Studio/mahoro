use mieru_framing_rs::{append_packet, append_socks_message, decode_packet, decode_socks_header};

const GO_WIRE: &str = include_str!("../go-wire.txt");

fn hex(input: &str) -> Vec<u8> {
    assert!(input.len().is_multiple_of(2));
    (0..input.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&input[offset..offset + 2], 16).unwrap())
        .collect()
}

#[test]
fn socks_headers_and_addresses_match_go() {
    let mut count = 0;
    for line in GO_WIRE.lines().filter(|line| line.starts_with("socks ")) {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let [_, name, code, address, expected] = fields.as_slice() else {
            panic!("invalid fixture line: {line}");
        };
        let code = u8::from_str_radix(code, 16).unwrap();
        let address = hex(address);
        let expected = hex(expected);
        let mut encoded = vec![0x32];
        append_socks_message(&mut encoded, code, &address);
        assert_eq!(encoded[0], 0x32, "{name}");
        assert_eq!(encoded[1..], expected, "{name}");

        for offset in 0..3 {
            assert_eq!(
                decode_socks_header(&expected[..offset]).unwrap(),
                None,
                "{name}"
            );
        }
        let tail = b"next application bytes";
        let mut with_tail = expected;
        with_tail.extend_from_slice(tail);
        let (decoded, remaining) = decode_socks_header(&with_tail).unwrap().unwrap();
        assert_eq!(decoded, code, "{name}");
        assert_eq!(remaining, [address.as_slice(), tail].concat(), "{name}");
        count += 1;
    }
    assert_eq!(count, 9);
}

#[test]
fn concatenated_udp_stream_packets_match_go_and_keep_boundaries() {
    let mut stream = Vec::new();
    let mut cases = Vec::new();
    for line in GO_WIRE.lines().filter(|line| line.starts_with("packet ")) {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let [_, name, data, frame] = fields.as_slice() else {
            panic!("invalid fixture line: {line}");
        };
        let data = hex(data);
        let frame = hex(frame);
        let start = stream.len();
        append_packet(&mut stream, &data).unwrap();
        assert_eq!(stream[start..], frame, "{name}");
        for offset in 0..frame.len() {
            assert_eq!(
                decode_packet(&frame[..offset]).unwrap(),
                None,
                "{name} at {offset}"
            );
        }
        cases.push((*name, data));
    }
    assert_eq!(cases.len(), 3);

    let mut input = stream.as_slice();
    for (name, data) in cases {
        let frame = decode_packet(input).unwrap().unwrap();
        assert_eq!(frame.packet, data, "{name}");
        input = frame.remaining;
    }
    assert!(input.is_empty());
}
