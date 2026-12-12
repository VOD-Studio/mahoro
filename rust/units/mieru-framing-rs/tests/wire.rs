use mieru_framing_rs::tcp_metadata::{
    DataDirection, METADATA_LEN, SegmentKind, SessionControl, TcpMetadata,
};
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

#[test]
fn ordinary_tcp_metadata_matches_go_controls_and_data() {
    let minute = 30_000_000;
    let session_id = 0x4a61c392;
    let session = |control, sequence, payload_len, suffix_padding| TcpMetadata {
        minute,
        session_id,
        sequence,
        payload_len,
        suffix_padding,
        kind: SegmentKind::Session { control, status: 0 },
    };
    let data = |sequence, payload_len, suffix_padding, kind| TcpMetadata {
        minute,
        session_id,
        sequence,
        payload_len,
        suffix_padding,
        kind,
    };
    let client_first = SegmentKind::Data {
        direction: DataDirection::ClientToServer,
        acknowledged_before: 1,
        receive_window: 4095,
        fragment: 1,
        prefix_padding: 31,
    };
    let client_last = SegmentKind::Data {
        direction: DataDirection::ClientToServer,
        acknowledged_before: 1,
        receive_window: 4095,
        fragment: 0,
        prefix_padding: 0,
    };
    let server = SegmentKind::Data {
        direction: DataDirection::ServerToClient,
        acknowledged_before: 3,
        receive_window: 4096,
        fragment: 0,
        prefix_padding: 7,
    };
    let cases = [
        (
            "open-request",
            session(SessionControl::OpenRequest, 0, 19, 13),
            0,
        ),
        (
            "open-response",
            session(SessionControl::OpenResponse, 0, 10, 0),
            0,
        ),
        (
            "close-request",
            session(SessionControl::CloseRequest, 3, 0, 8),
            0,
        ),
        (
            "close-response",
            session(SessionControl::CloseResponse, 3, 0, 11),
            0,
        ),
        ("client-data-first", data(1, 1_400, 0, client_first), 31),
        ("client-data-last", data(2, 601, 75, client_last), 0),
        ("server-data", data(1, 308, 42, server), 7),
    ];
    let fixture = include_str!("../go-tcp-metadata.txt");
    assert_eq!(cases.len(), fixture.lines().count());
    for ((name, metadata, prefix_padding), line) in cases.iter().zip(fixture.lines()) {
        let (label, bytes) = line.split_once(' ').unwrap();
        assert_eq!(name, &label);
        let wire: [u8; METADATA_LEN] = hex(bytes).try_into().unwrap();
        assert_eq!(metadata.encode(), wire, "{name}");
        for current_minute in [minute - 1, minute, minute + 1] {
            let decoded = TcpMetadata::decode(&wire, current_minute).unwrap();
            assert_eq!(&decoded, metadata, "{name}");
            assert_eq!(decoded.prefix_padding(), *prefix_padding, "{name}");
        }
    }
}
