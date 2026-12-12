use mieru_framing_rs::tcp_carrier::{self, Record, ServerKeys};
use mieru_framing_rs::tcp_metadata::{DataDirection, SegmentKind, SessionControl, TcpMetadata};

const USER: &str = "loopback-user";
const PASSWORD: &[u8] = b"fixture-password";
const MINUTE: u32 = 30_000_000;
const SESSION: u32 = 0x4a61c392;
const REQUEST: &[u8] = &[5, 1, 0, 1, 127, 0, 0, 1, 0x1f, 0x90];
const REPLY: &[u8] = &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
const GO_VECTORS: &str = include_str!("../go-tcp-carrier.txt");

#[test]
fn receives_pinned_go_records_at_both_sides_of_key_rollover() {
    let mut count = 0;
    for line in GO_VECTORS.lines() {
        let (name, hex) = line.split_once(' ').unwrap();
        let wire: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        if name == "reply-previous" {
            check_go_reply(&wire);
        } else {
            let minute = MINUTE + u32::from(name.starts_with("1-"));
            let keys = ServerKeys::new(USER, PASSWORD, minute).unwrap();
            let expected_len = 24 + 48 + REQUEST.len() + 16 + 3;
            for split in 0..expected_len {
                assert!(
                    keys.accept(&wire[..split], minute).unwrap().is_none(),
                    "{name} at {split}"
                );
            }
            let accepted = keys.accept(&wire, minute).unwrap().unwrap();
            assert_eq!(accepted.record.consumed, expected_len, "{name}");
            assert_eq!(accepted.record.payload, REQUEST, "{name}");
            assert_control(&accepted.record, minute, 0, SessionControl::OpenRequest, 3);
            let later = &wire[expected_len..];
            let mut reader = accepted.reader;
            assert_eq!(later.len(), 48 + 5, "{name}");
            for split in 0..later.len() {
                assert!(reader.decode(&later[..split], minute).unwrap().is_none());
            }
            let closed = reader.decode(later, minute).unwrap().unwrap();
            assert_control(&closed, minute, 1, SessionControl::CloseRequest, 5);
            assert!(closed.payload.is_empty());
            assert_eq!(closed.consumed, later.len());
        }
        count += 1;
    }
    assert_eq!(count, 7);
}

#[test]
fn writes_exact_lengths_and_restarts_each_direction() {
    let (mut client_reader, mut client_writer) =
        tcp_carrier::client(USER, PASSWORD, MINUTE).unwrap();
    let server = ServerKeys::new(USER, PASSWORD, MINUTE + 1).unwrap();
    let mut request = b"existing output".to_vec();
    let offset = request.len();
    let open = control(MINUTE, 0, SessionControl::OpenRequest, 3, REQUEST.len());
    client_writer
        .append(&mut request, &open, REQUEST, b"", b"one")
        .unwrap();
    let first = request.len() - offset;
    assert_eq!(first, 24 + 48 + REQUEST.len() + 16 + 3);
    let close = control(MINUTE, 1, SessionControl::CloseRequest, 5, 0);
    client_writer
        .append(&mut request, &close, b"", b"", b"close")
        .unwrap();
    assert_eq!(request.len() - offset - first, 48 + 5);
    assert_eq!(&request[..offset], b"existing output");

    let mut accepted = server
        .accept(&request[offset..], MINUTE + 1)
        .unwrap()
        .unwrap();
    assert_eq!(accepted.record.metadata, open);
    assert_eq!(accepted.record.payload, REQUEST);
    assert_eq!(
        accepted
            .reader
            .decode(&request[offset + first..], MINUTE + 1)
            .unwrap()
            .unwrap()
            .metadata,
        close
    );
    let mut response = Vec::new();
    let opened = control(MINUTE + 1, 0, SessionControl::OpenResponse, 0, 0);
    accepted
        .writer
        .append(&mut response, &opened, b"", b"", b"")
        .unwrap();
    assert_eq!(response.len(), 24 + 48);
    assert_ne!(&request[offset..offset + 24], &response[..24]);
    let data = server_data(MINUTE + 1);
    accepted
        .writer
        .append(&mut response, &data, REPLY, b"pre", b"post")
        .unwrap();
    assert_eq!(response.len(), 24 + 48 + 48 + 3 + REPLY.len() + 16 + 4);
    let open_record = client_reader
        .decode(&response, MINUTE + 1)
        .unwrap()
        .unwrap();
    assert_eq!(open_record.metadata, opened);
    let data_record = client_reader
        .decode(&response[open_record.consumed..], MINUTE + 1)
        .unwrap()
        .unwrap();
    assert_eq!(data_record.payload, REPLY);
    assert_eq!(data_record.metadata, data);
}

fn check_go_reply(wire: &[u8]) {
    // Its continued use of the earlier client's key crosses the rounded epoch.
    let (mut reader, _) = tcp_carrier::client(USER, PASSWORD, MINUTE).unwrap();
    let now = MINUTE + 1;
    let first = 24 + 48;
    for split in 0..first {
        assert!(reader.decode(&wire[..split], now).unwrap().is_none());
    }
    let opened = reader.decode(wire, now).unwrap().unwrap();
    assert_control(&opened, now, 0, SessionControl::OpenResponse, 0);
    assert_eq!(opened.consumed, first);
    assert!(opened.payload.is_empty());

    let data = &wire[first..];
    assert_eq!(data.len(), 48 + 3 + REPLY.len() + 16 + 4);
    for split in 0..data.len() {
        assert!(reader.decode(&data[..split], now).unwrap().is_none());
    }
    let record = reader.decode(data, now).unwrap().unwrap();
    assert_eq!(record.metadata, server_data(now));
    assert_eq!(record.payload, REPLY);
    assert_eq!(record.consumed, data.len());
}

fn assert_control(record: &Record, minute: u32, sequence: u32, kind: SessionControl, padding: u8) {
    assert_eq!(
        record.metadata,
        control(minute, sequence, kind, padding, record.payload.len())
    );
}

fn control(
    minute: u32,
    sequence: u32,
    control: SessionControl,
    suffix_padding: u8,
    len: usize,
) -> TcpMetadata {
    TcpMetadata {
        minute,
        session_id: SESSION,
        sequence,
        payload_len: u16::try_from(len).unwrap(),
        suffix_padding,
        kind: SegmentKind::Session { control, status: 0 },
    }
}

fn server_data(minute: u32) -> TcpMetadata {
    TcpMetadata {
        minute,
        session_id: SESSION,
        sequence: 1,
        payload_len: u16::try_from(REPLY.len()).unwrap(),
        suffix_padding: 4,
        kind: SegmentKind::Data {
            direction: DataDirection::ServerToClient,
            acknowledged_before: 1,
            receive_window: 4096,
            fragment: 0,
            prefix_padding: 3,
        },
    }
}
