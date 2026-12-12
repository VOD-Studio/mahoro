use mieru_framing_rs::tcp_carrier::{self, ServerKeys};
use mieru_framing_rs::tcp_metadata::{SessionControl, TcpMetadata};
use mieru_framing_rs::tcp_mux::{ServerSessions, SessionInput, SessionOutput};

const USER: &str = "mux-fixture";
const PASSWORD: &[u8] = b"fixture-password";
const MINUTE: u32 = 30_000_000;
const CORPUS: &str = include_str!("../go-tcp-mux.txt");
const EGRESS_CORPUS: &str = include_str!("../go-tcp-mux-egress.txt");

#[test]
fn dispatches_pinned_interleaved_sessions_on_one_authenticated_carrier() {
    let (_, mut client) = tcp_carrier::client(USER, PASSWORD, MINUTE).unwrap();
    let mut wire = Vec::new();
    let mut expected = Vec::new();
    for line in CORPUS.lines() {
        let (action, metadata, payload) = trace_record(line);
        let id = metadata.session_id;
        client
            .append(&mut wire, &metadata, &payload, b"", b"")
            .unwrap();
        expected.push(match action {
            "open" => SessionInput::Open { id, payload },
            "data" => SessionInput::Data { id, payload },
            "close" => SessionInput::Close {
                id,
                control: SessionControl::CloseRequest,
                status: 0,
            },
            _ => panic!("unexpected pinned event"),
        });
    }

    let keys = ServerKeys::new(USER, PASSWORD, MINUTE).unwrap();
    let first = keys.accept(&wire, MINUTE).unwrap().unwrap();
    let mut reader = first.reader;
    let mut sessions = ServerSessions::default();
    let mut offset = first.record.consumed;
    let mut actual = vec![sessions.dispatch(first.record).unwrap().unwrap()];
    let mut active = vec![sessions.active_count()];
    while offset < wire.len() {
        let record = reader.decode(&wire[offset..], MINUTE).unwrap().unwrap();
        offset += record.consumed;
        actual.push(sessions.dispatch(record).unwrap().unwrap());
        active.push(sessions.active_count());
    }
    assert_eq!(offset, wire.len());
    assert_eq!(actual, expected);
    assert_eq!(active, [1, 2, 2, 2, 2, 1, 1, 2, 2, 2, 1, 0]);
    assert_eq!(sessions.reap_closed(), 3);
    assert_eq!(sessions.reap_closed(), 0);
}

#[test]
fn sequences_pinned_go_responses_on_one_authenticated_carrier() {
    const SUCCESS: &[u8] = &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    const B: u32 = 202;
    let (mut peer_reader, mut peer_writer) = tcp_carrier::client(USER, PASSWORD, MINUTE).unwrap();
    let mut incoming = Vec::new();
    let mut expected = Vec::new();
    for line in EGRESS_CORPUS.lines() {
        let (direction, frame) = line.split_once(' ').unwrap();
        let (_, metadata, payload) = trace_record(frame);
        match direction {
            "receive" => peer_writer
                .append(&mut incoming, &metadata, &payload, b"", b"")
                .unwrap(),
            "send" => expected.push((metadata, payload)),
            _ => panic!("unknown direction"),
        }
    }
    assert_eq!(expected.len(), 17);

    let keys = ServerKeys::new(USER, PASSWORD, MINUTE).unwrap();
    let first = keys.accept(&incoming, MINUTE).unwrap().unwrap();
    let (mut read, mut write) = (first.reader, first.writer);
    let mut sessions = ServerSessions::default();
    let mut outgoing = Vec::new();
    let mut emit = |sessions: &mut ServerSessions, id, kind, payload: &[u8]| {
        let metadata = sessions.prepare_output(id, MINUTE, kind).unwrap();
        write
            .append(&mut outgoing, &metadata, payload, b"", b"")
            .unwrap();
    };
    let mut next = Some(first.record);
    let mut offset = 0;
    let mut ignored = Vec::new();
    while let Some(record) = next {
        offset += record.consumed;
        let metadata = record.metadata;
        match sessions.dispatch(record).unwrap() {
            Some(SessionInput::Open { id, .. }) => {
                emit(&mut sessions, id, SessionOutput::OpenResponse, b"");
                emit(&mut sessions, id, output_data(SUCCESS), SUCCESS);
            }
            Some(SessionInput::Data { id, payload }) => {
                emit(&mut sessions, id, output_data(&payload), &payload);
                if id == B && payload == b"B-after-C" {
                    emit(&mut sessions, id, SessionOutput::CloseRequest, b"");
                    assert_eq!(sessions.active_count(), 1);
                }
            }
            Some(SessionInput::Close {
                id,
                control: SessionControl::CloseRequest,
                status: 0,
            }) => {
                emit(&mut sessions, id, SessionOutput::CloseResponse, b"");
                emit(&mut sessions, id, SessionOutput::CloseRequest, b"");
            }
            None => ignored.push((metadata.session_id, metadata.sequence)),
            event => panic!("unexpected client event {event:?}"),
        }
        next = read.decode(&incoming[offset..], MINUTE).unwrap();
    }
    assert_eq!(ignored, [(B, 4), (B, 5)]);
    assert_eq!(sessions.active_count(), 0);
    assert_eq!(sessions.reap_closed(), 3);

    let mut offset = 0;
    for (header, payload) in expected {
        let actual = peer_reader
            .decode(&outgoing[offset..], MINUTE)
            .unwrap()
            .unwrap();
        assert_eq!(actual.metadata, header);
        assert_eq!(actual.payload, payload);
        offset += actual.consumed;
    }
    assert_eq!(offset, outgoing.len());
}

fn output_data(payload: &[u8]) -> SessionOutput {
    SessionOutput::Data {
        payload_len: payload.len().try_into().unwrap(),
        receive_window: 4096,
    }
}

fn trace_record(line: &str) -> (&str, TcpMetadata, Vec<u8>) {
    let [action, header, payload] = line.split(' ').collect::<Vec<_>>()[..] else {
        panic!("expected one decoded record");
    };
    let metadata = TcpMetadata::decode(&decode_hex(header).try_into().unwrap(), MINUTE).unwrap();
    let payload = if payload == "-" {
        Vec::new()
    } else {
        decode_hex(payload)
    };
    (action, metadata, payload)
}

fn decode_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect()
}
