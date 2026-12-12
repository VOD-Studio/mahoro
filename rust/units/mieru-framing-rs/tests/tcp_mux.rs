use mieru_framing_rs::tcp_carrier::{self, ServerKeys};
use mieru_framing_rs::tcp_metadata::{SessionControl, TcpMetadata};
use mieru_framing_rs::tcp_mux::{ServerSessions, SessionInput};

const MINUTE: u32 = 30_000_000;
const CORPUS: &str = include_str!("../go-tcp-mux.txt");

#[test]
fn dispatches_pinned_interleaved_sessions_on_one_authenticated_carrier() {
    const USER: &str = "mux-fixture";
    const PASSWORD: &[u8] = b"fixture-password";
    let (_, mut client) = tcp_carrier::client(USER, PASSWORD, MINUTE).unwrap();
    let mut wire = Vec::new();
    let mut expected = Vec::new();
    for line in CORPUS.lines() {
        let [action, header, payload] = line.split(' ').collect::<Vec<_>>()[..] else {
            panic!("expected one decoded record");
        };
        let metadata =
            TcpMetadata::decode(&decode_hex(header).try_into().unwrap(), MINUTE).unwrap();
        let id = metadata.session_id;
        let payload = if payload == "-" {
            Vec::new()
        } else {
            decode_hex(payload)
        };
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

fn decode_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect()
}
