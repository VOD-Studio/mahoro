use std::{env, fs};

use mahoro_kcptun::{
    Config,
    wire::{Command, Segment},
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
struct Vectors {
    configs: Vec<ConfigCase>,
    wires: Vec<WireCase>,
}

#[derive(Deserialize)]
struct ConfigCase {
    name: String,
    input: Config,
    output: Value,
}

#[derive(Deserialize)]
struct WireCase {
    name: String,
    datagram: String,
    segments: Vec<WireSegment>,
}

#[derive(Deserialize)]
struct WireSegment {
    conversation: u32,
    command: String,
    fragment: u8,
    receiving_window: u16,
    timestamp: u32,
    sequence: u32,
    unacknowledged: u32,
    payload: String,
}

fn load_vectors() -> Vectors {
    let vectors = env::var_os("KCPTUN_GO_VECTORS").map_or_else(
        || include_str!("vectors.json").to_owned(),
        |path| fs::read_to_string(path).expect("read live pinned Go vectors"),
    );
    serde_json::from_str(&vectors).expect("deserialize pinned Go vectors")
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&hex[offset..offset + 2], 16).expect("fixture hex byte"))
        .collect()
}

#[test]
fn settings_match_pinned_go_defaults_and_mode_overrides() {
    let vectors = load_vectors();
    assert_eq!(vectors.configs.len(), 8);
    for case in vectors.configs {
        let mut config = case.input;
        config.fill_defaults();
        assert_eq!(
            serde_json::to_value(&config).unwrap(),
            case.output,
            "{}",
            case.name
        );
        config.fill_defaults();
        assert_eq!(
            serde_json::to_value(&config).unwrap(),
            case.output,
            "{} on reuse",
            case.name
        );
    }
}

#[test]
fn segments_match_the_live_go_kcp_window_exchange() {
    let vectors = load_vectors();
    assert_eq!(vectors.wires.len(), 7);
    for case in vectors.wires {
        let datagram = decode_hex(&case.datagram);
        let mut remaining = datagram.as_slice();
        let mut encoded = Vec::new();
        for reference in case.segments {
            let payload = decode_hex(&reference.payload);
            let expected = Segment {
                conversation: reference.conversation,
                command: match reference.command.as_str() {
                    "push" => Command::Push,
                    "ack" => Command::Ack,
                    "window-ask" => Command::WindowAsk,
                    "window-tell" => Command::WindowTell,
                    command => panic!("unknown fixture command {command}"),
                },
                fragment: reference.fragment,
                receiving_window: reference.receiving_window,
                timestamp: reference.timestamp,
                sequence: reference.sequence,
                unacknowledged: reference.unacknowledged,
                payload: &payload,
            };
            assert_eq!(
                Segment::decode(&mut remaining),
                Some(expected),
                "{}",
                case.name
            );
            expected.encode(&mut encoded).unwrap();
        }
        assert!(remaining.is_empty(), "{} left unread bytes", case.name);
        assert_eq!(encoded, datagram, "{}", case.name);
    }
}
