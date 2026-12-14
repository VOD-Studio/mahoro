// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Exercise actual Node::process on the same wire data as the pinned Go peer.

use super::*;
use std::sync::Arc;
use zerotier_rs::{
    Identity,
    node::{Event, Node, Options},
    packet::{Keys, Protection},
    state::Version,
    world::{PLANET, Root, World},
};

struct Pair {
    local: Identity,
    peer: Identity,
    node: Node,
    oracle: Oracle,
    keys: Keys,
    start: Instant,
    path: PathKey,
    hello: u64,
}

impl Pair {
    fn new(receive: bool, level: u64) -> Self {
        Self::with_paths(receive, level, false, Vec::new())
    }

    fn with_paths(receive: bool, level: u64, low_bandwidth: bool, direct: Vec<SocketAddr>) -> Self {
        let local = Identity::generate().unwrap();
        let peer = Identity::generate().unwrap();
        let path = PathKey {
            local_socket: 3,
            endpoint: "198.51.100.8:9993".parse().unwrap(),
        };
        let keys = Keys::new(local.agree(&peer).unwrap());
        let mut oracle = Oracle::named("^TestMahoroTraceNode$");
        assert_eq!(
            oracle.response(&json!({
                "Local":local.secret_string().unwrap().as_str(), "Peer":peer.public_string(),
                "Endpoint":path.endpoint, "Level":level, "Receive":receive,
                "Direct":direct,"LowBandwidth":low_bandwidth,
            })),
            "ready"
        );
        let world = World {
            kind: PLANET,
            id: 1,
            timestamp: 1,
            signer: *peer.public_key(),
            signature: [0; 96],
            roots: vec![Root {
                identity: peer.public(),
                endpoints: vec![path.endpoint],
            }],
        };
        let mut node = Node::new(Options {
            identity: Some(local.clone()),
            planet: Some(world),
            remote_trace_target: peer.address,
            remote_trace_level: level,
            receive_remote_traces: receive,
            low_bandwidth,
            direct_paths: Some(Arc::new(move || direct.clone())),
            ..Options::default()
        })
        .unwrap();
        let start = Instant::now();
        node.tick(start);
        let mut hello = 0;
        while let Some(event) = node.pop_event() {
            if let Event::Send(_, wire) = event {
                let packet = Packet::parse(wire).unwrap();
                assert_eq!(packet.verb(), verb::HELLO);
                hello = packet.id();
            }
        }
        assert_ne!(hello, 0);
        let mut pair = Self {
            local,
            peer,
            node,
            oracle,
            keys,
            start,
            path,
            hello,
        };
        let mut payload = vec![verb::HELLO];
        payload.extend(hello.to_be_bytes());
        payload.extend(0_u64.to_be_bytes());
        Version::append_local(&mut payload);
        let ok = pair.wire(verb::OK, &payload);
        let first = pair.process(path, 0, ok);
        assert_eq!(first[0], "");
        assert_eq!(
            first[1].as_array().unwrap().last().unwrap()[2],
            verb::REMOTE_TRACE
        );
        assert_eq!(pair.node.best_path(pair.peer.address), Some(path));
        pair
    }

    fn wire(&self, kind: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = Packet::new(self.local.address, self.peer.address, kind, payload).unwrap();
        packet
            .seal(
                &self.keys,
                if kind == verb::HELLO {
                    Protection::Authenticated
                } else {
                    Protection::Salsa
                },
            )
            .unwrap();
        packet.into_bytes()
    }

    fn process(&mut self, path: PathKey, millis: u64, wire: Vec<u8>) -> Value {
        let expected = self.oracle.response(&json!({
            "Wire":hex::encode(&wire), "Socket":path.local_socket, "Endpoint":path.endpoint,
            "Millis": millis, "Hello": if millis == 0 {self.hello} else {0},
        }));
        let reason = self
            .node
            .process(path, wire, self.start + Duration::from_millis(millis))
            .err()
            .unwrap_or_default();
        let mut records = Vec::new();
        let mut changes = Vec::new();
        let mut sends = Vec::new();
        while let Some(event) = self.node.pop_event() {
            match event {
                Event::Send(path, wire) => {
                    let mut packet = Packet::parse(wire).unwrap();
                    packet.open(&self.keys, &self.peer).unwrap();
                    packet.uncompress().unwrap();
                    let data = match packet.verb() {
                        verb::REMOTE_TRACE | verb::PUSH_DIRECT_PATHS => {
                            hex::encode(packet.payload())
                        }
                        _ => String::new(),
                    };
                    sends.push(json!([
                        path.local_socket,
                        path.endpoint,
                        packet.verb(),
                        data
                    ]));
                }
                Event::LocalSurfaceChanged {
                    reporter,
                    moon,
                    endpoint,
                    previous_endpoint,
                    path_count,
                } => {
                    changes.push(json!([
                        reporter,
                        moon,
                        endpoint,
                        previous_endpoint,
                        path_count
                    ]));
                }
                Event::RemoteTrace { origin, data } => {
                    records.push(json!([origin, hex::encode(data)]))
                }
                _ => (),
            }
        }
        let mut surfaces: Vec<_> = self
            .node
            .surface_addresses()
            .iter()
            .map(ToString::to_string)
            .collect();
        surfaces.sort();
        let actual = json!([reason, sends, records, changes, surfaces]);
        assert_eq!(
            actual, expected,
            "wire case {} at {millis} ms",
            self.oracle.comparisons
        );
        actual
    }
}

#[test]
#[ignore = "run zerotier-trace-parity.py"]
fn invalid_packets_and_handshake_failures_emit_one_record_each() {
    let mut pair = Pair::new(true, trace::DEBUG);
    let mut payload = Vec::new();
    Version::append_local(&mut payload);
    payload.extend(0_u64.to_be_bytes());
    pair.peer.append_binary(&mut payload, false);
    let mut invalid = vec![
        pair.wire(verb::HELLO, &payload[..83]),
        pair.wire(verb::OK, &[]),
    ];
    let mut old = payload.clone();
    old[0] = 3;
    invalid.push(pair.wire(verb::HELLO, &old));
    let mut mismatch = payload.clone();
    mismatch[17] ^= 1;
    invalid.push(pair.wire(verb::HELLO, &mismatch));
    let mut trusted = Packet::new(pair.local.address, pair.peer.address, verb::ECHO, &[]).unwrap();
    trusted.set_trusted(123);
    invalid.push(trusted.into_bytes());
    let mut fragment = pair.wire(verb::ECHO, b"wire");
    fragment[13] = 255;
    fragment[14] = 0;
    invalid.push(fragment);
    for index in [0, 8, 19, 27, 28, 41] {
        let mut wire = pair.wire(verb::HELLO, &payload);
        wire[index] ^= 1;
        invalid.push(wire);
    }
    for index in [0, 8, 19, 27, 33] {
        let mut wire = pair.wire(verb::REMOTE_TRACE, b"sample\0");
        wire[index] ^= 1;
        invalid.push(wire);
    }
    for (i, wire) in invalid.into_iter().enumerate() {
        let result = pair.process(pair.path, i as u64 + 1, wire);
        assert_ne!(result[0], "");
        assert_eq!(result[1].as_array().unwrap().len(), 1);
        assert_eq!(result[1][0][2], verb::REMOTE_TRACE);
    }
    for size in 0..packet::MIN_SIZE {
        let result = pair.process(pair.path, 100, vec![0; size]);
        assert_eq!(result[1], json!([]));
    }
    pair.oracle.finish();
}

#[test]
#[ignore = "run zerotier-trace-parity.py"]
fn receive_records_confirmation_gate_and_thresholds_match() {
    for receive in [true, false] {
        let mut pair = Pair::new(receive, trace::NORMAL);
        let alternate = PathKey {
            local_socket: 4,
            ..pair.path
        };
        for millis in [1, 2, 1000, 1001, 1002] {
            let wire = pair.wire(verb::REMOTE_TRACE, b"\0first\0second\0\xff\0unterminated");
            let result = pair.process(alternate, millis, wire);
            assert_eq!(
                result[2].as_array().unwrap().len(),
                if receive { 3 } else { 0 }
            );
            assert_eq!(
                result[1].as_array().unwrap().len(),
                if millis == 1 || millis == 1002 { 2 } else { 0 }
            );
        }
        let wire = pair.wire(verb::OK, b"");
        let result = pair.process(pair.path, 2000, wire);
        assert_eq!(result[1], json!([]));
        pair.oracle.finish();
    }
}

#[test]
#[ignore = "run zerotier-trace-parity.py"]
fn trusted_surface_changes_revalidate_only_matching_paths() {
    let mut pair = Pair::new(false, trace::NORMAL);
    let mut ok = vec![verb::HELLO];
    ok.extend(pair.hello.to_be_bytes());
    ok.extend(0_u64.to_be_bytes());
    Version::append_local(&mut ok);
    zerotier_rs::wire::append_socket(&mut ok, Some("203.0.113.1:40999".parse().unwrap()));
    let wire = pair.wire(verb::OK, &ok);
    let response = pair.process(pair.path, 1, wire);
    assert_eq!(response[4], json!(["203.0.113.1:40999"]));
    let mut hello = Vec::new();
    Version::append_local(&mut hello);
    hello.extend(0_u64.to_be_bytes());
    pair.peer.append_binary(&mut hello, false);
    for (millis, endpoint, hops, reset) in [
        (1, "203.0.113.1:41000", 0, false),
        (5, "203.0.113.1:41001", 0, false),
        (10, "[fd00::3]:42000", 0, false),
        (11, "127.0.0.1:42000", 0, false),
        (12, "203.0.113.6:42000", 1, false),
        (119_999, "203.0.113.1:41002", 0, false),
        (120_000, "203.0.113.2:41003", 0, true),
        (120_001, "203.0.113.2:41004", 0, false),
        (122_000, "203.0.113.1:41005", 0, true),
        (722_000, "203.0.113.3:41006", 0, false),
    ] {
        let mut payload = hello.clone();
        zerotier_rs::wire::append_socket(&mut payload, Some(endpoint.parse().unwrap()));
        let mut wire = pair.wire(verb::HELLO, &payload);
        wire[18] |= hops;
        let result = pair.process(pair.path, millis, wire);
        assert_eq!(result[0], "");
        assert_eq!(result[3].as_array().unwrap().len(), usize::from(reset));
        if reset {
            assert_eq!(result[3][0][4], 1);
            assert_eq!(result[1][0][2], verb::REMOTE_TRACE);
            assert_eq!(result[1][1][2], verb::ECHO);
        }
    }
    pair.oracle.finish();
}

#[test]
#[ignore = "run zerotier-trace-parity.py"]
fn advertisements_filter_deduplicate_split_and_respect_bandwidth() {
    for low in [false, true] {
        let mut paths: Vec<SocketAddr> = (1..=125)
            .map(|i| format!("192.0.2.{i}:9993").parse().unwrap())
            .collect();
        paths.extend((1..=64).map(|i| format!("[fd00::{i}]:9993").parse::<SocketAddr>().unwrap()));
        paths.extend(
            [
                "192.0.2.1:9993",
                "192.0.2.2:0",
                "127.0.0.1:9993",
                "[::1]:9993",
            ]
            .map(|s| s.parse::<SocketAddr>().unwrap()),
        );
        let mut pair = Pair::with_paths(false, trace::NORMAL, low, paths);
        let interval = if low { 1_920_000 } else { 120_000 };
        for (millis, socket, count) in [
            (14_999, 4, 0),
            (15_000, 4, 3),
            (15_000 + interval - 1, 3, 0),
            (15_000 + interval, 3, 3),
        ] {
            let wire = pair.wire(verb::NOP, b"");
            let result = pair.process(
                PathKey {
                    local_socket: socket,
                    ..pair.path
                },
                millis,
                wire,
            );
            let mut actual = 0;
            let mut addresses = 0;
            for sent in result[1].as_array().unwrap() {
                if sent[2] != verb::PUSH_DIRECT_PATHS {
                    continue;
                }
                let payload = hex::decode(sent[3].as_str().unwrap()).unwrap();
                assert!(packet::MIN_SIZE + payload.len() < 1200);
                actual += 1;
                addresses += usize::from(u16::from_be_bytes(payload[..2].try_into().unwrap()));
            }
            assert_eq!(actual, count);
            assert_eq!(addresses, if count == 0 { 0 } else { 189 });
        }
        pair.oracle.finish();
    }
}
