// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Exercise actual Node::process on the same wire data as the pinned Go peer.

use super::*;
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
        assert_eq!(first[1][0][2], verb::REMOTE_TRACE);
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
            "Millis": millis, "Hello": std::mem::take(&mut self.hello),
        }));
        let reason = self
            .node
            .process(path, wire, self.start + Duration::from_millis(millis))
            .err()
            .unwrap_or_default();
        let mut records = Vec::new();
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
                Event::RemoteTrace { origin, data } => {
                    records.push(json!([origin, hex::encode(data)]))
                }
                _ => (),
            }
        }
        let actual = json!([reason, sends, records]);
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
