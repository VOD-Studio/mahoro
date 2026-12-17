// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Remote trace events use only synthetic inputs and in-memory destinations.

use mahoro_zerotier::{
    dictionary::Dictionary,
    iplink::{ETHERTYPE_IPV6, Frame, Mac},
    packet::{self, Packet, verb},
    rules::{Action, Context, Decision},
    trace::{self, Credential, Trace},
};
use mahoro_zerotier_bonding::PathKey;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Write},
    net::SocketAddr,
    process::{Child, ChildStdout, Command, Stdio},
    time::{Duration, Instant},
};

#[path = "trace/node.rs"]
mod node;

const ID: u64 = 0x1234_5678_90ab_cdef;
const SRC: u64 = 0xab_0123_4567;
const DST: u64 = 0xef_9876_5432;
const PACKET: u64 = 0xfe_dc_ba_98_76_54_32_10;

#[test]
fn delivery_requires_bounded_nonempty_terminated_records() {
    let mut wire = b"\0first\0\xff\0".to_vec();
    wire.extend(vec![0x41; trace::MAX_SIZE]);
    wire.push(0);
    wire.extend(vec![0x42; trace::MAX_SIZE + 1]);
    wire.extend(b"\0last\0unterminated");
    let records = trace::records(&wire).collect::<Vec<_>>();
    assert_eq!(records.len(), 4);
    assert_eq!(records[0], b"first");
    assert_eq!(records[1], b"\xff");
    assert_eq!(records[2].len(), trace::MAX_SIZE);
    assert_eq!(records[3], b"last");
}

#[test]
fn queue_is_bounded_across_targets_and_five_seconds_is_inclusive() {
    let mut trace = Trace::new(1, 2, trace::VERBOSE).unwrap();
    trace.set_network(ID, 3, trace::VERBOSE);
    let now = Instant::now();
    let path = PathKey {
        local_socket: 0,
        endpoint: "192.0.2.1:9993".parse().unwrap(),
    };
    for i in 0..33 {
        let messages = trace.peer_learned_path(ID, SRC, path, i);
        assert_eq!(
            messages.iter().map(|m| m.target).collect::<Vec<_>>(),
            [2, 3]
        );
        for message in messages {
            assert_eq!(trace.queue(message, now), i < 32);
        }
    }
    assert_eq!(trace.pending_targets().collect::<Vec<_>>(), [2, 3]);
    let deadline = now + Duration::from_secs(5);
    let released = trace.take(3, deadline);
    assert_eq!(released.len(), 32);
    assert_eq!(
        Dictionary::parse(&released[31].data)
            .unwrap()
            .uint("packetId", 0),
        31
    );
    trace.expire(deadline);
    assert_eq!(trace.pending_targets().collect::<Vec<_>>(), [2]);
    assert!(
        trace
            .take(2, deadline + Duration::from_millis(1))
            .is_empty()
    );
    assert_eq!(trace.pending_targets().count(), 0);
}

#[test]
fn global_and_network_thresholds_deduplicate_and_suppress_self() {
    assert!(Trace::new(1, 0xff_0000_0002, 30).is_err());
    let mut trace = Trace::new(1, 2, trace::NORMAL).unwrap();
    trace.set_network(ID, 2, trace::RULES);
    assert!(trace.rules_enabled(ID));
    assert_eq!(trace.revocation_rejected(ID, 7, 4, "x").len(), 1);
    trace.remove_network(ID);
    assert!(!trace.rules_enabled(ID));
    let local = Trace::new(1, 1, trace::INSANE).unwrap();
    assert!(local.network_config_request(ID, DST).is_empty());
}

#[test]
fn rule_trace_keeps_the_full_length_and_only_the_first_256_bytes() {
    let mut case = Case::new();
    case.frame.payload = (0..1024).map(|i| i as u8).collect();
    case.decision.action = Action::Accept;
    case.decision.super_accept = true;
    case.decision.log = vec![0, 10, 13, 61, 92, 255];
    let trace = Trace::new(1, 2, trace::RULES).unwrap();
    let messages = trace.network_filter(&case.frame, case.context, false, &case.decision);
    let data = Dictionary::parse(&messages[0].data).unwrap();
    assert_eq!(data.get("filterBaseRuleLog"), case.decision.log);
    assert_eq!(data.uint("frameLength", 0), 1024);
    assert_eq!(data.uint("filterResult", 0), 2);
    assert_eq!(data.get("frameData"), &case.frame.payload[..256]);
}

struct Oracle {
    child: Child,
    reader: BufReader<ChildStdout>,
    comparisons: usize,
}

impl Oracle {
    fn new() -> Self {
        Self::named("^TestMahoroTraceOracle$")
    }
    fn named(test: &str) -> Self {
        let mut child = Command::new(
            std::env::var_os("MAHORO_ZEROTIER_TRACE").expect("run zerotier-trace-parity.py"),
        )
        .args(["-test.run", test])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
        let reader = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            reader,
            comparisons: 0,
        }
    }

    fn response(&mut self, input: &Value) -> Value {
        writeln!(self.child.stdin.as_mut().unwrap(), "{input}").unwrap();
        let mut line = String::new();
        self.reader.read_line(&mut line).unwrap();
        self.comparisons += 1;
        serde_json::from_str(&line).unwrap_or_else(|_| panic!("unexpected Go output {line}"))
    }

    fn finish(mut self) {
        self.child.stdin.take();
        assert!(self.child.wait().unwrap().success());
        println!(
            "{} matched {}/{} Go vectors",
            std::thread::current().name().unwrap(),
            self.comparisons,
            self.comparisons
        );
    }
}

struct Case {
    global: (u64, u64),
    network: (u64, u64),
    path: PathKey,
    local: SocketAddr,
    frame: Frame,
    context: Context<'static>,
    decision: Decision,
    no_tee: bool,
    credential: Credential,
    packet: Packet,
    wire: Vec<u8>,
    reason: String,
    others: Vec<u64>,
    count: u64,
}

impl Case {
    fn new() -> Self {
        let mut packet = Packet::new(1, SRC, verb::FRAME, &[]).unwrap();
        packet.set_id(PACKET);
        let mut wire = packet.into_bytes();
        wire[18] = 5;
        Self {
            global: (2, trace::INSANE),
            network: (3, trace::INSANE),
            path: PathKey {
                local_socket: -1,
                endpoint: "[2001:db8::1]:29993".parse().unwrap(),
            },
            local: "192.0.2.8:9993".parse().unwrap(),
            frame: Frame {
                network_id: ID,
                source: Mac(0x1122_3344_5566),
                destination: Mac(0xff01_2345_6789),
                ether_type: ETHERTYPE_IPV6,
                payload: vec![1, 0, 13, 10, 255, 61],
            },
            context: Context {
                source: SRC,
                destination: DST,
                ..Default::default()
            },
            decision: Decision::default(),
            no_tee: false,
            credential: Credential {
                kind: 3,
                id: 7,
                timestamp: 1000,
                issued_to: SRC,
                info: Some(42),
            },
            packet: Packet::parse(wire.clone()).unwrap(),
            wire,
            reason: "本地\0\r\n=\\test".into(),
            others: Vec::new(),
            count: 0,
        }
    }

    fn request(&self, kind: &str) -> Value {
        let d = &self.decision;
        json!({
            "Kind":kind,"Target":self.global.0,"Level":self.global.1,"Network":self.frame.network_id,
            "NetworkTarget":self.network.0,"NetworkLevel":self.network.1,"Source":SRC,"Destination":DST,
            "PacketID":PACKET,"Verb":self.packet.verb(),"Hops":self.packet.hops(),
            "Socket":self.path.local_socket,"Remote":self.path.endpoint.to_string(),
            "Local":self.local.to_string(),"Scope":5,"MoreTargets":self.others,
            "Reason":self.reason,"Frame":hex::encode(&self.frame.payload),"Wire":hex::encode(&self.wire),
            "Log":hex::encode(&d.log),"CapLog":hex::encode(&d.capability_log),"Accept":d.accepted(),
            "Redirect":d.redirect!=0,"Super":d.super_accept,"Capability":d.capability,
            "Inbound":self.context.inbound,"NoTee":self.no_tee,"CredentialType":self.credential.kind,
            "Info":self.credential.info,"Count":self.count
        })
    }

    fn compare(&self, go: &mut Oracle, kind: &str) {
        let id = self.frame.network_id;
        let path = self.path;
        let mut trace = Trace::new(1, self.global.0, self.global.1).unwrap();
        trace.set_network(id, self.network.0, self.network.1);
        for (idx, &address) in self.others.iter().enumerate() {
            trace.set_network(idx as u64 + 1, address, trace::NORMAL);
        }
        let messages = match kind {
            "filter" => {
                trace.network_filter(&self.frame, self.context, self.no_tee, &self.decision)
            }
            "out" => trace.outgoing_frame_drop(&self.frame, &self.reason),
            "in" => trace.incoming_frame_drop(&self.frame, path, &self.packet, &self.reason),
            "invalid" => trace.invalid_packet(path, &self.wire, &self.reason),
            "auth" => trace.authentication_failure(path, &self.packet, &self.reason),
            "hello" => trace.dropped_hello(path, &self.packet, &self.reason),
            "config" => trace.network_config_request(id, DST),
            "learn" => trace.peer_learned_path(id, SRC, path, PACKET),
            "redirect" => trace.peer_redirected(SRC, path),
            "credential" => trace.credential_rejected(id, self.credential, &self.reason),
            "revocation" => trace.revocation_rejected(id, 9, SRC, &self.reason),
            "denied" => trace.network_access_denied(id, path, &self.packet),
            "reset" => trace.surface_reset(SRC, path.endpoint, self.local, 5),
            "confirm" => trace.peer_confirming_path(id, SRC, path, PACKET, self.packet.verb()),
            "queue" => (0..self.count)
                .flat_map(|i| trace.peer_learned_path(id, SRC, path, i))
                .collect(),
            _ => panic!("unknown case {kind}"),
        };
        let now = Instant::now();
        let mut count = 0;
        for message in messages {
            count += usize::from(trace.queue(message, now));
        }
        let targets = trace.pending_targets().collect::<Vec<_>>();
        let mut map = BTreeMap::new();
        for target in targets {
            map.insert(
                target.to_string(),
                trace
                    .take(target, now)
                    .into_iter()
                    .map(|m| hex::encode(m.data))
                    .collect::<Vec<_>>(),
            );
        }
        let request = self.request(kind);
        let response = go.response(&request);
        assert_eq!(
            json!([trace.rules_enabled(id), count, map]),
            response,
            "{request}"
        );
    }
}

#[test]
#[ignore = "requires pinned trace fixture"]
fn events_targets_thresholds_and_escaped_fields() {
    let mut go = Oracle::new();
    let mut case = Case::new();
    for (global, network) in [
        (0, 0),
        (0, 3),
        (1, 3),
        (2, 0),
        (2, 2),
        (2, 3),
        (2, 1),
        (2, 0xff_1234_5678),
    ] {
        for level in [0, 9, 10, 14, 15, 19, 20, 30] {
            case.global = (global, level);
            case.network = (network, 30 - level);
            for kind in [
                "filter",
                "out",
                "in",
                "invalid",
                "auth",
                "hello",
                "config",
                "learn",
                "redirect",
                "credential",
                "revocation",
                "denied",
                "reset",
                "confirm",
            ] {
                case.compare(&mut go, kind);
            }
        }
    }
    case.global = (2, trace::DEBUG);
    case.network = (3, trace::DEBUG);
    case.others = vec![0, 1, 2, 3, 4, 5, 5, 0xff_0123_4567];
    case.compare(&mut go, "reset");
    case.frame.network_id = 0;
    case.path.endpoint = "198.51.100.9:65535".parse().unwrap();
    case.path.local_socket = i64::MIN;
    case.reason.clear();
    case.credential.info = None;
    for kind in [
        "confirm",
        "learn",
        "in",
        "out",
        "hello",
        "auth",
        "credential",
    ] {
        case.compare(&mut go, kind);
    }
    for size in [
        0,
        1,
        packet::MIN_SIZE - 1,
        packet::MIN_SIZE,
        packet::MAX_SIZE,
        packet::MAX_SIZE + 1,
    ] {
        case.wire = vec![0xea; size];
        case.compare(&mut go, "invalid");
    }
    go.finish();
}

#[test]
#[ignore = "requires pinned trace fixture"]
fn rules_and_capabilities_preserve_metadata_and_binary_logs() {
    let mut go = Oracle::new();
    let mut case = Case::new();
    case.decision.log = (0..512).map(|n| n as u8).collect();
    case.decision.capability_log = vec![0x0a, 0x0d, 0x3d, 0x5c, 0x00, 0xff];
    for flags in 0..64 {
        case.context.inbound = flags & 1 != 0;
        case.no_tee = flags & 2 != 0;
        case.decision.action = if flags & 4 != 0 {
            Action::Accept
        } else {
            Action::Drop
        };
        case.decision.super_accept = flags & 8 != 0;
        case.decision.redirect = if flags & 16 != 0 { 3 } else { 0 };
        case.decision.capability = (flags & 32 != 0).then_some(u32::MAX);
        for size in [0, 1, 255, 256, 257, 2800] {
            case.frame.payload = (0..size).map(|n| n as u8).collect();
            case.compare(&mut go, "filter");
        }
    }
    go.finish();
}

#[test]
#[ignore = "requires pinned trace fixture"]
fn bounded_queue_and_encoded_size_including_escape_expansion() {
    let mut go = Oracle::new();
    let mut case = Case::new();
    for count in [0, 1, 31, 32, 33, 64, 65] {
        case.count = count;
        case.compare(&mut go, "queue");
    }
    let trace = Trace::new(1, 2, trace::DEBUG).unwrap();
    let empty = trace.dropped_hello(case.path, &case.packet, "");
    let room = trace::MAX_SIZE + 1 - empty[0].data.len();
    for size in [room - 6, room - 5, room - 1, room, room + 1] {
        case.reason = "a".repeat(size);
        case.compare(&mut go, "hello");
    }
    case.reason = "=".repeat(room / 2 + 1);
    case.compare(&mut go, "hello");
    let maximum = trace.dropped_hello(case.path, &case.packet, &"x".repeat(room));
    assert_eq!(maximum[0].data.len(), trace::MAX_SIZE + 1);
    assert!(maximum[0].packet(1).is_err());
    go.finish();
}

#[test]
#[ignore = "requires pinned trace fixture"]
fn both_engines_decompress_each_others_diagnostic_packets() {
    let mut go = Oracle::new();
    let case = Case::new();
    let trace = Trace::new(1, 2, trace::DEBUG).unwrap();
    for size in [0, 1, 64, 255, 256, 1024, 4096] {
        let data = trace
            .dropped_hello(case.path, &case.packet, &"x".repeat(size))
            .remove(0);
        let packet = data.packet(1).unwrap();
        let decoded = go.response(&json!({"Kind":"uncompress","Wire":hex::encode(packet.bytes())}));
        assert_eq!(
            decoded,
            json!([data.target, 1, verb::REMOTE_TRACE, hex::encode(&data.data)])
        );
        let encoded = go.response(
            &json!({"Kind":"compress","Target":data.target,"Wire":hex::encode(&data.data)}),
        );
        let mut peer = Packet::parse(hex::decode(encoded.as_str().unwrap()).unwrap()).unwrap();
        peer.uncompress().unwrap();
        assert_eq!(
            (peer.source(), peer.destination(), peer.verb()),
            (1, data.target, verb::REMOTE_TRACE)
        );
        assert_eq!(peer.payload(), &data.data);
    }
    go.finish();
}
