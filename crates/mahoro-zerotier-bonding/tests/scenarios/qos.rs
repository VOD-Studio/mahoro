// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::{A, B, Oracle, Scenario, key, link};
use mahoro_zerotier_bonding::{Bond, NO_FLOW_ID, Options, PathState, Policy};
use serde_json::json;
use std::time::{Duration, Instant};

impl Scenario<'_> {
    pub(super) fn packet(
        &mut self,
        incoming: bool,
        ms: u64,
        path: usize,
        verb: u8,
        id: u64,
        flow: i32,
    ) {
        let at = Duration::from_millis(ms);
        let now = self.start + at;
        let kind = if incoming {
            self.bond
                .record_incoming(self.keys[path], id, verb, flow, now);
            "incoming"
        } else {
            self.bond.record_outgoing(self.keys[path], id, verb, now);
            "outgoing"
        };
        self.check(
            json!({"Kind":kind,"At":at.as_nanos(),"Path":path,"Verb":verb,"ID":id,"Flow":flow}),
            &[],
        );
    }

    fn qos(&mut self, ms: u64, path: usize, payload: &[u8]) {
        let at = Duration::from_millis(ms);
        self.bond
            .handle_qos(self.keys[path], payload, self.start + at);
        self.check(json!({"Kind":"qos","At":at.as_nanos(),"Path":path,"Verb":19,"Payload":hex::encode(payload)}),&[]);
    }

    fn send_qos(&mut self, ms: u64) {
        let at = Duration::from_millis(ms);
        let mut sent = json!({});
        self.bond.send_qos(self.start + at, |key, data| {
            let path = self
                .keys
                .iter()
                .position(|&k| k == key)
                .unwrap()
                .to_string();
            assert!(sent[&path].is_null());
            sent[path] = json!({"Verb":19,"Payload":hex::encode(data)});
        });
        self.check_sent(json!({"Kind":"send","At":at.as_nanos()}), &[], sent);
    }
}

fn record(id: u64, holding: u16) -> Vec<u8> {
    let mut bytes = id.to_ne_bytes().to_vec();
    bytes.extend_from_slice(&holding.to_ne_bytes());
    bytes
}

#[test]
fn even_ids_learn_flows_without_queuing_measurements() {
    let now = Instant::now();
    let k = key(0, A);
    let mut peer = Bond::new(Policy::BalanceXor, Options::default(), false).unwrap();
    peer.paths.insert(k, PathState::new(now));
    peer.record_incoming(k, 2, 6, 1234, now);
    assert_eq!(peer.flow_path(1234), Some(k));
    assert_eq!(peer.paths[&k].pending_incoming(), 0);
    peer.record_incoming(k, 3, 6, NO_FLOW_ID, now);
    assert_eq!(peer.next_qos(now), Some(now));
    let sent = now + Duration::from_millis(25);
    let mut bytes = Vec::new();
    peer.send_qos(sent, |_, b| bytes.extend_from_slice(b));
    assert_eq!(bytes, record(3, 25));
    assert_eq!(peer.next_qos(sent), None);
    peer.record_incoming(k, 5, 6, 1234, sent);
    assert_eq!(peer.next_qos(sent), Some(sent + Duration::from_secs(10)));
}

#[test]
fn latency_window_keeps_last_sixty_four_samples() {
    let start = Instant::now();
    let k = key(0, A);
    let mut peer = Bond::new(Policy::BalanceAware, Options::default(), false).unwrap();
    peer.paths.insert(k, PathState::new(start));
    for i in 0..=64 {
        let id = i * 2 + 1;
        peer.record_outgoing(k, id, 6, start);
        peer.handle_qos(k, &record(id, 0), start + Duration::from_millis(2 * i));
    }
    assert_eq!(peer.paths[&k].bond_latency, Duration::from_micros(32_500));
    assert_eq!(peer.paths[&k].jitter, Duration::from_nanos(18_618_986));
}

#[test]
#[ignore = "requires the pinned Go fixture"]
fn inbound_affinity_and_qos_monitoring_filters() {
    let mut go = Oracle::new();
    let keys = [key(0, A), key(1, B)];
    for policy in 0..=5 {
        let mut c = Scenario::configured(
            &mut go,
            Policy::from(policy),
            None,
            Options {
                links: vec![link("a", &[0])],
                ..Default::default()
            },
            false,
            &keys,
            |_, p| p.packet_error = 0.25,
        );
        for (id, verb) in [(2, 6), (1, 7), (3, 8), (5, 19), (7, 18), (9, 0)] {
            for path in 0..2 {
                c.packet(true, 1, path, verb, id, 1234);
                c.packet(false, 2, path, verb, id, NO_FLOW_ID);
            }
        }
        c.qos(50, 0, &record(1, 12));
        c.qos(55, 1, &record(1, 10));
        c.send_qos(201);
    }
    let mut c = Scenario::configured(
        &mut go,
        Policy::BalanceXor,
        None,
        Options::default(),
        true,
        &keys,
        |_, _| {},
    );
    c.packet(true, 0, 0, 6, 1, 1234);
    c.packet(false, 0, 0, 6, 1, 1234);
    c.qos(100, 0, &record(1, 20));
    c.send_qos(200);
    go.finish();
}

#[test]
#[ignore = "requires the pinned Go fixture"]
fn record_sorting_bounded_batches_hold_wrap_and_expiry() {
    let mut go = Oracle::new();
    let keys = [key(1, B), key(0, A)];
    let mut c = Scenario::new(
        &mut go,
        Policy::BalanceXor,
        Options {
            failover_interval: Duration::from_secs(30),
            ..Default::default()
        },
        &keys,
    );
    for id in (1..=851).rev().step_by(2) {
        c.packet(true, id, 0, 6, id, NO_FLOW_ID);
    }
    for id in [3, 1, 5] {
        c.packet(true, 70_001, 1, 8, id, NO_FLOW_ID);
    }
    assert_eq!(c.bond.paths[&keys[0]].pending_incoming(), 420);
    c.send_qos(70_000);
    c.send_qos(129_999);
    c.send_qos(130_000);
    c.send_qos(190_000);
    assert_eq!(c.bond.paths[&keys[0]].pending_incoming(), 0);
    let mut c = Scenario::new(&mut go, Policy::BalanceXor, Options::default(), &keys);
    for id in 0..=851 {
        c.packet(false, 0, 0, 6, id, NO_FLOW_ID);
    }
    assert_eq!(c.bond.paths[&keys[0]].pending_outgoing(), 420);
    c.send_qos(29_999);
    c.send_qos(30_000);
    go.finish();
}

#[test]
#[ignore = "requires the pinned Go fixture"]
fn malformed_batches_rate_limit_latency_and_jitter_window() {
    let mut go = Oracle::new();
    let keys = [key(0, A)];
    let mut c = Scenario::configured(
        &mut go,
        Policy::BalanceAware,
        None,
        Options::default(),
        false,
        &keys,
        |_, p| p.loss = 0.05,
    );
    let mut payload = Vec::new();
    for (id, ms) in [(1, 40), (3, 60), (5, 80), (7, 100)] {
        c.packet(false, 100 - ms, 0, 6, id, NO_FLOW_ID);
        payload.extend(record(id, 20));
    }
    c.qos(100, 0, &payload);
    assert_eq!(
        c.bond.paths[&keys[0]].bond_latency,
        Duration::from_millis(25)
    );
    for id in 0..=68 {
        c.packet(false, 101, 0, 6, id * 2 + 9, NO_FLOW_ID);
        c.qos(101 + id * 2, 0, &record(id * 2 + 9, 0));
    }
    c.packet(false, 300, 0, 6, 211, NO_FLOW_ID);
    c.qos(301, 0, &record(211, 50));
    c.qos(302, 0, &record(211, 0));
    for len in [0, 1, 9, 11, 1399, 1400, 1401, 1410] {
        c.qos(1000, 0, &vec![0; len]);
    }
    for _ in 0..128 {
        c.qos(1500, 0, &[]);
    }
    c.qos(1501, 0, &record(1, 0));
    c.qos(1658, 0, &record(1, 0));
    go.finish();
}
