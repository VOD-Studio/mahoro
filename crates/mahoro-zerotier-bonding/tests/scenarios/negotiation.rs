// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::{A, B, Oracle, Scenario, key};
use mahoro_zerotier_bonding::{Bond, LinkSelectMethod, NO_FLOW_ID, Options, PathState, Policy};
use serde_json::json;
use std::time::{Duration, Instant};

fn optimized() -> Options {
    Options {
        link_select_method: LinkSelectMethod::Optimize,
        ..Default::default()
    }
}

impl Scenario<'_> {
    fn propose(&mut self, ms: u64, fail: bool) {
        let at = Duration::from_millis(ms);
        let now = self.start + at;
        let request = json!({"Kind":"negotiate","At":at.as_nanos(),"Fail":fail});
        let mut expected = self.go.exchange(&request);
        let mut sent = json!({});
        let mut outgoing = None;
        self.bond.negotiate(now, |key, bytes| {
            let index = self.keys.iter().position(|&k| k == key).unwrap();
            sent[index.to_string()] = json!({"Verb":22,"Payload":hex::encode(bytes)});
            outgoing = Some(key);
            !fail
        });
        // The node assigns a random packet ID. Feed that same observed ID
        // into Rust for the low-bit QoS sampler on the wire sender.
        if let Some(key) = outgoing {
            self.bond
                .record_outgoing(key, expected["ID"].as_u64().unwrap(), 22, now);
        }
        self.go
            .compare(request, self.snapshot(&[], sent), expected["State"].take());
    }

    fn reply(&mut self, ms: u64, path: usize, bytes: &[u8], local: u64, remote: u64) {
        let at = Duration::from_millis(ms);
        self.bond
            .handle_negotiation(self.keys[path], bytes, self.start + at, local, remote);
        self.check(
            json!({"Kind":"reply","Verb":22,"Path":path,"At":at.as_nanos(),
            "Payload":hex::encode(bytes),"Local":local,"Remote":remote}),
            &[],
        );
    }

    fn asymmetry(&mut self, ms: u64) {
        self.packet(true, ms, 0, 6, 2, NO_FLOW_ID);
        self.packet(false, ms, 1, 6, 2, NO_FLOW_ID);
    }
}

#[test]
fn failed_proposals_do_not_consume_attempts() {
    let mut bond = Bond::new(Policy::ActiveBackup, optimized(), false).unwrap();
    let now = Instant::now();
    for k in [key(0, A), key(1, B)] {
        bond.paths.insert(k, PathState::new(now));
    }
    bond.maintain(now);
    bond.record_incoming(key(0, A), 2, 6, NO_FLOW_ID, now);
    bond.record_outgoing(key(1, B), 2, 6, now);
    let mut sent = false;
    bond.negotiate(now, |k, payload| {
        sent = true;
        assert_eq!(k, key(1, B));
        assert_eq!(payload, [0, 0]);
        false
    });
    assert!(sent);
    assert_eq!(bond.negotiation_tries(), 0);
    bond.handle_negotiation(key(1, B), &[0, 0], now, 1, 2);
    bond.maintain(now);
    assert_eq!(bond.active(), Some(key(1, B)));
}

#[test]
#[ignore = "requires the pinned Go fixture"]
fn optimize_exchange_and_address_ties() {
    let mut go = Oracle::new();
    let keys = [key(0, A), key(1, B)];
    for (local, remote, utility) in [(1, 2, 0i16), (2, 1, 0), (2, 1, 1), (1, 2, -1)] {
        let mut case = Scenario::new(&mut go, Policy::ActiveBackup, optimized(), &keys);
        case.maintain(0, &[], &[]);
        case.reply(0, 1, &[0, 1], local, remote);
        case.asymmetry(100);
        case.propose(100, false);
        case.reply(200, 1, &[], local, remote);
        case.reply(200, 1, &[1, 2, 3], local, remote);
        case.reply(200, 1, &utility.to_be_bytes(), local, remote);
        case.maintain(200, &[], &[]);
        case.maintain(15_099, &[0, 1], &[]);
        case.asymmetry(15_099);
        case.propose(15_099, false);
        case.propose(15_100, false);
    }
    go.finish();
}

#[test]
#[ignore = "requires the pinned Go fixture"]
fn retry_windows_send_failure_and_receive_rate_cap() {
    let mut go = Oracle::new();
    let keys = [key(0, A), key(1, B)];
    let mut c = Scenario::new(&mut go, Policy::ActiveBackup, optimized(), &keys);
    for ms in [0, 15_000, 30_000, 45_000, 60_000, 75_000, 90_000, 106_000] {
        c.maintain(ms, &[0, 1], &[]);
        c.asymmetry(ms);
        c.propose(ms, ms == 0);
    }
    let mut c = Scenario::new(&mut go, Policy::ActiveBackup, optimized(), &keys);
    c.maintain(0, &[], &[]);
    c.propose(0, false);
    for _ in 0..128 {
        c.reply(0, 1, &[0xff, 0xff], 1, 2);
    }
    c.reply(937, 1, &[0, 1], 1, 2);
    c.reply(1875, 1, &[0, 1], 1, 2);
    c.maintain(1875, &[], &[]);
    go.finish();
}
