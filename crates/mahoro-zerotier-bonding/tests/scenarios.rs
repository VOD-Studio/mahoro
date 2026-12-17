// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Compare the same sequence of timestamped actions with both engines.

mod common;
#[path = "scenarios/negotiation.rs"]
mod negotiation;
#[path = "scenarios/qos.rs"]
mod qos;
#[path = "scenarios/selection.rs"]
mod selection;
#[path = "common/wire.rs"]
mod wire;

use common::Oracle;
use mahoro_zerotier_bonding::{Bond, Link, Options, PathKey, PathState, Policy};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

const A: &str = "192.0.2.1:9993";
const B: &str = "198.51.100.1:9993";
const C: &str = "203.0.113.1:9993";
const V6: &str = "[2001:db8::1]:9993";

fn key(socket: i64, address: &str) -> PathKey {
    PathKey {
        local_socket: socket,
        endpoint: address.parse().unwrap(),
    }
}

fn link(name: &str, sockets: &[i64]) -> Link {
    Link {
        name: name.to_owned(),
        local_sockets: sockets.to_vec(),
        ..Link::default()
    }
}

struct Scenario<'a> {
    go: &'a mut Oracle,
    bond: Bond,
    keys: Vec<PathKey>,
    start: Instant,
}

impl<'a> Scenario<'a> {
    fn new(go: &'a mut Oracle, policy: Policy, options: Options, keys: &[PathKey]) -> Self {
        Self::configured(go, policy, None, options, false, keys, |_, _| {})
    }

    fn configured(
        go: &'a mut Oracle,
        policy: Policy,
        over: Option<Policy>,
        options: Options,
        root: bool,
        keys: &[PathKey],
        prepare: impl Fn(usize, &mut PathState),
    ) -> Self {
        let start = Instant::now();
        let mut bond = Bond::new(policy, options.clone(), false)
            .unwrap()
            .for_peer(over, None, root)
            .unwrap();
        let mut paths = Vec::new();
        for (i, &key) in keys.iter().enumerate() {
            let mut p = PathState::new(start);
            prepare(i, &mut p);
            paths.push(json!({
                "Socket":key.local_socket, "Endpoint":key.endpoint.to_string(),
                "Latency":p.bond_latency.as_nanos(),"Jitter":p.jitter.as_nanos(),
                "Loss":p.loss,"Error":p.packet_error
            }));
            bond.paths.insert(key, p);
        }
        let mut case = Self {
            go,
            bond,
            keys: keys.to_vec(),
            start,
        };
        case.check(
            json!({
                "Kind":"start","Policy":policy.to_string(),"Override":over.map(|p|p.to_string()),
                "Options":wire::wire(&options, |d|d.as_nanos()as i64),"Root":root,"Paths":paths
            }),
            &[],
        );
        case
    }

    fn check(&mut self, request: Value, selected: &[PathKey]) {
        self.check_sent(request, selected, json!({}));
    }

    fn check_sent(&mut self, request: Value, selected: &[PathKey], sent: Value) {
        self.go.check(request, self.snapshot(selected, sent));
    }

    fn snapshot(&self, selected: &[PathKey], sent: Value) -> Value {
        let since = |at: Option<Instant>| at.map(|t| (t - self.start).as_nanos());
        let index = |path: &PathKey| self.keys.iter().position(|k| k == path).unwrap();
        let indices = |paths: &[PathKey]| paths.iter().map(index).collect::<Vec<_>>();
        let active = self.bond.active().map_or(-1, |k| index(&k) as i64);
        let paths = self
            .keys
            .iter()
            .map(|k| {
                let p = &self.bond.paths[k];
                json!([
                    p.alive,
                    p.eligible,
                    p.avoid,
                    p.negotiated,
                    p.refractory.as_nanos(),
                    p.score,
                    p.assigned_flows,
                    p.quality.to_bits(),
                    p.capacity.to_bits(),
                    p.packets_in,
                    p.packets_out,
                    p.pending_incoming(),
                    p.pending_outgoing(),
                    p.bond_latency.as_nanos(),
                    p.jitter.as_nanos(),
                    p.loss.to_bits(),
                    p.packet_error.to_bits(),
                    since(p.last_qos_sent),
                    since(p.last_qos_receive)
                ])
            })
            .collect::<Vec<_>>();
        json!([
            indices(selected),
            indices(self.bond.bonded()),
            active,
            indices(self.bond.failover()),
            self.bond.flow_count(),
            paths,
            sent,
            self.bond.negotiated().map_or(-1, |k| index(&k) as i64),
            self.bond.utility(),
            self.bond.negotiation_tries()
        ])
    }

    fn select(&mut self, at_ms: u64, verb: u8, flow: i32, id: u64, best: Option<PathKey>) {
        let at = Duration::from_millis(at_ms);
        let selection = self.bond.select(verb, flow, id, self.start + at, best);
        self.check(
            json!({"Kind":"select","At":at.as_nanos(),"Verb":verb,"Flow":flow,"ID":id}),
            &selection,
        );
    }

    fn maintain(&mut self, at_ms: u64, touch: &[usize], wire: &[usize]) {
        let at = Duration::from_millis(at_ms);
        let now = self.start + at;
        for &i in touch {
            self.bond.paths.get_mut(&self.keys[i]).unwrap().last_receive = Some(now);
        }
        for &i in wire {
            self.bond
                .paths
                .get_mut(&self.keys[i])
                .unwrap()
                .last_wire_receive = Some(now);
        }
        self.bond.maintain(now);
        self.check(
            json!({"Kind":"maintain","At":at.as_nanos(),"Touch":touch,"Wire":wire}),
            &[],
        );
    }
}
