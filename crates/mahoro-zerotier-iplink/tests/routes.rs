// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::BTreeSet;
use std::net::IpAddr;

use mahoro_zerotier_iplink::*;
use serde_json::Value;

const NID: u64 = 0x0102030405060708;
const NODE: u64 = 0x1020304050;

#[derive(Default)]
struct Sink {
    active: BTreeSet<MulticastGroup>,
    fail_add: Option<MulticastGroup>,
    fail_remove: Option<MulticastGroup>,
    adds: usize,
}

impl FrameSender for Sink {
    fn send_frame(&mut self, _frame: Frame) -> Result<(), String> {
        panic!("unexpected frame")
    }

    fn subscribe_multicast(&mut self, network: u64, group: MulticastGroup) -> Result<(), String> {
        assert_eq!(network, NID);
        self.adds += 1;
        if Some(group) == self.fail_add {
            return Err("subscribe".into());
        }
        self.active.insert(group);
        Ok(())
    }

    fn unsubscribe_multicast(&mut self, network: u64, group: MulticastGroup) -> Result<(), String> {
        assert_eq!(network, NID);
        if Some(group) == self.fail_remove {
            return Err("unsubscribe".into());
        }
        self.active.remove(&group);
        Ok(())
    }
}

#[test]
fn source_and_destination_match_the_pinned_link() {
    let mut rows = include_str!("routes.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap());
    let routes: Vec<_> = rows
        .next()
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|route| NetworkRoute {
            target: route["Target"].as_str().unwrap().parse().unwrap(),
            via: Some(route["Via"].as_str().unwrap().parse().unwrap()),
            flags: 0,
            metric: route["Metric"].as_u64().unwrap() as u16,
        })
        .collect();
    let mut count = 0;
    for row in rows {
        let mut link = Link::new(NID, NODE).unwrap();
        let mut sink = Sink::default();
        let config = LinkConfig {
            network_id: NID,
            assigned: row[0]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_str().unwrap().parse().unwrap())
                .collect(),
            flags: row[1].as_u64().unwrap(),
            multicast_limit: row[2].as_u64().unwrap() as u32,
            routes: routes.clone(),
            ..LinkConfig::default()
        };
        let result = link.apply_network_config(&config, &mut sink);
        assert_eq!(result.err().unwrap_or_default(), row[3]);
        let groups: Vec<u64> = sink
            .active
            .iter()
            .map(|group| {
                assert_eq!(group.adi, 0);
                group.mac.as_u64()
            })
            .collect();
        assert_eq!(serde_json::json!(groups), row[4]);
        let snapshot = link.route_table();
        let standalone = RouteTable::new(&config);
        assert_eq!(standalone.as_ref().err().map_or("", String::as_str), row[3]);
        assert_eq!(
            standalone.as_ref().ok().map(RouteTable::config),
            snapshot.as_ref().ok().map(RouteTable::config)
        );
        for (dest, expected) in row[5].as_object().unwrap() {
            let dest: IpAddr = dest.parse().unwrap();
            let source = link.source_for(dest);
            assert_eq!(
                snapshot
                    .as_ref()
                    .map_err(Clone::clone)
                    .and_then(|routes| routes.source_for(dest)),
                source
            );
            assert_eq!(
                snapshot
                    .as_ref()
                    .map_err(Clone::clone)
                    .and_then(|routes| routes.validate_destination(dest)),
                link.validate_destination(dest)
            );
            assert_eq!(link.validate_destination(dest), source.clone().map(|_| ()));
            assert_eq!(
                source
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|message| message),
                *expected,
                "{dest}, {config:?}"
            );
            count += 1;
        }
    }
    assert_eq!(count, 16 * 21);
}

#[test]
fn subscription_failure_restores_previous_routes_and_groups() {
    let mut link = Link::new(NID, NODE).unwrap();
    let mut sink = Sink::default();
    let mut config = LinkConfig {
        network_id: NID,
        assigned: vec!["192.0.2.1/24".parse().unwrap()],
        ..Default::default()
    };
    link.apply_network_config(&config, &mut sink).unwrap();
    let snapshot = link.route_table().unwrap();
    assert!(std::ptr::eq(snapshot.config(), link.config().unwrap()));
    let old = link.config().unwrap().clone();
    let groups = sink.active.clone();
    let fail_add = MulticastGroup {
        mac: Mac(0x333300000001),
        adi: 0,
    };
    sink.fail_add = Some(fail_add);
    config.assigned = vec!["2001:db8::77/64".parse().unwrap()];
    assert_eq!(
        link.apply_network_config(&config, &mut sink),
        Err("subscribe".into())
    );
    assert_eq!(link.config(), Ok(&old));
    assert_eq!(sink.active, groups);
    sink.fail_add = None;
    sink.fail_remove = groups.first().copied();
    assert_eq!(
        link.apply_network_config(&config, &mut sink),
        Err("unsubscribe".into())
    );
    assert_eq!(link.config(), Ok(&old));
    assert_eq!(sink.active, groups);
    sink.fail_remove = None;
    link.apply_network_config(&config, &mut sink).unwrap();
    assert_eq!(snapshot.config(), &old);
    let old_peer = "192.0.2.5".parse().unwrap();
    snapshot.validate_destination(old_peer).unwrap();
    assert!(
        link.route_table()
            .unwrap()
            .validate_destination(old_peer)
            .is_err()
    );
    assert_eq!(sink.active.len(), 2);
    assert!(sink.active.contains(&fail_add));
    let previous = sink.adds;
    link.apply_network_config(&config, &mut sink).unwrap();
    assert_eq!(sink.adds, previous + 2);
}

#[test]
fn clamp_mtu_and_reject_foreign_config() {
    assert!(matches!(Link::new(0,NODE),Err(e) if e=="invalid ZeroTier network ID"));
    let mut link = Link::new(NID, NODE).unwrap();
    let mut sink = Sink::default();
    let mut config = LinkConfig {
        network_id: 1,
        assigned: vec!["192.0.2.1/24".parse().unwrap(); 2],
        ..Default::default()
    };
    assert_eq!(
        link.apply_network_config(&config, &mut sink),
        Err("ZeroTier network configuration is for 0000000000000001, want 0102030405060708".into())
    );
    assert_eq!(link.config().unwrap_err(), NOT_CONFIGURED);
    config.network_id = NID;
    for (mtu, actual) in [(0, 2800), (100, 1280), (1650, 1650), (u32::MAX, 10000)] {
        config.mtu = mtu;
        link.apply_network_config(&config, &mut sink).unwrap();
        let current = link.config().unwrap();
        assert_eq!(current.mtu, actual);
        assert_eq!(current.assigned.len(), 1);
    }
}

#[test]
fn standalone_table_rejects_an_empty_network_identifier() {
    assert_eq!(
        RouteTable::new(&LinkConfig::default()).unwrap_err(),
        "invalid ZeroTier network ID"
    );
}
