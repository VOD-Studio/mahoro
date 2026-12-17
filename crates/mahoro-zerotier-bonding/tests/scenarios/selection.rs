// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::{A, B, C, Oracle, Scenario, V6, key, link};
use mahoro_zerotier_bonding::{
    Bond, Link, LinkMode, LinkSelectMethod, NO_FLOW_ID, Options, PathState, Policy, Quality,
};
use std::time::{Duration, Instant};

#[test]
fn no_policy_uses_the_caller_supplied_fallback() {
    let mut peer = Bond::default();
    let now = Instant::now();
    let path = key(1, A);
    assert!(peer.select(6, 1, 2, now, None).is_empty());
    assert_eq!(&*peer.select(6, 1, 2, now, Some(path)), &[path]);
    assert!(
        peer.for_peer(Some(Policy::Unknown(10)), None, false)
            .is_err()
    );
    assert!(Bond::new(Policy::Unknown(9), Options::default(), false).is_err());
    let overrides = Options {
        packets_per_link: Some(2),
        ..Default::default()
    };
    let other = peer
        .for_peer(Some(Policy::BalanceRoundRobin), Some(overrides), false)
        .unwrap();
    assert_eq!(other.options().packets_per_link, Some(2));
    assert_eq!(peer.options().packets_per_link, Some(64));
}

#[test]
fn bounded_flow_learning_evicts_the_oldest_and_releases_path_counts() {
    let mut peer = Bond::new(Policy::BalanceXor, Options::default(), false).unwrap();
    let start = Instant::now();
    let keys = [key(0, A), key(1, B)];
    for k in keys {
        peer.paths.insert(k, PathState::new(start));
    }
    for i in 0..=65_536 {
        let now = start + Duration::from_micros(i as u64);
        let path = peer.select(6, i, 1, now, None);
        assert_eq!(path[0], keys[i as usize % 2]);
    }
    assert_eq!(peer.flow_count(), 65_536);
    assert_eq!(peer.flow_path(0), None);
    assert_eq!(peer.flow_path(1), Some(keys[1]));
    assert_eq!(peer.paths[&keys[0]].assigned_flows, 32768);
    peer.expire_flows(start + Duration::from_secs(244));
    assert_eq!(peer.flow_count(), 0);
    assert_eq!(peer.paths[&keys[0]].assigned_flows, 0);
    assert_eq!(peer.paths[&keys[1]].assigned_flows, 0);
}

#[test]
fn capacity_weighting_and_reassignment_on_excessive_latency() {
    let now = Instant::now();
    let slow = key(0, A);
    let fast = key(1, B);
    let options = Options {
        links: vec![
            Link {
                capacity: 1,
                ..link("slow", &[0])
            },
            Link {
                capacity: 3,
                ..link("fast", &[1])
            },
        ],
        ..Default::default()
    };
    let mut bond = Bond::new(Policy::BalanceAware, options, false).unwrap();
    for k in [slow, fast] {
        bond.paths.insert(k, PathState::new(now));
    }
    let mut slow_flow = None;
    for id in 1..=1024 {
        if bond.select(6, id, id as u64, now, None)[0] == slow {
            slow_flow = Some(id);
        }
    }
    assert!(bond.paths[&fast].assigned_flows > 2 * bond.paths[&slow].assigned_flows);
    bond.paths.get_mut(&slow).unwrap().bond_latency = Duration::from_millis(501);
    let path = bond.select(
        6,
        slow_flow.unwrap(),
        1025,
        now + Duration::from_millis(100),
        None,
    );
    assert_eq!(path[0], fast);
}

#[test]
fn only_configured_paths_receive_liveness_probes() {
    let mut bond = Bond::new(
        Policy::BalanceXor,
        Options {
            links: vec![link("allowed", &[1])],
            ..Default::default()
        },
        false,
    )
    .unwrap();
    let start = Instant::now();
    for k in [key(1, A), key(2, B)] {
        bond.paths.insert(k, PathState::new(start));
    }
    bond.maintain(start);
    assert!(bond.probes_due(start + Duration::from_secs(1)).is_empty());
    assert_eq!(bond.probes_due(start + Duration::from_secs(2)), [key(1, A)]);
    assert!(bond.probes_due(start + Duration::from_secs(3)).is_empty());
    bond.maintain(start + Duration::from_secs(5));
    assert!(bond.probes_due(start + Duration::from_secs(6)).is_empty());
    assert_eq!(bond.probes_due(start + Duration::from_secs(7)), [key(1, A)]);
}

#[test]
#[ignore = "requires the pinned Go fixture"]
fn broadcast_root_peer_override_and_frame_selection() {
    let mut go = Oracle::new();
    let keys = [
        key(2, C),
        key(1, V6),
        key(0, A),
        key(1, B),
        key(1, "198.51.100.1:9992"),
    ];
    for (policy, over, root) in [
        (Policy::Broadcast, None, false),
        (Policy::None, Some(Policy::Broadcast), false),
        (Policy::Broadcast, Some(Policy::None), false),
        (Policy::Broadcast, None, true),
    ] {
        let mut c = Scenario::configured(
            &mut go,
            policy,
            over,
            Options::default(),
            root,
            &keys,
            |_, _| {},
        );
        for verb in 0..=22 {
            c.select(0, verb, NO_FLOW_ID, 1, Some(keys[2]));
        }
        c.select(18_999, 6, NO_FLOW_ID, 2, Some(keys[2]));
        c.select(19_000, 6, NO_FLOW_ID, 3, Some(keys[2]));
    }
    go.finish();
}

#[test]
#[ignore = "requires the pinned Go fixture"]
fn round_robin_runs_family_groups_and_flow_assignment() {
    let mut go = Oracle::new();
    let keys = [key(0, A), key(1, B), key(2, V6), key(3, C)];
    for preference in [0, 4, 6, 46, 64] {
        for packets in [None, Some(0), Some(1), Some(5)] {
            let options = Options {
                packets_per_link: packets,
                links: vec![
                    Link {
                        ip_preference: preference,
                        ..link("pair", &[0, 2])
                    },
                    link("extra", &[1]),
                    Link {
                        mode: LinkMode::Spare,
                        ..link("backup", &[3])
                    },
                ],
                ..Default::default()
            };
            let mut c = Scenario::new(&mut go, Policy::BalanceRoundRobin, options, &keys);
            for i in 0..136 {
                c.select(i, 6, i as i32, i, None);
            }
        }
    }
    let mut c = Scenario::new(&mut go, Policy::BalanceXor, Options::default(), &keys);
    for flow in [i32::MIN, -37, NO_FLOW_ID, 0, 1, 2, 3, 4, 1234, i32::MAX] {
        for id in [1, 2, u64::MAX] {
            c.select(0, 6, flow, id, None);
        }
    }
    go.finish();
}

#[test]
#[ignore = "requires the pinned Go fixture"]
fn active_backup_hysteresis_recovery_and_explicit_chains() {
    let mut go = Oracle::new();
    let keys = [key(0, A), key(1, B), key(2, C)];
    for method in 0..=3 {
        for explicit in [false, true] {
            let options = Options {
                link_select_method: LinkSelectMethod::from(method),
                up_delay: Duration::from_secs(2),
                down_delay: Duration::from_secs(1),
                links: vec![
                    Link {
                        failover_to: if explicit {
                            "next".into()
                        } else {
                            String::new()
                        },
                        ..link("main", &[0])
                    },
                    Link {
                        failover_to: if explicit {
                            "spare".into()
                        } else {
                            String::new()
                        },
                        ..link("next", &[1])
                    },
                    Link {
                        mode: LinkMode::Spare,
                        ..link("spare", &[2])
                    },
                ],
                ..Default::default()
            };
            let mut c = Scenario::configured(
                &mut go,
                Policy::ActiveBackup,
                None,
                options,
                false,
                &keys,
                |i, p| {
                    if i == 1 {
                        p.bond_latency = Duration::from_millis(500);
                    }
                },
            );
            c.select(0, 6, NO_FLOW_ID, 1, None);
            for (ms, touch) in [
                (16_000, &[0, 1, 2][..]),
                (21_000, &[1, 2]),
                (21_999, &[1, 2]),
                (22_000, &[1, 2]),
                (23_000, &[0, 1, 2]),
                (25_000, &[0, 1, 2]),
                (31_000, &[2]),
                (32_000, &[0, 2]),
                (34_000, &[0, 2]),
                (46_000, &[0, 2]),
                (53_000, &[]),
            ] {
                c.maintain(ms, touch, &[]);
                if !touch.is_empty() {
                    c.select(ms, 6, NO_FLOW_ID, ms, None);
                }
            }
        }
    }
    go.finish();
}

#[test]
#[ignore = "requires the pinned Go fixture"]
fn quality_normalization_spares_limits_and_trial_expiry() {
    let mut go = Oracle::new();
    let keys = [key(0, A), key(1, B), key(2, C)];
    let options = Options {
        links: vec![
            link("a", &[0]),
            link("b", &[1]),
            Link {
                mode: LinkMode::Spare,
                ..link("c", &[2])
            },
        ],
        quality: Quality {
            latency_max: Duration::from_millis(100),
            packet_loss_max: 0.1,
            latency_weight: 0.5,
            packet_loss_weight: 0.5,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut c = Scenario::configured(
        &mut go,
        Policy::BalanceAware,
        None,
        options,
        false,
        &keys,
        |i, p| {
            p.loss = if i == 0 { 0.1 } else { 0.05 };
            if i == 1 {
                p.bond_latency = Duration::from_millis(100);
            }
        },
    );
    c.maintain(0, &[], &[]);
    assert!((0.52..0.54).contains(&c.bond.paths[&keys[0]].quality));
    c.maintain(14_999, &[0, 1, 2], &[]);
    c.maintain(15_000, &[0, 1, 2], &[]);
    let mut c = Scenario::configured(
        &mut go,
        Policy::BalanceAware,
        None,
        Options::default(),
        false,
        &keys,
        |i, p| {
            p.packet_error = 0.75;
            p.bond_latency = Duration::from_millis(if i == 2 { 0 } else { 500 });
        },
    );
    for flow in 0..32 {
        c.select(0, 6, flow, flow as u64, None);
    }
    c.maintain(18_999, &[], &[2]);
    go.finish();
}
