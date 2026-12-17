// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;
use mahoro_zerotier_bonding::Selection;
use std::process::{Command, Stdio};

const NETWORK: u64 = 0x1234_5678_90ab_cdef;

fn path(index: u8) -> PathKey {
    PathKey {
        local_socket: index.into(),
        endpoint: SocketAddr::from(([192, 0, 2, index], 9993)),
    }
}

fn sender() -> (Node, u64) {
    let mut node = Node::new(Options {
        bonding: Bond::new(Policy::Broadcast, Default::default(), false).unwrap(),
        ..Options::default()
    })
    .unwrap();
    let peer = Identity::generate().unwrap();
    let address = peer.address;
    node.learn(
        peer.public(),
        false,
        Version {
            protocol: 13,
            ..Version::default()
        },
    )
    .unwrap();
    node.actions.clear();
    (node, address)
}

fn oracle(test: &str, steps: &[[usize; 3]]) -> Vec<Vec<usize>> {
    let mut child = Command::new(
        std::env::var_os("MAHORO_ZEROTIER_TRACE").expect("run zerotier-trace-parity.py"),
    )
    .args(["-test.run", &format!("^{test}$")])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .spawn()
    .unwrap();
    if !steps.is_empty() {
        serde_json::to_writer(child.stdin.take().unwrap(), steps).unwrap();
    }
    let result = child.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    serde_json::from_slice(result.stdout.split(|&b| b == b'\n').next().unwrap()).unwrap()
}

fn broadcast(node: &mut Node, address: u64, count: u8, failures: u32) -> Vec<usize> {
    let peer = node.peers.get_mut(&address).unwrap();
    peer.bond.paths = (1..=count)
        .map(|i| (path(i), PathState::new(node.now)))
        .collect();
    let packet = Packet::new(address, node.address(), verb::EXT_FRAME, &[]).unwrap();
    let request = node.request(&packet, None, 0, NETWORK);
    node.send(packet, Some(request)).unwrap();
    let mut current = None;
    let mut sends = 0;
    while let Some(event) = node.pop_event() {
        if let Event::Send(out, wire) = event {
            let id = Packet::parse(wire).unwrap().id();
            assert_eq!(*current.get_or_insert(id), id);
            sends += 1;
            if failures & (1 << (out.local_socket - 1)) != 0 {
                node.failed_send(out, id);
            }
        }
    }
    let id = current.unwrap();
    let remaining = |node: &Node| node.pending.get(&id).map_or(0, |p| p.replies.len());
    let mut row = vec![sends, remaining(node)];
    let mut payload = vec![verb::EXT_FRAME];
    payload.extend(id.to_be_bytes());
    payload.push(1);
    let error = Packet::new(node.address(), address, verb::ERROR, &payload).unwrap();
    node.handle_error(&error).unwrap();
    row.push(remaining(node));
    payload.pop();
    payload.extend(NETWORK.to_be_bytes());
    let response = Packet::new(node.address(), address, verb::OK, &payload).unwrap();
    for i in 1..=count {
        for _ in 0..2 {
            node.handle_ok(path(i), &response).unwrap();
            row.push(remaining(node));
        }
    }
    assert!(!node.pending.contains_key(&id));
    row
}

#[test]
fn a_duplicate_reply_cannot_consume_another_broadcast_path() {
    let (mut node, address) = sender();
    assert_eq!(
        broadcast(&mut node, address, 3, 0b010),
        [3, 2, 2, 1, 1, 1, 1, 0, 0]
    );
    assert_eq!(
        broadcast(&mut node, address, 2, 0b11),
        [2, 0, 0, 0, 0, 0, 0]
    );
}

#[test]
fn a_failed_probe_can_be_retried_immediately() {
    let (mut node, address) = sender();
    let candidate = path(2);
    for full in [false, true] {
        assert!(node.probe(address, candidate, 1, 0, full).unwrap());
        let Some(Event::Send(out, wire)) = node.pop_event() else {
            panic!("missing probe")
        };
        assert!(!node.probe(address, candidate, 1, 0, full).unwrap());
        node.failed_send(out, Packet::parse(wire).unwrap().id());
        assert!(node.pending.is_empty());
        assert!(node.peers[&address].probes.is_empty());
    }
}

#[test]
#[ignore = "run zerotier-trace-parity.py"]
fn broadcast_replies_match_all_partial_send_combinations() {
    let (mut node, address) = sender();
    let mut actual = Vec::new();
    for protocol in [11, 13] {
        node.peers.get_mut(&address).unwrap().version.protocol = protocol;
        for count in 2..=5 {
            for failures in 0..1 << count {
                actual.push(broadcast(&mut node, address, count, failures));
            }
        }
    }
    let expected = oracle("TestMahoroTraceBroadcast", &[]);
    assert_eq!(actual, expected);
    println!(
        "matched {}/{} Go broadcast vectors",
        actual.len(),
        expected.len()
    );
}

#[test]
fn failed_fragments_cancel_only_the_affected_copy_and_hide_unsent_routes() {
    let (mut node, address) = sender();
    let peer = node.peers.get_mut(&address).unwrap();
    peer.bond.paths = (1..=2)
        .map(|i| (path(i), PathState::new(node.now)))
        .collect();
    for all_failed in [true, false] {
        let packet = Packet::new(address, node.address(), verb::EXT_FRAME, &[1; 3500]).unwrap();
        node.send(packet, None).unwrap();
        let mut attempts = [0_usize; 2];
        let mut delivered = None;
        while let Some(event) = node.pop_event() {
            match event {
                Event::Send(key, wire) => {
                    let index = key.local_socket as usize - 1;
                    attempts[index] += 1;
                    if index == 0 || all_failed {
                        node.failed_send(key, u64::from_be_bytes(wire[..8].try_into().unwrap()));
                    }
                }
                Event::PeerRouteChanged {
                    address: reported,
                    endpoint,
                    path_count,
                } => {
                    assert_eq!(reported, address);
                    assert_eq!(path_count, 1);
                    assert!(delivered.is_none());
                    delivered = endpoint;
                }
                _ => panic!("unexpected wire action"),
            }
        }
        assert_eq!(attempts, if all_failed { [1, 1] } else { [1, 3] });
        assert_eq!(delivered, (!all_failed).then_some(path(2).endpoint));
    }
}

#[test]
fn route_deadline_wakes_the_node_for_the_latest_coalesced_observation() {
    let (mut node, address) = sender();
    let start = node.now;
    node.last_contact = Some(start);
    node.peers.get_mut(&address).unwrap().last_receive = Some(start);
    for i in 1..=3 {
        node.actions.route(
            address,
            i,
            start + Duration::from_millis((i - 1) * 100),
            true,
            Selection::Single(path(i as u8)),
        );
        assert_eq!(node.pop_event().is_some(), i == 1);
    }
    assert_eq!(
        node.tick(start + SECOND - Duration::from_nanos(1)),
        Duration::from_nanos(1)
    );
    assert!(node.pop_event().is_none());
    node.tick(start + SECOND);
    assert!(
        matches!(node.pop_event(),Some(Event::PeerRouteChanged{endpoint:Some(endpoint),path_count:1,..}) if endpoint==path(3).endpoint)
    );
    assert!(node.pop_event().is_none());
}

#[test]
#[ignore = "run zerotier-trace-parity.py"]
fn route_reports_match_changes_cancellations_and_flush_deadlines() {
    let (mut node, address) = sender();
    // Milliseconds since previous step, direct path count (0 = relayed,
    // 9 = maintenance flush), last octet of the single-path endpoint.
    let mut steps = vec![
        [0, 1, 1],
        [100, 1, 2],
        [100, 1, 3],
        [799, 9, 0],
        [1, 9, 0],
        [10, 1, 1],
        [100, 1, 3],
        [950, 9, 0],
        [1, 0, 1],
        [1, 2, 1],
        [100, 3, 1],
        [200, 0, 1],
        [800, 9, 0],
        [1, 1, 1],
        [1, 1, 1],
        [1, 1, 2],
    ];
    for i in 0..512 {
        let delay = [0, 1, 25, 999, 250, 10, 500, 1000, 99, 30, 33, 200, 850][i % 13];
        let count = [1, 1, 2, 1, 9, 2, 1, 0, 1, 9, 4, 1, 3, 9, 9, 1, 1][i % 17];
        steps.push([delay, count, i % 8 + 1]);
    }
    let expected = oracle("TestMahoroTraceRoutes", &steps);
    assert_eq!(expected.len(), steps.len());
    for (index, [delay, count, suffix]) in steps.into_iter().enumerate() {
        node.now += Duration::from_millis(delay as u64);
        let event = if count == 9 {
            node.peers
                .get_mut(&address)
                .unwrap()
                .routes
                .flush(address, node.now)
        } else {
            let chosen = if count <= 1 {
                Selection::Single(path(suffix as u8))
            } else {
                Selection::Broadcast((1..=count as u8).map(path).collect())
            };
            node.actions
                .route(address, index as u64, node.now, count > 0, chosen);
            node.pop_event()
        };
        let mut row = [0; 4];
        if let Some(Event::PeerRouteChanged {
            endpoint,
            path_count,
            ..
        }) = event
        {
            row[0] = if path_count == 0 { 2 } else { 1 };
            row[1] = path_count;
            if let Some(SocketAddr::V4(address)) = endpoint {
                row[2] = usize::from(address.ip().octets()[3]);
            }
        }
        let deadline = node.peers[&address].routes.deadline(node.now);
        if deadline != Duration::MAX {
            row[3] = deadline.as_millis() as usize + 1;
        }
        assert_eq!(row.as_slice(), expected[index], "route step {index}");
    }
    println!("matched {0}/{0} Go route transitions", expected.len());
}
