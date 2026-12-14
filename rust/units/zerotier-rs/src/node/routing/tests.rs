// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;
use std::process::Command;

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

fn oracle(test: &str) -> Vec<Vec<usize>> {
    let result = Command::new(
        std::env::var_os("MAHORO_ZEROTIER_TRACE").expect("run zerotier-trace-parity.py"),
    )
    .args(["-test.run", &format!("^{test}$")])
    .output()
    .unwrap();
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
    let expected = oracle("TestMahoroTraceBroadcast");
    assert_eq!(actual, expected);
    println!(
        "matched {}/{} Go broadcast vectors",
        actual.len(),
        expected.len()
    );
}
