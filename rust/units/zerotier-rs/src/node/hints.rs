// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Authenticated direct-path hints only start probes. A correlated OK is
//! required before a path can participate in routing.

use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

const PUSH_WINDOW: Duration = Duration::from_secs(30);
const MAX_PUSHES: u8 = 8;
const MAX_ENDPOINTS: u8 = 8;

#[derive(Default)]
pub(super) struct PushWindow {
    last: Option<Instant>,
    repeats: u8,
}

impl PushWindow {
    fn allowed(&mut self, now: Instant) -> bool {
        self.repeats = if elapsed(now, self.last) <= PUSH_WINDOW {
            self.repeats.saturating_add(1)
        } else {
            0
        };
        self.last = Some(now);
        self.repeats < MAX_PUSHES
    }
}

struct Hint {
    endpoint: SocketAddr,
    cluster: bool,
}

fn read_ip(input: &mut Reader<'_>, size: u8) -> Result<IpAddr> {
    match size {
        4 => Ok(Ipv4Addr::from(input.array::<4>()?).into()),
        16 => Ok(Ipv6Addr::from(input.array::<16>()?).into()),
        _ => Err(INVALID.into()),
    }
}

fn hints(payload: &[u8]) -> Result<Vec<Hint>> {
    let mut input = Reader::new(payload);
    let mut hints = Vec::new();
    for _ in 0..input.u16()? {
        let flags = input.u8()?;
        input.sized()?;
        let family = input.u8()?;
        let size = input.u8()?;
        let mut item = Reader::new(input.take(size.into())?);
        // The "forget" bit suppresses this contact attempt. Independently
        // authenticated paths remain valid. Skip unknown address records too.
        if flags & 1 != 0 || !matches!((family, size), (4, 6) | (6, 18)) {
            continue;
        }
        let ip = read_ip(&mut item, size - 2)?;
        let endpoint = SocketAddr::new(ip, item.u16()?);
        if endpoint.port() != 0 && path_scope(ip) != 0 {
            hints.push(Hint {
                endpoint,
                cluster: flags & 2 != 0,
            });
        }
    }
    Ok(hints)
}

pub(super) fn same_cluster(left: IpAddr, right: IpAddr) -> bool {
    match (left.to_canonical(), right.to_canonical()) {
        (IpAddr::V6(left), IpAddr::V6(right)) => left.octets()[..8] == right.octets()[..8],
        (left, right) => left == right,
    }
}

impl Node {
    pub(super) fn rendezvous(&mut self, path: PathKey, packet: &Packet) -> Result<()> {
        if !self.peers[&packet.source()].bond.root {
            return Ok(());
        }
        let mut input = Reader::new(packet.payload());
        input.u8()?;
        let address = input.address()?;
        let port = input.u16()?;
        let size = input.u8()?;
        if port == 0 || !matches!(size, 4 | 16) {
            return Ok(());
        }
        let endpoint = SocketAddr::new(read_ip(&mut input, size)?, port);
        if !self.lookup(address) {
            self.query(address);
            return Ok(());
        }
        if self.path_allowed(address, endpoint) {
            let candidate = PathKey { endpoint, ..path };
            let mut marker = [0; 4];
            let _ = getrandom::fill(&mut marker);
            self.actions
                .push_back(Event::Send(candidate, marker.to_vec()));
            let _ = self.probe(address, candidate, 1, 0, false);
        }
        Ok(())
    }

    pub(super) fn pushed_paths(&mut self, path: PathKey, packet: &Packet) -> Result<()> {
        let address = packet.source();
        let peer = self.peers.get_mut(&address).ok_or(UNKNOWN)?;
        if !peer.push_window.allowed(self.now) {
            return Ok(());
        }
        let priority = peer
            .bond
            .paths
            .get(&path)
            .map_or(3, |state| state.priority.saturating_add(2))
            .max(1);
        let mut counts = [[0u8; 2]; 8];
        // Parse the whole message before acting on any prefix. A malformed
        // final entry must leave all previously listed candidates untouched.
        for Hint { endpoint, cluster } in hints(packet.payload())? {
            if !self.path_allowed(address, endpoint) {
                continue;
            }
            let candidate = PathKey { endpoint, ..path };
            if cluster {
                self.trace_messages(self.trace.peer_redirected(address, candidate));
                let _ = self.probe(address, candidate, priority, 0, true);
                continue;
            }
            if self.peers[&address].bond.paths.iter().any(|(key, state)| {
                key.endpoint == endpoint && elapsed(self.now, state.last_receive) < PATH_EXPIRATION
            }) {
                continue;
            }
            let count = &mut counts[usize::from(path_scope(endpoint.ip()))]
                [usize::from(endpoint.is_ipv6())];
            if *count < MAX_ENDPOINTS {
                *count += 1;
                let _ = self.probe(address, candidate, 1, 0, false);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppression_matches_whole_ipv4_addresses_and_ipv6_networks() {
        for (left, right, same) in [
            ("192.0.2.2", "::ffff:192.0.2.2", true),
            ("192.0.2.2", "192.0.2.3", false),
            ("fd00::1", "fd00::2", true),
            ("fd00:1::1", "fd00:2::1", false),
            ("fd00::1", "192.0.2.2", false),
        ] {
            assert_eq!(
                same_cluster(left.parse().unwrap(), right.parse().unwrap()),
                same
            );
        }
    }

    #[test]
    fn only_a_correlated_confirmation_promotes_a_cluster_redirect() {
        let mut node = Node::new(Options::default()).unwrap();
        let peer = Identity::generate().unwrap();
        let address = peer.address;
        let first = PathKey {
            local_socket: 5,
            endpoint: "198.51.100.4:9993".parse().unwrap(),
        };
        let candidate = PathKey {
            endpoint: "198.51.100.5:9994".parse().unwrap(),
            ..first
        };
        node.learn(
            peer.public(),
            false,
            Version {
                protocol: 13,
                ..Version::default()
            },
        )
        .unwrap();
        node.observe(address, first, verb::OK, 1, 0);
        node.actions.clear();
        // Leaf peers cannot make rendezvous requests on behalf of third parties.
        let invalid = Packet::new(node.address(), address, verb::RENDEZVOUS, &[]).unwrap();
        node.rendezvous(first, &invalid).unwrap();
        assert!(node.actions.is_empty());
        let payload = [0, 1, 2, 0, 0, 4, 6, 198, 51, 100, 5, 0x27, 0x0a];
        let push = Packet::new(node.address(), address, verb::PUSH_DIRECT_PATHS, &payload).unwrap();
        node.pushed_paths(first, &push).unwrap();
        let Some(Event::Send(out, wire)) = node.pop_event() else {
            panic!("expected HELLO")
        };
        assert_eq!(out.endpoint, candidate.endpoint);
        let hello = Packet::parse(wire).unwrap();
        assert_eq!(hello.verb(), verb::HELLO);
        assert_eq!(node.best_path(address), Some(first));
        for id in [hello.id() ^ 1, hello.id()] {
            let mut payload = vec![verb::HELLO];
            payload.extend(id.to_be_bytes());
            payload.extend(0_u64.to_be_bytes());
            Version::append_local(&mut payload);
            let mut response = Packet::new(node.address(), address, verb::OK, &payload).unwrap();
            response
                .seal(&node.peers[&address].keys, Protection::Salsa)
                .unwrap();
            node.process(candidate, response.into_bytes(), node.now + SECOND)
                .unwrap();
            assert_eq!(
                node.best_path(address),
                Some(if id == hello.id() { candidate } else { first })
            );
        }
        let paths = &node.peers[&address].bond.paths;
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[&candidate].priority, 3);
    }

    #[test]
    fn declared_lengths_and_unknown_address_families_are_checked_before_probing() {
        let payload = [
            0, 3, 0, 0, 0, 8, 2, 11, 12, 0, 0, 0, 4, 2, 13, 14, 0, 0, 0, 4, 6, 198, 51, 100, 10, 0,
            80,
        ];
        for size in 0..payload.len() {
            assert!(hints(&payload[..size]).is_err());
        }
        let parsed = hints(&payload).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].endpoint, "198.51.100.10:80".parse().unwrap());
    }
}
