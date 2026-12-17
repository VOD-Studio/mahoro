// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Authenticated reports of local endpoints and direct path advertisements.

use super::*;
use std::collections::HashSet;

const REPORT_LIFETIME: Duration = Duration::from_secs(600);
const SURFACE_LIMIT: usize = 128;
const ADVERTISEMENT_LIMIT: usize = 1_200;

#[derive(Default)]
pub(super) struct Surfaces {
    // A report belongs to a particular reporter, local socket, remote socket
    // and scope. Reports from other peers do not invalidate this history.
    reports: BTreeMap<(u64, PathKey, u8), (SocketAddr, Instant)>,
}

impl Surfaces {
    pub(super) fn expire(&mut self, now: Instant) {
        self.reports
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < REPORT_LIFETIME);
    }

    fn observe(
        &mut self,
        reporter: u64,
        path: PathKey,
        endpoint: SocketAddr,
        trusted: bool,
        now: Instant,
    ) -> Option<(SocketAddr, u8)> {
        let scope = path_scope(endpoint.ip());
        if scope == 0
            || path_scope(path.endpoint.ip()) != scope
            || endpoint.is_ipv6() != path.endpoint.is_ipv6()
        {
            return None;
        }
        let key = (reporter, path, scope);
        if self.reports.len() >= SURFACE_LIMIT
            && !self.reports.contains_key(&key)
            && let Some((&oldest, _)) = self.reports.iter().min_by_key(|(_, (_, at))| *at)
        {
            self.reports.remove(&oldest);
        }
        let (previous, at) = self.reports.insert(key, (endpoint, now))?;
        if !trusted
            || now.saturating_duration_since(at) >= REPORT_LIFETIME
            || previous.ip().to_canonical() == endpoint.ip().to_canonical()
        {
            return None;
        }
        self.reports.retain(|(_, other, other_scope), _| {
            *other_scope != scope || other.endpoint == path.endpoint
        });
        Some((previous, scope))
    }

    fn endpoints(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.reports.values().map(|(endpoint, _)| *endpoint)
    }
}

impl Node {
    /// Deduplicated external addresses reported in authenticated direct handshakes.
    pub fn surface_addresses(&self) -> Vec<SocketAddr> {
        self.surfaces
            .endpoints()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub(super) fn observe_surface(&mut self, reporter: u64, path: PathKey, endpoint: SocketAddr) {
        let trusted = self.peers.get(&reporter).is_some_and(|p| p.bond.root);
        let Some((previous_endpoint, scope)) = self
            .surfaces
            .observe(reporter, path, endpoint, trusted, self.now)
        else {
            return;
        };
        self.trace_messages(self.trace.surface_reset(
            reporter,
            path.endpoint,
            endpoint,
            scope.into(),
        ));
        let mut probes = Vec::new();
        for (&address, peer) in &mut self.peers {
            for (&key, state) in &mut peer.bond.paths {
                if key.endpoint.is_ipv6() == endpoint.is_ipv6()
                    && path_scope(key.endpoint.ip()) == scope
                {
                    state.last_receive = None;
                    probes.push((address, key));
                }
            }
        }
        let path_count = probes.len();
        for (address, key) in probes {
            let _ = self.probe(address, key, 1, 0, false);
        }
        self.actions.push_back(Event::LocalSurfaceChanged {
            reporter,
            moon: !self
                .planet
                .roots
                .iter()
                .any(|r| r.identity.address == reporter),
            endpoint,
            previous_endpoint,
            path_count,
        });
    }

    pub(super) fn advertise_paths(&mut self, address: u64, path: PathKey, have_path: bool) {
        let Some(peer) = self.peers.get_mut(&address) else {
            return;
        };
        if !peer.bond.root
            && elapsed(
                self.now,
                self.network.credentials.associated.get(&address).copied(),
            ) >= REPORT_LIFETIME
        {
            return;
        }
        let interval = match (have_path, self.options.low_bandwidth) {
            (false, _) => SECOND * 15,
            (true, false) => SECOND * 120,
            (true, true) => SECOND * 120 * 16,
        };
        if elapsed(self.now, peer.last_path_push) < interval {
            return;
        }
        // Even an empty candidate list consumes one advertisement interval.
        peer.last_path_push = Some(self.now);
        let direct = self
            .options
            .direct_paths
            .as_ref()
            .map(|paths| paths())
            .unwrap_or_default();
        let mut seen = HashSet::new();
        let candidates = direct
            .into_iter()
            .chain(self.surfaces.endpoints())
            .filter(|endpoint| {
                endpoint.port() != 0 && path_scope(endpoint.ip()) != 0 && seen.insert(*endpoint)
            })
            .collect::<Vec<_>>();
        let mut remaining = candidates.as_slice();
        while !remaining.is_empty() {
            let (count, payload) = advertisement(remaining);
            remaining = &remaining[count..];
            let Ok(mut packet) =
                Packet::new(address, self.address(), verb::PUSH_DIRECT_PATHS, &payload)
            else {
                return;
            };
            let _ = packet.compress();
            let _ = self.send_at(path, packet, None);
        }
    }
}

fn advertisement(candidates: &[SocketAddr]) -> (usize, Vec<u8>) {
    let mut payload = Vec::with_capacity(ADVERTISEMENT_LIMIT - packet::MIN_SIZE);
    payload.extend([0, 0]);
    let mut count = 0u16;
    for endpoint in candidates {
        let size = if endpoint.is_ipv4() { 6 } else { 18 };
        if packet::MIN_SIZE + payload.len() + 5 + size >= ADVERTISEMENT_LIMIT {
            break;
        }
        payload.extend([0, 0, 0]); // flags and zero-length extension
        match endpoint.ip() {
            IpAddr::V4(ip) => {
                payload.extend([4, 6]);
                payload.extend(ip.octets());
            }
            IpAddr::V6(ip) => {
                payload.extend([6, 18]);
                payload.extend(ip.octets());
            }
        }
        payload.extend(endpoint.port().to_be_bytes());
        count += 1;
    }
    payload[..2].copy_from_slice(&count.to_be_bytes());
    (usize::from(count), payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surface_history_is_bounded_and_expires_even_without_address_changes() {
        let mut reports = Surfaces::default();
        let now = Instant::now();
        let old: SocketAddr = "203.0.113.1:1000".parse().unwrap();
        let path = PathKey {
            local_socket: 1,
            endpoint: "198.51.100.2:9993".parse().unwrap(),
        };
        for i in 1..=129 {
            assert!(
                reports
                    .observe(i, path, old, true, now + SECOND * i as u32)
                    .is_none()
            );
        }
        assert_eq!(reports.reports.len(), SURFACE_LIMIT);
        assert!(!reports.reports.keys().any(|(id, ..)| *id == 1));
        reports.expire(now + REPORT_LIFETIME + SECOND * 128);
        assert_eq!(reports.reports.len(), 1);
        reports.expire(now + REPORT_LIFETIME + SECOND * 129);
        assert!(reports.reports.is_empty());
    }

    #[test]
    fn leaf_reports_are_advisory_and_only_a_trusted_ip_change_resets_matching_scope() {
        let mut reports = Surfaces::default();
        let now = Instant::now();
        let path = PathKey {
            local_socket: 1,
            endpoint: "198.51.100.2:9993".parse().unwrap(),
        };
        let old: SocketAddr = "203.0.113.1:1000".parse().unwrap();
        let new: SocketAddr = "203.0.113.2:1000".parse().unwrap();
        let other = PathKey {
            endpoint: "198.51.100.3:9993".parse().unwrap(),
            ..path
        };
        reports.observe(1, path, old, true, now);
        reports.observe(2, other, old, false, now);
        assert!(reports.observe(2, other, new, false, now).is_none());
        assert_eq!(reports.reports.len(), 2);
        assert_eq!(reports.observe(1, path, new, true, now), Some((old, 7)));
        assert_eq!(reports.reports.len(), 1);
        assert_eq!(reports.endpoints().next(), Some(new));
    }

    #[test]
    fn trust_after_network_association_expires_at_ten_minutes() {
        let mut node = Node::new(Options {
            direct_paths: Some(Arc::new(|| vec!["192.0.2.9:9993".parse().unwrap()])),
            ..Options::default()
        })
        .unwrap();
        let peer = Identity::generate().unwrap();
        let address = peer.address;
        let path = PathKey {
            local_socket: 7,
            endpoint: "198.51.100.1:9993".parse().unwrap(),
        };
        node.learn(peer.public(), false, Version::default())
            .unwrap();
        node.actions.clear();
        node.advertise_paths(address, path, true);
        assert!(node.actions.is_empty());
        node.network
            .credentials
            .associated
            .insert(address, node.now);
        node.advertise_paths(address, path, true);
        assert!(matches!(node.pop_event(),Some(Event::Send(key,_)) if key==path));
        node.now += REPORT_LIFETIME;
        node.advertise_paths(address, path, true);
        assert!(node.actions.is_empty());
    }
}
