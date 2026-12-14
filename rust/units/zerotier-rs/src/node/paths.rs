// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Root selection, authenticated peer path lifetimes and keep-alives.

use super::*;

fn latency(path: &PathState) -> u64 {
    if !path.latency_measured && path.latency.is_zero() {
        65535
    } else {
        path.latency.as_millis() as u64
    }
}

impl Node {
    pub(super) fn path_allowed(&self, address: u64, endpoint: SocketAddr) -> bool {
        if self.network.config.as_ref().is_some_and(|cfg| {
            cfg.link
                .assigned
                .iter()
                .any(|prefix| prefix.contains(&endpoint.ip()))
        }) {
            return false;
        }
        if endpoint.port() == 0 || path_scope(endpoint.ip()) == 0 {
            return false;
        }
        if self.peers.get(&address).is_some_and(|p| p.bond.root) {
            return self
                .roots()
                .filter(|root| root.identity.address == address)
                .any(|root| {
                    root.endpoints.is_empty()
                        || root.endpoints.iter().any(|stable| {
                            stable.ip().to_canonical() == endpoint.ip().to_canonical()
                        })
                });
        }
        true
    }
    pub(super) fn best_direct(&self, peer: &Peer, expired: bool) -> Option<PathKey> {
        peer.bond
            .paths
            .iter()
            .filter_map(|(&key, path)| {
                let scope = path_scope(key.endpoint.ip());
                if scope == 0
                    || (!expired && elapsed(self.now, path.last_receive) >= PATH_EXPIRATION)
                {
                    return None;
                }
                let mut quality = latency(path);
                let age = path.wire_age(self.now);
                if age >= PATH_ACTIVE {
                    quality += 65535 + age.as_millis().min(140000) as u64;
                }
                let quality =
                    quality * 1_000_000 * u64::from(8 - scope) / (path.priority.max(1) as u64);
                Some((quality, key))
            })
            .min()
            .map(|(_, key)| key)
    }
    pub(super) fn best_root(&self) -> Option<(u64, PathKey)> {
        let mut best = None;
        let mut quality = u64::from(u32::MAX);
        for root in self.roots() {
            let address = root.identity.address;
            let Some(peer) = self.peers.get(&address) else {
                continue;
            };
            let Some(key) = self.best_direct(peer, false) else {
                continue;
            };
            let age = elapsed(self.now, peer.last_receive);
            let rank = if age < PEER_EXPIRATION {
                latency(&peer.bond.paths[&key])
                    .saturating_mul(age.as_secs() / 61 + 1)
                    .min(u32::MAX.into())
            } else {
                u32::MAX.into()
            };
            if rank <= quality {
                best = Some((address, key));
                quality = rank;
            }
        }
        best
    }
    pub fn best_path(&self, address: u64) -> Option<PathKey> {
        let peer = self.peers.get(&address)?;
        self.best_direct(peer, false)
            .or_else(|| self.best_root().map(|(_, key)| key))
            .or_else(|| self.best_direct(peer, true))
    }

    pub(super) fn probe(
        &mut self,
        address: u64,
        path: PathKey,
        priority: i32,
        network: u64,
        full: bool,
    ) -> Result<bool> {
        let peer = self.peers.get_mut(&address).ok_or(UNKNOWN)?;
        peer.probes
            .retain(|_, sent| self.now.saturating_duration_since(*sent) <= SECOND);
        if peer.probes.contains_key(&path) || peer.probes.len() >= MAX_PATHS {
            return Ok(false);
        }
        let version = peer.version;
        peer.probes.insert(path, self.now);
        let result = if full
            || version.protocol < 5
            || (version.major, version.minor, version.revision) == (1, 1, 0)
        {
            self.hello(address, path, priority, network)
        } else {
            let packet = Packet::new(address, self.address(), verb::ECHO, &[])?;
            let pending = self.request(&packet, Some(path), priority, network);
            self.send_at(path, packet, Some(pending))
        };
        if result.is_err()
            && let Some(peer) = self.peers.get_mut(&address)
        {
            peer.probes.remove(&path);
        }
        result.map(|_| true)
    }

    pub(super) fn observe(
        &mut self,
        address: u64,
        path: PathKey,
        kind: u8,
        packet_id: u64,
        network: u64,
    ) {
        let Some(peer) = self.peers.get_mut(&address) else {
            return;
        };
        if let Some(state) = peer.bond.paths.get_mut(&path) {
            state.last_receive = Some(self.now);
            peer.probes.remove(&path);
            self.advertise_paths(address, path, true);
            return;
        }
        if peer.bond.policy() == Policy::None
            && peer.bond.paths.iter().any(|(other, state)| {
                other.local_socket == path.local_socket
                    && other.endpoint.ip().to_canonical() == path.endpoint.ip().to_canonical()
                    && state.wire_age(self.now) < PATH_ACTIVE
            })
        {
            return;
        }
        if !self.path_allowed(address, path.endpoint) {
            return;
        }
        if kind != verb::OK {
            if let Ok(true) = self.probe(address, path, 1, network, true) {
                self.trace_messages(
                    self.trace
                        .peer_confirming_path(network, address, path, packet_id, kind),
                );
            }
            self.advertise_paths(address, path, false);
            return;
        }
        let peer = self.peers.get_mut(&address).unwrap();
        if peer.bond.paths.len() >= MAX_PATHS {
            let Some((_, oldest)) = peer
                .bond
                .paths
                .iter()
                .map(|(&key, state)| (std::cmp::Reverse(state.wire_age(self.now)), key))
                .filter(|(age, _)| !age.0.is_zero())
                .min()
            else {
                return;
            };
            peer.bond.paths.remove(&oldest);
        }
        let mut state = PathState::new(self.now);
        state.last_probe = Some(self.now);
        state.last_wire_receive = Some(self.now);
        state.priority = 1;
        peer.bond.paths.insert(path, state);
        self.wire_users.entry(path).or_default().insert(address);
        peer.bond.invalidate();
        peer.probes.remove(&path);
        self.advertise_paths(address, path, true);
        self.actions.push_back(Event::PathLearned { address, path });
        self.trace_messages(
            self.trace
                .peer_learned_path(network, address, path, packet_id),
        );
    }

    fn contact_roots(&mut self) {
        let roots: Vec<_> = self
            .roots()
            .map(|r| (r.identity.address, r.endpoints.clone()))
            .collect();
        for (address, endpoints) in roots {
            let Some(peer) = self.peers.get_mut(&address) else {
                continue;
            };
            if !peer.bond.paths.is_empty() && elapsed(self.now, peer.last_hello) <= SECOND * 224 {
                continue;
            }
            peer.last_hello = Some(self.now);
            let priority = peer
                .bond
                .paths
                .values()
                .map(|s| s.priority)
                .max()
                .unwrap_or(1)
                .max(1);
            peer.bond.paths.retain(|_, state| {
                elapsed(self.now, state.last_receive) < PATH_EXPIRATION
                    && (state.priority <= 0 || state.priority >= priority)
            });
            let mut sent = [false; 2];
            for path in peer.bond.paths.keys().copied().collect::<Vec<_>>() {
                if self.hello(address, path, 1, 0).is_ok() {
                    sent[usize::from(path.endpoint.is_ipv6())] = true;
                }
            }
            for endpoint in endpoints {
                let index = usize::from(endpoint.is_ipv6());
                if std::mem::replace(&mut sent[index], true) {
                    continue;
                }
                let _ = self.hello(
                    address,
                    PathKey {
                        local_socket: ANY,
                        endpoint,
                    },
                    1,
                    0,
                );
            }
        }
        for seed in self.seeds.values().copied().collect::<Vec<_>>() {
            if !self.lookup(seed) {
                self.query(seed);
            } else if let Some(path) = self.best_path(seed) {
                let _ = self.hello(seed, path, 1, 0);
            }
        }
    }

    fn maintain_peers(&mut self, contact: bool) -> Duration {
        let now = self.now;
        let mut route_delay = Duration::MAX;
        let mut controls = Vec::new();
        let mut probes = Vec::new();
        let mut expired = Vec::new();
        for (&address, peer) in &mut self.peers {
            if let Some(event) = peer.routes.flush(address, now) {
                self.actions.push_back(event);
            }
            route_delay = route_delay.min(peer.routes.deadline(now));
            peer.echo
                .retain(|_, time| now.saturating_duration_since(*time) < SECOND / 6);
            peer.probes
                .retain(|_, time| now.saturating_duration_since(*time) <= SECOND);
            if peer.bond.root {
                peer.bond
                    .paths
                    .retain(|_, state| elapsed(now, state.last_receive) < PATH_EXPIRATION);
                continue;
            }
            if elapsed(now, peer.last_receive) >= PEER_EXPIRATION {
                expired.push(address);
                continue;
            }
            let priority = peer
                .bond
                .paths
                .values()
                .map(|s| s.priority)
                .max()
                .unwrap_or(1)
                .max(1);
            let run = !self.network.specialist(address)
                && elapsed(now, peer.last_traffic) < PEER_EXPIRATION
                && (!self.options.low_bandwidth || contact);
            let full = run && elapsed(now, peer.last_hello) >= SECOND * 60;
            if full {
                peer.last_hello = Some(now);
            }
            peer.bond.paths.retain(|key, state| {
                if elapsed(now, state.last_receive) >= PATH_EXPIRATION
                    || (state.priority > 0 && state.priority < priority)
                {
                    return false;
                }
                if run
                    && (full
                        || elapsed(now, state.last_wire_send.or(state.last_send)) >= SECOND * 14)
                {
                    state.last_probe = Some(now);
                    probes.push((address, *key, full));
                }
                true
            });
            peer.bond.expire_flows(now);
            if peer.bond.policy() != Policy::None {
                peer.bond.maintain(now);
                peer.bond.negotiate(now, |path, payload| {
                    controls.push((address, path, verb::PATH_NEGOTIATION, payload.to_vec()));
                    true
                });
                peer.bond.send_qos(now, |path, payload| {
                    controls.push((address, path, verb::QOS_MEASUREMENT, payload.to_vec()))
                });
                probes.extend(
                    peer.bond
                        .probes_due(now)
                        .into_iter()
                        .map(|key| (address, key, false)),
                );
            }
        }
        for (address, path, kind, payload) in controls {
            let _ = self.reply(path, address, kind, &payload);
        }
        for (address, path, full) in probes {
            if full {
                let _ = self.hello(address, path, 1, 0);
            } else {
                let _ = self.probe(address, path, 1, 0, false);
            }
        }
        for address in expired {
            self.remove_peer(address);
        }
        route_delay
    }

    pub fn tick(&mut self, now: Instant) -> Duration {
        self.now = now;
        self.wall = timestamp();
        let period = if self.options.low_bandwidth {
            SECOND * 25
        } else {
            SECOND * 5
        };
        let contact = elapsed(now, self.last_contact) >= period;
        if contact {
            self.last_contact = Some(now);
            self.contact_roots();
        }
        self.maintain_network(contact);
        self.fragments.expire(now);
        self.surfaces.expire(now);
        self.pending
            .retain(|_, p| now.saturating_duration_since(p.sent) <= SECOND * 30);
        self.whois
            .retain(|_, sent| now.saturating_duration_since(*sent) <= SECOND * 30);
        self.retry_queues(None);
        let route_delay = self.maintain_peers(contact);
        self.wire_users.retain(|key, users| {
            users.retain(|address| {
                self.peers
                    .get(address)
                    .is_some_and(|p| p.bond.paths.contains_key(key))
            });
            !users.is_empty()
        });
        if elapsed(now, self.last_maintenance) >= CLEANUP_INTERVAL {
            self.last_maintenance = Some(now);
            let _ = self.options.store.clean_peers(SystemTime::now());
        }
        if self.online() && elapsed(now, self.last_online) >= PEER_EXPIRATION {
            self.last_online = None;
            self.actions.push_back(Event::Online(false));
        }
        let next = period
            .saturating_sub(elapsed(now, self.last_contact))
            .min(route_delay);
        if self.incoming.is_empty()
            && self.outgoing.is_empty()
            && !self.frame_work()
            && self.trace.pending_targets().next().is_none()
        {
            next
        } else {
            next.min(WHOIS_RETRY)
        }
    }
}
