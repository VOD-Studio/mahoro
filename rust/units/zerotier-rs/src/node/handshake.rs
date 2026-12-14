// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! HELLO identity proof, path authentication, and signed topology updates.

use super::*;

fn check_bucket(ip: IpAddr) -> u16 {
    let hash = match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let prefix = v4.to_bits() >> 8;
            prefix ^ (prefix >> 14)
        }
        IpAddr::V6(v6) => v6.octets()[..6]
            .iter()
            .fold(0u32, |h, &b| (h << 1) + u32::from(b)),
    };
    (hash & 0x3fff) as u16
}

impl Node {
    fn allow_validation(&mut self, ip: IpAddr) -> bool {
        let bucket = check_bucket(ip);
        let limit = Duration::from_secs(match std::env::consts::ARCH {
            "x86_64" => 2,
            "x86" => 5,
            _ => 10,
        });
        if elapsed(self.now, self.checks.get(&bucket).copied()) < limit {
            return false;
        }
        self.checks.insert(bucket, self.now);
        true
    }

    pub(super) fn hello(
        &mut self,
        address: u64,
        path: PathKey,
        priority: i32,
        network: u64,
    ) -> Result<()> {
        let peer = self.peers.get(&address).ok_or(UNKNOWN)?;
        let mut payload = Vec::with_capacity(128);
        Version::append_local(&mut payload);
        payload.extend_from_slice(&self.wall.to_be_bytes());
        self.local.append_binary(&mut payload, false);
        append_socket(&mut payload, Some(path.endpoint));
        payload.extend_from_slice(&self.planet.id.to_be_bytes());
        payload.extend_from_slice(&self.planet.timestamp.to_be_bytes());
        let offset = payload.len();
        let ids: BTreeSet<_> = self
            .moons
            .keys()
            .chain(self.seeds.keys())
            .copied()
            .collect();
        payload.extend_from_slice(&(ids.len() as u16).to_be_bytes());
        for id in ids {
            payload.push(MOON);
            payload.extend_from_slice(&id.to_be_bytes());
            payload
                .extend_from_slice(&self.moons.get(&id).map_or(0, |m| m.timestamp).to_be_bytes());
        }
        let mut packet = Packet::new(address, self.address(), verb::HELLO, &payload)?;
        packet.crypt_field(
            &peer.keys,
            packet::MIN_SIZE + offset,
            payload.len() - offset,
        )?;
        let selected = if self.options.low_bandwidth {
            path
        } else {
            PathKey {
                local_socket: ANY,
                ..path
            }
        };
        let pending = self.request(&packet, Some(selected), priority, network);
        self.send_at(selected, packet, Some(pending))?;
        if path != selected
            && let Some(state) = self
                .peers
                .get_mut(&address)
                .and_then(|p| p.bond.paths.get_mut(&path))
        {
            state.last_send = Some(self.now);
            state.last_wire_send = Some(self.now);
        }
        Ok(())
    }

    pub(super) fn handle_hello(
        &mut self,
        path: PathKey,
        packet: &mut Packet,
        authenticated: bool,
    ) -> IncomingResult {
        // Version, timestamp and complete public identity precede optional fields.
        if packet.payload().len() < 5 + 8 + 71 {
            return Err(INVALID.into());
        }
        let mut input = Reader::new(packet.payload());
        let version = Version::read(&mut input)?;
        if version.protocol < 4 {
            return Err(self.reject_hello(
                path,
                packet,
                "protocol version too old",
                INVALID.into(),
            ));
        }
        let sent = input.u64()?;
        let identity = input.identity()?;
        let address = identity.address;
        let position = input.position();
        if address != packet.source() {
            return Err(self.reject_hello(
                path,
                packet,
                "identity/address mismatch",
                "invalid ZeroTier identity".into(),
            ));
        }
        let existing = self.lookup(address);
        let mut fresh = None;
        if !authenticated {
            if existing && self.peers[&address].identity.public_key() == identity.public_key() {
                if let Err(error) = packet.open(&self.peers[&address].keys, &self.local) {
                    return Err(self.reject_auth(path, packet, "invalid MAC", error));
                }
            } else {
                if !self.allow_validation(path.endpoint.ip()) {
                    if !existing {
                        self.trace_messages(self.trace.dropped_hello(
                            path,
                            packet,
                            "rate limit exceeded",
                        ));
                    }
                    return Ok(());
                }
                let agreement = self
                    .local
                    .agree(&identity)
                    .map_err(|error| self.reject_auth(path, packet, "invalid identity", error))?;
                let keys = Keys::new(agreement);
                if let Err(error) = packet.open(&keys, &self.local) {
                    return Err(self.reject_auth(path, packet, "invalid MAC", error));
                }
                if existing {
                    let rejection =
                        self.reject_hello(path, packet, "address collision", COLLISION.into());
                    let mut payload = reply_header(packet);
                    payload.push(4);
                    let mut error = Packet::new(address, self.address(), verb::ERROR, &payload)?;
                    error.seal(&keys, Protection::Salsa)?;
                    self.actions
                        .push_back(Event::Send(path, error.into_bytes()));
                    return Err(rejection);
                }
                identity
                    .validate()
                    .map_err(|error| self.reject_hello(path, packet, "invalid identity", error))?;
                fresh = Some(keys);
            }
        } else if !existing {
            return Err(self.reject_hello(
                path,
                packet,
                "illegal alreadyAuthenticated state",
                INVALID.into(),
            ));
        }
        let mut input = Reader::new(&packet.payload()[position..]);
        let surface = if input.remaining() > 0 {
            input.socket()?
        } else {
            None
        };
        let mut worlds = Vec::new();
        if input.remaining() >= 16 {
            let planet = input.u64()?;
            let timestamp = input.u64()?;
            if planet == self.planet.id && timestamp < self.planet.timestamp {
                worlds.extend_from_slice(&self.planet.serialize(false)?);
            }
        }
        if input.remaining() > 0 {
            let offset = position + input.position();
            let keys = fresh.as_ref().unwrap_or_else(|| &self.peers[&address].keys);
            packet.crypt_field(keys, packet::MIN_SIZE + offset, input.remaining())?;
            let mut input = Reader::new(&packet.payload()[offset..]);
            let mut remote = BTreeMap::new();
            for _ in 0..input.u16()? {
                let kind = input.u8()?;
                let id = input.u64()?;
                let timestamp = input.u64()?;
                if kind == MOON {
                    remote.insert(id, timestamp);
                }
            }
            for (id, timestamp) in remote {
                if let Some(world) = self.moons.get(&id)
                    && world.timestamp > timestamp
                {
                    worlds.extend_from_slice(&world.serialize(false)?);
                }
            }
        }
        let mut payload = reply_header(packet);
        payload.extend_from_slice(&sent.to_be_bytes());
        Version::append_local(&mut payload);
        append_socket(&mut payload, Some(path.endpoint));
        payload.extend_from_slice(
            &u16::try_from(worlds.len())
                .map_err(|_| INVALID)?
                .to_be_bytes(),
        );
        payload.extend_from_slice(&worlds);
        if !existing {
            self.learn(identity, false, Version::default())?;
        }
        if packet.hops() == 0
            && let Some(endpoint) = surface
        {
            self.observe_surface(address, path, endpoint);
        }
        // First reply uses the default cipher. Subsequent traffic may use AES.
        let _ = self.reply(path, address, verb::OK, &payload);
        self.peers.get_mut(&address).ok_or(UNKNOWN)?.version = version;
        if !authenticated {
            self.peers
                .get_mut(&address)
                .ok_or(UNKNOWN)?
                .bond
                .record_incoming(
                    path,
                    packet.id(),
                    verb::HELLO,
                    packet_flow_id(verb::HELLO, packet.payload()),
                    self.now,
                );
            self.received(address, verb::HELLO);
            if packet.hops() == 0 {
                self.observe(address, path, verb::HELLO, 0, 0);
            }
        }
        if !existing {
            self.retry_queues(Some(address));
            self.retry_updates();
        }
        Ok(())
    }

    pub(super) fn handle_ok(&mut self, path: PathKey, packet: &Packet) -> Result<bool> {
        let address = packet.source();
        let mut input = Reader::new(packet.payload());
        let kind = input.u8()?;
        let id = input.u64()?;
        let Some(pending) = self.pending.get(&id).copied() else {
            return Ok(false);
        };
        if pending.verb != kind || (pending.peer != 0 && pending.peer != address) {
            return Ok(false);
        }
        let mut sent = None;
        match kind {
            verb::HELLO => {
                sent = Some(input.u64()?);
                let version = Version::read(&mut input)?;
                if version.protocol < 4 {
                    return Err(INVALID.into());
                }
                let surface = if input.remaining() > 0 {
                    input.socket()?
                } else {
                    None
                };
                if input.remaining() >= 2 {
                    let mut worlds = Reader::new(input.sized()?);
                    if self.peers[&address].bond.root
                        || self.seeds.values().any(|&seed| seed == address)
                    {
                        while worlds.remaining() > 0 {
                            let (world, size) = World::parse(worlds.rest())?;
                            worlds.take(size)?;
                            let _ = self.add_world(world);
                        }
                    }
                }
                self.peers.get_mut(&address).ok_or(UNKNOWN)?.version = version;
                if packet.hops() == 0
                    && let Some(endpoint) = surface
                {
                    self.observe_surface(address, path, endpoint);
                }
            }
            verb::WHOIS if self.peers[&address].bond.root => {
                while input.remaining() > 0 {
                    let id = input.identity()?;
                    id.validate()?;
                    let learned = id.address;
                    let root = self.roots().any(|r| r.identity.address == learned);
                    self.learn(id, root, Version::default())?;
                    self.retry_queues(Some(learned));
                }
                self.after_whois();
            }
            verb::NETWORK_CONFIG_REQUEST => self.config_chunk(path, packet, input.rest(), false)?,
            verb::MULTICAST_GATHER | verb::MULTICAST_FRAME => self.gather_reply(kind, input)?,
            verb::EXT_FRAME if input.u64()? != pending.network => return Err(INVALID.into()),
            _ => {}
        }
        if !matches!(kind, verb::HELLO | verb::NETWORK_CONFIG_REQUEST)
            && !pending.path.is_some_and(|p| p.local_socket == ANY)
        {
            self.pending.remove(&id);
        }
        if packet.hops() == 0 {
            self.observe(address, path, verb::OK, packet.id(), pending.network);
            let peer = self.peers.get_mut(&address).ok_or(UNKNOWN)?;
            if let Some(state) = peer.bond.paths.get_mut(&path) {
                let raised = pending.priority > state.priority;
                state.priority = state.priority.max(pending.priority);
                if let Some(millis) = sent
                    .and_then(|time| self.wall.checked_sub(time))
                    .filter(|&ms| ms <= (i64::MAX as u64) / 1_000_000)
                {
                    let previous = state.latency.as_millis() as u64;
                    let value = if (!state.latency_measured && previous == 0) || previous >= 0xffff
                    {
                        millis
                    } else {
                        (millis + previous) / 2
                    };
                    state.latency = Duration::from_millis(value);
                    state.latency_measured = true;
                }
                if raised && pending.priority > 1 {
                    peer.bond.paths.retain(|key, p| {
                        *key == path
                            || (p.priority >= pending.priority
                                && !hints::same_cluster(path.endpoint.ip(), key.endpoint.ip()))
                    });
                    peer.bond.invalidate();
                }
            }
        }
        Ok(true)
    }
}
