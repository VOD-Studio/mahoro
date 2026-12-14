// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Physical packet routing and request/reply correlation.

use super::*;

impl Node {
    pub(super) fn request(
        &self,
        packet: &Packet,
        path: Option<PathKey>,
        priority: i32,
        network: u64,
    ) -> Pending {
        Pending {
            verb: packet.verb(),
            peer: packet.destination(),
            sent: self.now,
            path,
            priority,
            network,
            generation: 0,
            replies: Vec::new(),
        }
    }
    fn track(&mut self, id: u64, mut pending: Pending) -> Result<()> {
        if self.pending.contains_key(&id) {
            return Err("duplicate ZeroTier packet ID".into());
        }
        if self.requests.len() == 8192
            && let Some((old, generation)) = self.requests.pop_front()
            && self
                .pending
                .get(&old)
                .is_some_and(|p| p.generation == generation)
        {
            self.pending.remove(&old);
        }
        self.generation = self.generation.wrapping_add(1);
        pending.generation = self.generation;
        self.pending.insert(id, pending);
        self.requests.push_back((id, self.generation));
        Ok(())
    }
    /// Notify the node when a physical output could not be delivered. The
    /// packet ID is the first eight network-order bytes of a datagram or fragment.
    pub fn failed_send(&mut self, path: PathKey, id: u64) {
        self.actions.failed(path, id);
        self.consume_reply(id, path, true);
    }

    pub(super) fn consume_reply(&mut self, id: u64, path: PathKey, failed: bool) {
        let Some(request) = self.pending.get_mut(&id) else {
            return;
        };
        // Transport fan-out on AnyLocalSocket can produce several valid
        // replies for the same request ID, including full HELLO responses.
        if !failed
            && (request.verb == verb::HELLO
                || request.path.is_some_and(|key| key.local_socket == ANY))
        {
            return;
        }
        if !request.replies.is_empty() {
            let Some(index) = request.replies.iter().position(|key| *key == path) else {
                return;
            };
            request.replies.swap_remove(index);
            if !request.replies.is_empty() {
                return;
            }
        }
        if failed && let Some(peer) = self.peers.get_mut(&request.peer) {
            peer.probes.retain(|key, when| {
                *when != request.sent
                    || key.endpoint != path.endpoint
                    || (path.local_socket != ANY && *key != path)
            });
        }
        self.pending.remove(&id);
    }

    pub(super) fn reply(
        &mut self,
        path: PathKey,
        destination: u64,
        kind: u8,
        payload: &[u8],
    ) -> Result<()> {
        self.send_at(
            path,
            Packet::new(destination, self.address(), kind, payload)?,
            None,
        )
    }
    pub(super) fn send_at(
        &mut self,
        path: PathKey,
        packet: Packet,
        pending: Option<Pending>,
    ) -> Result<()> {
        self.send_paths(&[path], packet, pending).map(|_| ())
    }

    fn send_paths(
        &mut self,
        paths: &[PathKey],
        mut packet: Packet,
        pending: Option<Pending>,
    ) -> Result<u64> {
        let (&last, others) = paths.split_last().ok_or(INVALID)?;
        let address = packet.destination();
        let peer = self.peers.get(&address).ok_or(UNKNOWN)?;
        let kind = packet.verb();
        let hello = kind == verb::HELLO;
        let extended = hello && self.options.encrypted_hello;
        let mtu = self.options.physical_mtu;
        packet.set_fragmented(packet.bytes().len() + if extended { 32 } else { 0 } > mtu);
        let protection = if extended {
            Protection::Extended(&peer.identity)
        } else if hello {
            Protection::Authenticated
        } else if peer.version.protocol >= 12 {
            Protection::Aes
        } else {
            Protection::Salsa
        };
        packet.seal(&peer.keys, protection)?;
        let id = packet.id();
        let fragments = fragment::split(packet.into_bytes(), mtu)?;
        if let Some(mut request) = pending {
            if !others.is_empty() {
                request.replies.extend_from_slice(paths);
            }
            self.track(id, request)?;
        }
        // The embedding uses one physical MTU and armor suite per peer.
        // All broadcast copies therefore share the sealed bytes and packet ID.
        for &path in others {
            self.enqueue_wire(address, path, id, kind, fragments.clone());
        }
        self.enqueue_wire(address, last, id, kind, fragments);
        Ok(id)
    }

    fn enqueue_wire(
        &mut self,
        address: u64,
        path: PathKey,
        id: u64,
        kind: u8,
        fragments: Vec<Vec<u8>>,
    ) {
        self.mark_wire(path, false);
        let peer = self.peers.get_mut(&address).expect("sender verified peer");
        peer.bond.record_outgoing(path, id, kind, self.now);
        if let Some(state) = peer.bond.paths.get_mut(&path) {
            state.last_send = Some(self.now);
            state.last_wire_send = Some(self.now);
        }
        for fragment in fragments {
            self.actions.push_back(Event::Send(path, fragment));
        }
    }

    fn dispatch(&mut self, transmit: Outgoing) -> Result<()> {
        let dest = transmit.packet.destination();
        let best = self.best_path(dest);
        let Some(peer) = self.peers.get_mut(&dest) else {
            return Err(UNKNOWN.into());
        };
        let paths = peer.bond.select(
            transmit.packet.verb(),
            transmit.flow,
            transmit.packet.id(),
            self.now,
            best,
        );
        if paths.is_empty() {
            if self.outgoing.len() >= 32 {
                self.outgoing.pop_front();
            }
            self.outgoing.push_back(transmit);
            return Ok(());
        }
        let report = !peer.bond.root
            && matches!(
                transmit.packet.verb(),
                verb::FRAME | verb::EXT_FRAME | verb::MULTICAST_FRAME
            );
        let direct = report && paths.iter().any(|key| peer.bond.paths.contains_key(key));
        let id = self.send_paths(&paths, transmit.packet, transmit.pending)?;
        if report {
            self.actions.route(dest, id, self.now, direct, paths);
        }
        Ok(())
    }
    pub(super) fn send(&mut self, packet: Packet, pending: Option<Pending>) -> Result<()> {
        let flow = packet_flow_id(packet.verb(), packet.payload());
        self.dispatch(Outgoing {
            packet,
            pending,
            flow,
            created: self.now,
        })
    }
    pub(super) fn retry_queues(&mut self, address: Option<u64>) {
        let now = self.now;
        let outgoing = std::mem::take(&mut self.outgoing);
        for tx in outgoing {
            if now.saturating_duration_since(tx.created) > QUEUE_EXPIRATION {
                continue;
            }
            if address.is_some_and(|a| a != tx.packet.destination())
                || !self.peers.contains_key(&tx.packet.destination())
            {
                self.outgoing.push_back(tx);
            } else {
                let _ = self.dispatch(tx);
            }
        }
        let incoming = std::mem::take(&mut self.incoming);
        for item in incoming {
            if now.saturating_duration_since(item.received) > QUEUE_EXPIRATION {
                continue;
            }
            if address.map_or_else(
                || now.saturating_duration_since(item.tried) < WHOIS_RETRY,
                |a| item.packet.source() != a,
            ) {
                self.incoming.push_back(item);
            } else {
                let _ = self.receive(item, false);
            }
        }
        self.retry_traces(address);
    }
    pub fn query(&mut self, address: u64) {
        if self.lookup(address)
            || elapsed(self.now, self.whois.get(&address).copied()) < WHOIS_RETRY
        {
            return;
        }
        let Some((root, path)) = self.best_root() else {
            return;
        };
        let Ok(packet) = Packet::new(root, self.address(), verb::WHOIS, &address_bytes(address))
        else {
            return;
        };
        let pending = self.request(&packet, None, 0, 0);
        if self.send_at(path, packet, Some(pending)).is_ok() {
            self.whois.insert(address, self.now);
        }
    }
    pub(super) fn answer_query(&mut self, path: PathKey, packet: &Packet) -> Result<()> {
        let mut payload = reply_header(packet);
        let mut input = Reader::new(packet.payload());
        while input.remaining() >= 5 {
            let address = input.address()?;
            if address == self.address() {
                self.local.append_binary(&mut payload, false);
            } else if let Some(peer) = self.peers.get(&address) {
                peer.identity.append_binary(&mut payload, false);
            } else {
                self.query(address);
            }
        }
        if payload.len() > 9 {
            self.reply(path, packet.source(), verb::OK, &payload)?;
        }
        Ok(())
    }
    pub(super) fn handle_error(&mut self, packet: &Packet) -> Result<()> {
        let mut input = Reader::new(packet.payload());
        let kind = input.u8()?;
        let _ = input.u64()?;
        let code = input.u8()?;
        let details = input;
        match code {
            4 if self.peers[&packet.source()].bond.root => {
                self.actions.push_back(Event::Collision);
                return Err(COLLISION.into());
            }
            3 | 5 if kind == verb::NETWORK_CONFIG_REQUEST => {
                input.take(8)?;
            }
            6 | 7 | 9 => {
                input.take(8)?;
            }
            8 => {
                input.take(18)?;
            }
            _ => {}
        }
        self.network_error(packet.source(), kind, code, details)
    }
}

#[cfg(test)]
mod tests;
