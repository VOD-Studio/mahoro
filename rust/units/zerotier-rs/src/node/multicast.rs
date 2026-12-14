// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Multicast subscription, discovery, replication and Ethernet delivery.

use super::frames::{NOT_READY, UNSUPPORTED, shuffle};
use super::*;
use crate::{
    config::{ACTIVE_BRIDGE, Config, MULTICAST_REPLICATOR, NETWORK_RELAY},
    controller,
    credential::Membership,
    iplink::{
        ENABLE_BROADCAST, ETHERTYPE_ARP, ETHERTYPE_IPV4, Frame, FrameSender, MAX_MTU, Mac,
        MulticastGroup as Group,
    },
};

const MAX_GROUPS: usize = 4096;
const MAX_MEMBERS: usize = 4096;
const EXPIRATION: Duration = Duration::from_secs(600);
const ANNOUNCE_PERIOD: Duration = Duration::from_secs(60);
const MAX_RESULTS: usize = (packet::MAX_SIZE - (packet::MIN_SIZE + 9 + 8 + 6 + 4 + 6)) / 5;

#[derive(Default)]
pub(super) struct Multicast {
    subscriptions: BTreeSet<Group>,
    members: HashMap<Group, HashMap<u64, Instant>>,
    pending: HashMap<Group, Vec<MulticastTx>>,
    gathers: HashMap<Group, Instant>,
    pub(super) announcements: HashMap<u64, Instant>,
}

struct MulticastTx {
    frame: Frame,
    origin: u64,
    sent: BTreeSet<u64>,
    fixed: Option<BTreeSet<u64>>,
    gather: u32,
    created: Instant,
}

fn read_group(input: &mut Reader<'_>) -> Result<Group> {
    Ok(Group {
        mac: Mac::from_bytes(input.take(6)?)?,
        adi: input.u32()?,
    })
}
fn append_group(data: &mut Vec<u8>, group: Group) {
    data.extend_from_slice(&group.mac.bytes());
    data.extend_from_slice(&group.adi.to_be_bytes());
}
fn frame_group(frame: &Frame) -> Group {
    let data = &frame.payload;
    let arp = frame.destination.is_broadcast()
        && frame.ether_type == ETHERTYPE_ARP
        && data.len() >= 28
        && data[2..4] == ETHERTYPE_IPV4.to_be_bytes()
        && data[4..6] == [6, 4]
        && data[7] == 1;
    Group {
        mac: frame.destination,
        adi: if arp {
            u32::from_be_bytes(data[24..28].try_into().unwrap())
        } else {
            0
        },
    }
}

impl Multicast {
    fn insert(&mut self, group: Group, address: u64, now: Instant) {
        if self.members.len() >= MAX_GROUPS && !self.members.contains_key(&group) {
            return;
        }
        let members = self.members.entry(group).or_default();
        if members.len() < MAX_MEMBERS || members.contains_key(&address) {
            members.insert(address, now);
        }
    }
    fn active(&self, group: Group, now: Instant) -> impl Iterator<Item = u64> + '_ {
        self.members
            .get(&group)
            .into_iter()
            .flat_map(|m| m.iter())
            .filter_map(move |(&id, &seen)| {
                (now.saturating_duration_since(seen) < EXPIRATION).then_some(id)
            })
    }
    fn groups(&self, cfg: &Config) -> Vec<Group> {
        let mut groups = Vec::new();
        let mut seen = BTreeSet::new();
        let mut add = |group| {
            if seen.insert(group) {
                groups.push(group)
            }
        };
        if cfg.link.flags & ENABLE_BROADCAST != 0 {
            add(Group {
                mac: Mac::BROADCAST,
                adi: 0,
            });
        }
        for prefix in &cfg.link.assigned {
            match prefix.addr() {
                IpAddr::V4(ip) => add(Group {
                    mac: Mac::BROADCAST,
                    adi: ip.to_bits(),
                }),
                IpAddr::V6(ip) => add(Group {
                    mac: Mac(0x3333_ff00_0000 | (ip.to_bits() as u64 & 0xffffff)),
                    adi: 0,
                }),
            }
        }
        for &group in &self.subscriptions {
            add(group);
        }
        groups
    }
    pub(super) fn remove(&mut self, group: Group, address: u64) {
        if let Some(members) = self.members.get_mut(&group) {
            members.remove(&address);
        }
    }
    pub(super) fn forget(&mut self, id: u64, data: Reader<'_>) {
        let mut input = data;
        if let Ok(group) = read_group(&mut input)
            && group.mac.is_multicast()
        {
            self.remove(group, id);
        }
    }
}

impl FrameSender for Node {
    fn send_frame(&mut self, frame: Frame) -> Result<()> {
        self.transmit(frame)
    }
    fn subscribe_multicast(&mut self, network_id: u64, group: Group) -> Result<()> {
        if !group.mac.is_multicast() {
            return Err(INVALID.into());
        }
        if network_id == 0 || network_id != self.network.id {
            return Err("ZeroTier network not found".into());
        }
        let multicast = &mut self.network.multicast;
        if !multicast.subscriptions.contains(&group) && multicast.subscriptions.len() >= MAX_GROUPS
        {
            return Err("too many ZeroTier multicast subscriptions".into());
        }
        multicast.subscriptions.insert(group);
        multicast.announcements.clear();
        self.announce();
        Ok(())
    }
    fn unsubscribe_multicast(&mut self, network_id: u64, group: Group) -> Result<()> {
        if network_id == 0 || network_id != self.network.id {
            return Err("ZeroTier network not found".into());
        }
        self.network.multicast.subscriptions.remove(&group);
        self.network.multicast.announcements.clear();
        Ok(())
    }
}

impl Node {
    pub(super) fn announce_peer(&mut self, address: u64) {
        let Some(config) = self.network.ready() else {
            return;
        };
        let groups = self.network.multicast.groups(config);
        self.announce_to(address, &groups);
    }
    fn announce_to(&mut self, address: u64, groups: &[Group]) {
        if elapsed(
            self.now,
            self.network.multicast.announcements.get(&address).copied(),
        ) < ANNOUNCE_PERIOD
        {
            return;
        }
        if self.send_credentials(address, false).is_err() {
            return;
        }
        for chunk in groups.chunks((packet::MAX_SIZE - packet::MIN_SIZE) / 18) {
            let mut data = Vec::with_capacity(chunk.len() * 18);
            for &group in chunk {
                data.extend_from_slice(&self.network.id.to_be_bytes());
                append_group(&mut data, group);
            }
            let Ok(mut packet) = Packet::new(address, self.address(), verb::MULTICAST_LIKE, &data)
            else {
                return;
            };
            if packet.compress().is_err() || self.send(packet, None).is_err() {
                return;
            }
        }
        self.network
            .multicast
            .announcements
            .insert(address, self.now);
    }
    pub(super) fn announce(&mut self) {
        let Some(cfg) = self.network.ready() else {
            return;
        };
        let groups = self.network.multicast.groups(cfg);
        let mut addresses = vec![controller(self.network.id)];
        addresses.extend(self.roots().map(|r| r.identity.address));
        addresses.extend(cfg.specialists(NETWORK_RELAY | MULTICAST_REPLICATOR));
        if !groups.is_empty() {
            addresses.extend(
                self.network
                    .credentials
                    .members
                    .keys()
                    .copied()
                    .filter(|&a| self.allows(a)),
            );
        }
        addresses.extend(
            self.network
                .credentials
                .associated
                .iter()
                .filter_map(|(&id, &when)| {
                    (elapsed(self.now, Some(when)) < EXPIRATION).then_some(id)
                }),
        );
        let mut seen = BTreeSet::from([self.address()]);
        for address in addresses {
            if !seen.insert(address) {
                continue;
            }
            if self.peers.contains_key(&address) {
                self.announce_to(address, &groups);
            } else {
                self.query(address);
            }
        }
    }
    pub(super) fn multicast_like(&mut self, source: u64, data: &[u8]) -> Result<()> {
        if !data.len().is_multiple_of(18) {
            return Err(INVALID.into());
        }
        let mut input = Reader::new(data);
        while input.remaining() > 0 {
            let id = input.u64()?;
            let group = read_group(&mut input)?;
            if id != self.network.id || !self.allows(source) {
                continue;
            }
            self.trust(source);
            if !group.mac.is_multicast() {
                continue;
            }
            self.network.multicast.insert(group, source, self.now);
            self.flush_group(group);
        }
        Ok(())
    }

    pub(super) fn multicast(&mut self, frame: Frame) -> Result<()> {
        let cfg = self.network.ready().ok_or(NOT_READY)?;
        let group = frame_group(&frame);
        if (group.mac.is_broadcast() && group.adi == 0 && cfg.link.flags & ENABLE_BROADCAST == 0)
            || cfg.link.multicast_limit == 0
        {
            let reason = if group.mac.is_broadcast()
                && group.adi == 0
                && cfg.link.flags & ENABLE_BROADCAST == 0
            {
                "broadcast disabled"
            } else {
                "multicast disabled"
            };
            self.trace_messages(self.trace.outgoing_frame_drop(&frame, reason));
            return Err(UNSUPPORTED.into());
        }
        if !cfg.is_specialist(self.address(), ACTIVE_BRIDGE | MULTICAST_REPLICATOR) {
            let best = cfg
                .specialists(MULTICAST_REPLICATOR)
                .filter_map(|target| {
                    let peer = self.peers.get(&target)?;
                    let path = self.best_direct(peer, false)?;
                    let state = &peer.bond.paths[&path];
                    let age = if state.latency_measured || !state.latency.is_zero() {
                        state.latency
                    } else {
                        Duration::from_millis(65535)
                    };
                    Some((age, target))
                })
                .min();
            if let Some((_, replicator)) = best
                && self.send_group(replicator, group, &frame, 0, true).is_ok()
            {
                return Ok(());
            }
        }
        self.multicast_sender(0, group, frame)
    }

    fn multicast_sender(&mut self, origin: u64, group: Group, frame: Frame) -> Result<()> {
        let cfg = self.network.ready().ok_or(NOT_READY)?;
        let limit = (cfg.link.multicast_limit as usize).min(MAX_MEMBERS);
        let members: Vec<_> = self
            .network
            .multicast
            .active(group, self.now)
            .filter(|&a| a != self.address())
            .collect();
        let fixed = members.len() >= limit;
        let gather = limit.saturating_sub(members.len()) as u32 + 1;
        let targets = fixed.then(|| {
            let bridges: BTreeSet<_> = cfg
                .specialists(ACTIVE_BRIDGE)
                .filter(|&a| a != origin && a != self.address())
                .collect();
            bridges
                .iter()
                .copied()
                .chain(
                    members
                        .into_iter()
                        .filter(|a| *a != origin && !bridges.contains(a))
                        .take(limit),
                )
                .collect()
        });
        let mut item = MulticastTx {
            frame,
            origin,
            sent: BTreeSet::new(),
            fixed: targets,
            gather,
            created: self.now,
        };
        if !self.deliver_group(group, &mut item) {
            let queued = &mut self.network.multicast.pending;
            if queued.values().map(Vec::len).sum::<usize>() < 256 {
                let entries = queued.entry(group).or_default();
                if entries.len() < 32 {
                    entries.push(item);
                }
            }
        }
        if !fixed {
            self.gather(group, gather)?;
        }
        Ok(())
    }

    fn deliver_group(&mut self, group: Group, item: &mut MulticastTx) -> bool {
        let Some(cfg) = self.network.ready() else {
            return true;
        };
        let limit = (cfg.link.multicast_limit as usize).min(MAX_MEMBERS);
        let targets: Vec<_> = if let Some(fixed) = &item.fixed {
            fixed.iter().copied().collect()
        } else {
            let mut targets: Vec<_> = cfg.specialists(ACTIVE_BRIDGE).collect();
            targets.extend(self.network.multicast.active(group, self.now));
            targets
        };
        for target in targets {
            if item.fixed.is_none() && item.sent.len() >= limit {
                break;
            }
            if target == item.origin || target == self.address() || item.sent.contains(&target) {
                continue;
            }
            if !self.peers.contains_key(&target) {
                self.query(target);
                continue;
            }
            if self
                .send_group(target, group, &item.frame, item.gather, false)
                .is_ok()
            {
                item.sent.insert(target);
            }
        }
        item.fixed
            .as_ref()
            .map_or(item.sent.len() >= limit, |set| set.is_subset(&item.sent))
    }
    fn flush_group(&mut self, group: Group) {
        if let Some(mut items) = self.network.multicast.pending.remove(&group) {
            items.retain_mut(|item| {
                elapsed(self.now, Some(item.created)) < QUEUE_EXPIRATION
                    && !self.deliver_group(group, item)
            });
            if !items.is_empty() {
                self.network.multicast.pending.insert(group, items);
            }
        }
    }
    pub(super) fn flush_multicast(&mut self) {
        let groups: Vec<_> = self.network.multicast.pending.keys().copied().collect();
        for group in groups {
            self.flush_group(group);
        }
    }
    pub(super) fn maintain_multicast(&mut self, contact: bool) {
        if contact && !self.options.low_bandwidth {
            self.announce();
        }
        let groups = &mut self.network.multicast;
        let now = self.now;
        groups.members.retain(|_, members| {
            members.retain(|_, seen| now.saturating_duration_since(*seen) < EXPIRATION);
            !members.is_empty()
        });
        groups.gathers.retain(|group, _| {
            groups.members.contains_key(group) || groups.pending.contains_key(group)
        });
        self.flush_multicast();
    }
    fn send_group(
        &mut self,
        target: u64,
        group: Group,
        frame: &Frame,
        gather: u32,
        replicate: bool,
    ) -> Result<()> {
        if !replicate && !self.replicated(target, frame)? {
            return Ok(());
        }
        self.send_credentials(target, false)?;
        let mut payload = frame.network_id.to_be_bytes().to_vec();
        let mut flags = if gather > 0 { 2 } else { 0 };
        if replicate || frame.source != Mac::for_address(self.address(), frame.network_id) {
            flags |= 4;
        }
        if replicate {
            flags |= 8;
        }
        payload.push(flags);
        if gather > 0 {
            payload.extend_from_slice(&gather.to_be_bytes());
        }
        if flags & 4 != 0 {
            payload.extend_from_slice(&frame.source.bytes());
        }
        append_group(&mut payload, group);
        payload.extend_from_slice(&frame.ether_type.to_be_bytes());
        payload.extend_from_slice(&frame.payload);
        let mut packet = Packet::new(target, self.address(), verb::MULTICAST_FRAME, &payload)?;
        let pending = (gather > 0).then(|| self.request(&packet, None, 0, self.network.id));
        packet.compress()?;
        self.send(packet, pending)
    }

    fn gather(&mut self, group: Group, limit: u32) -> Result<()> {
        let Some(cfg) = self.network.config.clone() else {
            return Err(NOT_READY.into());
        };
        let interval = if self.options.low_bandwidth {
            SECOND * 180
        } else {
            SECOND * 60
        };
        let groups = &mut self.network.multicast;
        if groups.members.get(&group).is_some_and(|m| !m.is_empty())
            && elapsed(self.now, groups.gathers.get(&group).copied()) < interval
        {
            return Ok(());
        }
        groups.gathers.insert(group, self.now);
        let mut targets = vec![cfg.hub().unwrap_or_else(|| controller(self.network.id))];
        let root = self
            .best_root()
            .map(|(id, _)| id)
            .or_else(|| self.roots().next().map(|r| r.identity.address));
        if let Some(root) = root
            && root != targets[0]
        {
            targets.push(root);
        }
        let mut specialists: Vec<_> = cfg
            .specialists(NETWORK_RELAY | MULTICAST_REPLICATOR)
            .collect();
        shuffle(&mut specialists);
        targets.extend(specialists);
        let mut seen = BTreeSet::from([self.address()]);
        for target in targets.into_iter().take(16) {
            if !seen.insert(target) {
                continue;
            }
            let mut payload = self.network.id.to_be_bytes().to_vec();
            payload.push(u8::from(cfg.membership.is_some()));
            append_group(&mut payload, group);
            payload.extend_from_slice(&limit.to_be_bytes());
            if let Some(com) = &cfg.membership {
                payload.extend_from_slice(com.bytes());
            }
            let packet = Packet::new(target, self.address(), verb::MULTICAST_GATHER, &payload)?;
            let pending = Some(self.request(&packet, None, 0, self.network.id));
            if self.peers.contains_key(&target) {
                self.send(packet, pending)?;
            } else {
                if self.outgoing.len() >= 32 {
                    self.outgoing.pop_front();
                }
                self.outgoing.push_back(Outgoing {
                    packet,
                    pending,
                    flow: -1,
                    created: self.now,
                });
                self.query(target);
            }
        }
        Ok(())
    }
    pub(super) fn gather_reply(&mut self, kind: u8, mut input: Reader<'_>) -> Result<()> {
        if input.remaining()
            < if kind == verb::MULTICAST_GATHER {
                24
            } else {
                19
            }
        {
            return Err(INVALID.into());
        }
        if input.u64()? != self.network.id {
            return Ok(());
        }
        let group = read_group(&mut input)?;
        if kind == verb::MULTICAST_FRAME {
            let flags = input.u8()?;
            if flags & 1 != 0 {
                let _ = self.membership(Membership::read(&mut input)?);
            }
            if flags & 2 == 0 {
                return Ok(());
            }
        }
        let _total = input.u32()?;
        let count = usize::from(input.u16()?);
        if count * 5 > input.remaining() {
            return Err(INVALID.into());
        }
        for _ in 0..count {
            let address = input.address()?;
            if address != self.address() {
                self.network.multicast.insert(group, address, self.now);
                if !self.peers.contains_key(&address) {
                    self.query(address);
                }
            }
        }
        self.flush_group(group);
        Ok(())
    }
    pub(super) fn handle_gather(&mut self, path: PathKey, packet: &Packet) -> Result<()> {
        let mut input = Reader::new(packet.payload());
        if input.remaining() < 23 {
            return Err(INVALID.into());
        }
        if input.u64()? != self.network.id {
            return Ok(());
        }
        let flags = input.u8()?;
        let group = read_group(&mut input)?;
        let limit = input.u32()?;
        if flags & 1 != 0
            && let Ok(com) = Membership::read(&mut input)
        {
            let _ = self.membership(com);
        }
        if self.allows(packet.source()) {
            self.trust(packet.source());
            self.answer_gather(path, packet, group, limit)?;
        } else {
            self.trace_messages(
                self.trace
                    .network_access_denied(self.network.id, path, packet),
            );
        }
        Ok(())
    }
    fn answer_gather(
        &mut self,
        path: PathKey,
        packet: &Packet,
        group: Group,
        limit: u32,
    ) -> Result<()> {
        if limit == 0 {
            return Ok(());
        }
        let cfg = self.network.ready().ok_or(NOT_READY)?;
        let multicast = &self.network.multicast;
        let subscribed = multicast.groups(cfg).contains(&group);
        let mut targets = Vec::new();
        let mut total = u32::from(subscribed);
        for member in multicast.active(group, self.now) {
            total += 1;
            if member != self.address() && member != packet.source() {
                targets.push(member);
            }
        }
        shuffle(&mut targets);
        if subscribed {
            targets.insert(0, self.address());
        }
        targets.truncate(MAX_RESULTS.min(limit as usize));
        if targets.is_empty() {
            return Ok(());
        }
        let mut payload = reply_header(packet);
        payload.extend_from_slice(&self.network.id.to_be_bytes());
        append_group(&mut payload, group);
        if packet.verb() == verb::MULTICAST_FRAME {
            payload.push(2);
        }
        payload.extend_from_slice(&total.to_be_bytes());
        payload.extend_from_slice(&(targets.len() as u16).to_be_bytes());
        for target in targets {
            payload.extend_from_slice(&address_bytes(target));
        }
        self.reply(path, packet.source(), verb::OK, &payload)
    }

    pub(super) fn multicast_frame(&mut self, path: PathKey, packet: &Packet) -> Result<bool> {
        let mut input = Reader::new(packet.payload());
        let id = input.u64()?;
        let flags = input.u8()?;
        if id != self.network.id || id == 0 {
            return Ok(true);
        }
        if flags & 1 != 0 {
            let _ = self.membership(Membership::read(&mut input)?);
        }
        let address = packet.source();
        if !self.allows(address) {
            self.need_credentials(path, packet);
            return Ok(false);
        }
        let gather = if flags & 2 != 0 { input.u32()? } else { 0 };
        let expected = Mac::for_address(address, id);
        let source = if flags & 4 != 0 {
            Mac::from_bytes(input.take(6)?)?
        } else {
            expected
        };
        let group = read_group(&mut input)?;
        let ether_type = input.u16()?;
        let cfg = self.network.config.clone().ok_or(NOT_READY)?;
        let frame = Frame {
            network_id: id,
            source,
            destination: group.mac,
            ether_type,
            payload: input.rest().to_vec(),
        };
        if cfg.link.multicast_limit == 0 {
            self.trace_messages(self.trace.incoming_frame_drop(
                &frame,
                path,
                packet,
                "multicast disabled",
            ));
            return Ok(true);
        }
        self.trust(address);
        if input.remaining() == 0 || input.remaining() > MAX_MTU as usize {
            let _ = self.answer_gather(path, packet, group, gather);
            return Ok(true);
        }
        if !group.mac.is_multicast()
            || source.as_u64() == 0
            || source.is_multicast()
            || source == Mac::for_address(self.address(), id)
        {
            let reason = if !group.mac.is_multicast() {
                "destination not multicast"
            } else {
                "invalid source MAC"
            };
            self.trace_messages(self.trace.invalid_packet(path, packet.bytes(), reason));
            return Ok(true);
        }
        if source != expected {
            if !cfg.is_specialist(address, ACTIVE_BRIDGE) {
                self.trace_messages(self.trace.incoming_frame_drop(
                    &frame,
                    path,
                    packet,
                    "bridging not allowed (remote)",
                ));
                return Ok(true);
            }
            self.learn_bridge(&cfg, source, address);
        }

        if flags & 8 != 0 && cfg.is_specialist(self.address(), MULTICAST_REPLICATOR) {
            let _ = self.multicast_sender(address, group, frame.clone());
        }
        let decision = self.frame_decision(&frame, address, true, false);
        if !decision.accepted() {
            self.trace_messages(self.trace.incoming_frame_drop(
                &frame,
                path,
                packet,
                "filter blocked",
            ));
        }
        if decision.accepted() && self.effects(&decision, &frame, true)? {
            self.actions.push_back(Event::Frame(frame));
        }
        let _ = self.answer_gather(path, packet, group, gather);
        Ok(true)
    }
}
