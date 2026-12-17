// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ethernet forwarding, bridge learning, asynchronous peer discovery,
//! and retry of authenticated frames pending membership credentials.

use super::*;
use crate::{
    config::{ACTIVE_BRIDGE, Config},
    credential::Membership,
    iplink::{Frame, Mac},
    rules::{Context, Decision},
};

pub const NOT_READY: &str = "ZeroTier network is not ready";
pub const REJECTED: &str = "ZeroTier network rules rejected frame";
pub const UNSUPPORTED: &str = "unsupported ZeroTier Ethernet destination";

struct PendingFrame {
    created: Instant,
    packet: Packet,
    watch: bool,
}
#[derive(Default)]
pub(super) struct Frames {
    outbound: VecDeque<PendingFrame>,
    inbound: VecDeque<Incoming>,
    routes: BTreeMap<Mac, (u64, Instant)>,
}

pub(super) fn shuffle<T>(values: &mut [T]) {
    for end in (1..values.len()).rev() {
        if let Ok(value) = getrandom::u32() {
            values.swap(end, value as usize % (end + 1));
        }
    }
}

impl Node {
    pub(super) fn frame_decision(
        &mut self,
        frame: &Frame,
        address: u64,
        inbound: bool,
        replicated: bool,
    ) -> Decision {
        let cfg = self.network.config.as_ref().unwrap();
        let remote = self.network.credentials.members.get(&address);
        let ctx = Context {
            trace: self.trace.rules_enabled(frame.network_id),
            inbound,
            source: if inbound { address } else { self.address() },
            destination: if inbound { self.address() } else { address },
            local_tags: &cfg.tags,
            remote_tags: remote.map_or(&[], |m| m.tags.as_slice()),
            ownership: if inbound {
                remote.map_or(&[], |m| m.ownership.as_slice())
            } else {
                &cfg.ownership
            },
            capabilities: if inbound {
                remote.map_or(&[], |m| m.capabilities.as_slice())
            } else {
                &cfg.capabilities
            },
            ..Context::default()
        };
        let decision = cfg.filter(frame, ctx);
        if ctx.trace {
            let messages = self.trace.network_filter(frame, ctx, replicated, &decision);
            self.trace_messages(messages);
        }
        decision
    }
    pub(super) fn effects(
        &mut self,
        decision: &Decision,
        frame: &Frame,
        inbound: bool,
    ) -> Result<bool> {
        for tee in &decision.tees {
            let flags = match (inbound, tee.watch) {
                (true, true) => 0x1c,
                (true, false) => 8,
                (false, true) => 0x16,
                (false, false) => 2,
            };
            let _ = self.queue_frame(tee.target, frame, Some(flags), tee.length);
        }
        if decision.redirect != 0 {
            self.queue_frame(
                decision.redirect,
                frame,
                Some(if inbound { 10 } else { 4 }),
                0,
            )?;
            return Ok(false);
        }
        Ok(true)
    }
    pub(super) fn replicated(&mut self, destination: u64, frame: &Frame) -> Result<bool> {
        let decision = self.frame_decision(frame, destination, false, true);
        if !decision.accepted() {
            self.trace_messages(
                self.trace
                    .outgoing_frame_drop(frame, "filter blocked (replication)"),
            );
            return Ok(false);
        }
        if decision.redirect != 0 {
            self.queue_frame(decision.redirect, frame, Some(4), 0)?;
            return Ok(false);
        }
        Ok(true)
    }
    pub(super) fn transmit(&mut self, mut frame: Frame) -> Result<()> {
        let cfg = self.network.ready().ok_or(NOT_READY)?;
        if frame.network_id != self.network.id {
            return Err(NOT_READY.into());
        }
        if frame.payload.is_empty() || frame.payload.len() > cfg.link.mtu as usize {
            return Err(INVALID.into());
        }
        frame.source = Mac::for_address(self.address(), frame.network_id);
        if frame.destination == frame.source {
            self.actions.push_back(Event::Frame(frame));
            return Ok(());
        }
        let native = !frame.destination.is_multicast()
            && frame.destination.bytes()[0] == frame.source.bytes()[0];
        let target = if native {
            frame.destination.address(frame.network_id)
        } else {
            0
        };
        let decision = self.frame_decision(&frame, target, false, false);
        if !decision.accepted() {
            self.trace_messages(self.trace.outgoing_frame_drop(&frame, "filter blocked"));
            return Err(REJECTED.into());
        }
        if !self.effects(&decision, &frame, false)? {
            return Ok(());
        }
        if frame.destination.is_multicast() {
            return self.multicast(frame);
        }
        if native {
            return self.queue_frame(target, &frame, None, 0);
        }
        self.bridge(&frame)
    }
    fn bridge(&mut self, frame: &Frame) -> Result<()> {
        let cfg = self.network.ready().ok_or(NOT_READY)?;
        let mut targets = Vec::new();
        if let Some(&(bridge, when)) = self.network.frames.routes.get(&frame.destination)
            && elapsed(self.now, Some(when)) < SECOND * 600
            && cfg.is_specialist(bridge, ACTIVE_BRIDGE)
            && bridge != self.address()
        {
            targets.push(bridge);
        } else {
            targets.extend(
                cfg.specialists(ACTIVE_BRIDGE)
                    .filter(|&a| a != self.address()),
            );
            shuffle(&mut targets);
            targets.truncate(32);
        }
        if targets.is_empty() {
            return Err(UNSUPPORTED.into());
        }
        let mut errors = Vec::new();
        for target in targets {
            match self.replicated(target, frame) {
                Ok(true) => {
                    if let Err(error) = self.queue_frame(target, frame, Some(0), 0) {
                        errors.push(error)
                    }
                }
                Ok(false) => {}
                Err(error) => errors.push(error),
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("\n"))
        }
    }
    fn queue_frame(
        &mut self,
        target: u64,
        frame: &Frame,
        flags: Option<u8>,
        length: usize,
    ) -> Result<()> {
        let mut payload = Vec::with_capacity(23 + frame.payload.len());
        payload.extend_from_slice(&frame.network_id.to_be_bytes());
        let kind = if let Some(flags) = flags {
            payload.push(flags);
            payload.extend_from_slice(&frame.destination.bytes());
            payload.extend_from_slice(&frame.source.bytes());
            verb::EXT_FRAME
        } else {
            verb::FRAME
        };
        payload.extend_from_slice(&frame.ether_type.to_be_bytes());
        let size = if length == 0 {
            frame.payload.len()
        } else {
            length.min(frame.payload.len())
        };
        payload.extend_from_slice(&frame.payload[..size]);
        let packet = Packet::new(target, self.address(), kind, &payload)?;
        let item = PendingFrame {
            created: self.now,
            packet,
            watch: flags.is_some_and(|v| v & 16 != 0),
        };
        if self.lookup(target) {
            return self.transmit_frame(item);
        }
        let queue = &mut self.network.frames.outbound;
        if queue.len() >= 256 {
            queue.pop_front();
        }
        queue.push_back(item);
        self.query(target);
        Ok(())
    }
    fn transmit_frame(&mut self, item: PendingFrame) -> Result<()> {
        self.send_credentials(item.packet.destination(), false)?;
        let pending = item
            .watch
            .then(|| self.request(&item.packet, None, 0, self.network.id));
        self.send(item.packet, pending)
    }
    pub(super) fn retry_frames(&mut self, force: bool) {
        let now = self.now;
        let mut missing = BTreeSet::new();
        for item in std::mem::take(&mut self.network.frames.outbound) {
            if elapsed(now, Some(item.created)) > QUEUE_EXPIRATION {
                continue;
            }
            let target = item.packet.destination();
            if self.peers.contains_key(&target) {
                let _ = self.transmit_frame(item);
            } else {
                missing.insert(target);
                self.network.frames.outbound.push_back(item);
            }
        }
        for id in missing {
            self.query(id);
        }
        for mut item in std::mem::take(&mut self.network.frames.inbound) {
            if elapsed(now, Some(item.received)) > QUEUE_EXPIRATION {
                continue;
            }
            if force || elapsed(now, Some(item.tried)) >= WHOIS_RETRY {
                item.tried = now;
                if !matches!(self.handle_frame(item.path, &item.packet), Ok(false)) {
                    continue;
                }
            }
            self.network.frames.inbound.push_back(item);
        }
    }
    pub(super) fn maintain_frames(&mut self) {
        if let Some(cfg) = self.network.config.as_ref() {
            self.network.frames.routes.retain(|_, (id, time)| {
                self.now.saturating_duration_since(*time) < SECOND * 600
                    && cfg.is_specialist(*id, ACTIVE_BRIDGE)
            });
        }
        self.retry_frames(false);
    }
    pub fn frame_work(&self) -> bool {
        !self.network.frames.inbound.is_empty() || !self.network.frames.outbound.is_empty()
    }
    pub(super) fn receive_frame(&mut self, path: PathKey, packet: &Packet) -> Result<bool> {
        if self.handle_frame(path, packet)? {
            return Ok(true);
        }
        let pending = &mut self.network.frames.inbound;
        if pending.len() < 32
            && !pending
                .iter()
                .any(|v| v.packet.source() == packet.source() && v.packet.id() == packet.id())
        {
            pending.push_back(Incoming {
                packet: packet.clone(),
                path,
                received: self.now,
                tried: self.now,
            });
        }
        Ok(false)
    }
    pub(super) fn need_credentials(&mut self, path: PathKey, packet: &Packet) {
        self.trace_messages(
            self.trace
                .network_access_denied(self.network.id, path, packet),
        );
        let mut payload = reply_header(packet);
        payload.push(6);
        payload.extend_from_slice(&self.network.id.to_be_bytes());
        let _ = self.reply(path, packet.source(), verb::ERROR, &payload);
    }
    pub(super) fn learn_bridge(&mut self, cfg: &Config, mac: Mac, address: u64) {
        if mac.as_u64() == 0 || mac.is_multicast() || !cfg.is_specialist(address, ACTIVE_BRIDGE) {
            return;
        }
        let routes = &mut self.network.frames.routes;
        if routes.len() >= 65536 && !routes.contains_key(&mac) {
            routes.pop_first();
        }
        routes.insert(mac, (address, self.now));
    }
    fn handle_frame(&mut self, path: PathKey, packet: &Packet) -> Result<bool> {
        if packet.verb() == verb::MULTICAST_FRAME {
            return self.multicast_frame(path, packet);
        }
        let mut input = Reader::new(packet.payload());
        let id = input.u64()?;
        if id == 0 || id != self.network.id {
            return Ok(true);
        }
        let address = packet.source();
        let extended = packet.verb() == verb::EXT_FRAME;
        let flags = if extended { input.u8()? } else { 0 };
        if flags & 1 != 0 {
            let _ = self.membership(Membership::read(&mut input)?);
        }
        if !self.allows(address) {
            self.need_credentials(path, packet);
            return Ok(false);
        }
        let cfg = self.network.config.clone().ok_or(NOT_READY)?;
        let local = Mac::for_address(self.address(), id);
        let expected = Mac::for_address(address, id);
        let (destination, source) = if extended {
            if input.remaining() < 14 {
                return Err(INVALID.into());
            }
            (
                Mac::from_bytes(input.take(6)?)?,
                Mac::from_bytes(input.take(6)?)?,
            )
        } else {
            (local, expected)
        };
        self.trust(address);
        if input.remaining() > 2 {
            let frame = Frame {
                network_id: id,
                source,
                destination,
                ether_type: input.u16()?,
                payload: input.rest().to_vec(),
            };
            if extended && (source.as_u64() == 0 || source.is_multicast() || source == local) {
                return Ok(true);
            }
            let decision = self.frame_decision(&frame, address, true, false);
            if decision.accepted() {
                if extended && !decision.super_accept {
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
                    if destination != local
                        && !destination.is_multicast()
                        && !cfg.is_specialist(self.address(), ACTIVE_BRIDGE)
                    {
                        self.trace_messages(self.trace.incoming_frame_drop(
                            &frame,
                            path,
                            packet,
                            "bridging not allowed (local)",
                        ));
                        return Ok(true);
                    }
                    if destination.is_multicast() && cfg.link.multicast_limit == 0 {
                        self.trace_messages(self.trace.incoming_frame_drop(
                            &frame,
                            path,
                            packet,
                            "multicast disabled",
                        ));
                        return Ok(true);
                    }
                }
                if self.effects(&decision, &frame, true)? {
                    self.actions.push_back(Event::Frame(frame));
                }
            } else {
                self.trace_messages(self.trace.incoming_frame_drop(
                    &frame,
                    path,
                    packet,
                    "filter blocked",
                ));
            }
        }
        if flags & 16 != 0 {
            let mut ack = reply_header(packet);
            ack.extend_from_slice(&id.to_be_bytes());
            let _ = self.reply(path, address, verb::OK, &ack);
        }
        Ok(true)
    }
}
