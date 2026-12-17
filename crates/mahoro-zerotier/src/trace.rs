// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! ZeroTier remote diagnostics. Encoding is side-effect free. The embedding
//! node owns peer discovery, authenticated transport and callback dispatch.

use crate::{
    Result,
    address::MASK,
    credential::REVOCATION,
    dictionary::Writer,
    iplink::Frame,
    is_reserved,
    packet::{self, Packet, verb},
    rules::{Context, Decision},
};
use mahoro_zerotier_bonding::PathKey;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

pub const NORMAL: u64 = 0;
pub const VERBOSE: u64 = 10;
pub const RULES: u64 = 15;
pub const DEBUG: u64 = 20;
pub const INSANE: u64 = 30;
pub const MAX_SIZE: usize = 10_000;
pub const MAX_PENDING: usize = 64;
const EXPIRATION: Duration = Duration::from_secs(5);

/// Complete, non-empty records only. A trailing unterminated fragment is ignored.
/// Keep raw bytes for rule logs and frame data that are not UTF-8.
pub fn records(payload: &[u8]) -> impl Iterator<Item = &[u8]> {
    payload
        .split_inclusive(|&b| b == 0)
        .filter_map(|bytes| bytes.strip_suffix(&[0]))
        .filter(|bytes| (1..=MAX_SIZE).contains(&bytes.len()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub target: u64,
    pub data: Vec<u8>,
}

impl Message {
    pub fn packet(&self, local: u64) -> Result<Packet> {
        let mut packet = Packet::new(self.target, local, verb::REMOTE_TRACE, &self.data)?;
        packet.compress()?;
        Ok(packet)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Credential {
    pub kind: u8,
    pub id: u32,
    pub timestamp: u64,
    pub issued_to: u64,
    pub info: Option<u64>,
}

#[derive(Clone, Copy, Default)]
struct Target {
    address: u64,
    level: u64,
}

impl Target {
    fn enabled(self, minimum: u64) -> bool {
        !is_reserved(self.address) && self.level >= minimum
    }
}

#[derive(Default)]
pub struct Trace {
    local: u64,
    global: Target,
    networks: BTreeMap<u64, Target>,
    pending: Vec<(Instant, Message)>,
}

impl Trace {
    pub fn new(local: u64, target: u64, level: u64) -> Result<Self> {
        let address = target & MASK;
        if address != 0 && is_reserved(address) {
            return Err("invalid ZeroTier remote trace target".into());
        }
        Ok(Self {
            local: local & MASK,
            global: Target { address, level },
            ..Self::default()
        })
    }

    pub fn set_network(&mut self, id: u64, target: u64, level: u64) {
        if is_reserved(target) {
            self.remove_network(id);
        } else {
            self.networks.insert(
                id,
                Target {
                    address: target & MASK,
                    level,
                },
            );
        }
    }

    pub fn remove_network(&mut self, id: u64) {
        self.networks.remove(&id);
    }

    pub fn rules_enabled(&self, id: u64) -> bool {
        self.global.enabled(RULES) || self.networks.get(&id).is_some_and(|t| t.enabled(RULES))
    }

    /// Only unknown peers need queueing. A true result requests WHOIS.
    pub fn queue(&mut self, message: Message, now: Instant) -> bool {
        if self.pending.len() >= MAX_PENDING
            || message.target == self.local
            || is_reserved(message.target)
            || message.data.len() > MAX_SIZE + 1
        {
            return false;
        }
        self.pending.push((now, message));
        true
    }

    pub fn pending_targets(&self) -> impl Iterator<Item = u64> + '_ {
        self.pending
            .iter()
            .enumerate()
            .filter_map(|(index, (_, m))| {
                (!self.pending[..index]
                    .iter()
                    .any(|(_, prev)| prev.target == m.target))
                .then_some(m.target)
            })
    }

    pub fn expire(&mut self, now: Instant) {
        self.pending
            .retain(|(at, _)| now.saturating_duration_since(*at) <= EXPIRATION);
    }

    /// Release one target's queued messages in original submission order.
    pub fn take(&mut self, target: u64, now: Instant) -> Vec<Message> {
        self.pending
            .extract_if(.., |(_, m)| m.target == target)
            .filter_map(|(at, m)| (now.saturating_duration_since(at) <= EXPIRATION).then_some(m))
            .collect()
    }

    fn emit(
        &self,
        network: Option<u64>,
        level: u64,
        encode: impl FnOnce(&mut Writer) -> Result<()>,
    ) -> Vec<Message> {
        let local = network.and_then(|id| self.networks.get(&id).copied());
        self.encode(std::iter::once(self.global).chain(local), level, encode)
    }

    fn encode(
        &self,
        targets: impl Iterator<Item = Target>,
        level: u64,
        encode: impl FnOnce(&mut Writer) -> Result<()>,
    ) -> Vec<Message> {
        let mut targets = targets
            .filter(|target| target.enabled(level) && target.address != self.local)
            .map(|target| target.address);
        let Some(first) = targets.next() else {
            return Vec::new();
        };
        let mut writer = Writer::default();
        if encode(&mut writer).is_err() {
            return Vec::new();
        }
        let mut data = writer.finish();
        if data.len() > MAX_SIZE {
            return Vec::new();
        }
        data.push(0);
        let mut messages = vec![Message {
            target: first,
            data,
        }];
        for target in targets {
            if !messages.iter().any(|m| m.target == target) {
                messages.push(Message {
                    target,
                    data: messages[0].data.clone(),
                });
            }
        }
        messages
    }

    pub fn network_filter(
        &self,
        frame: &Frame,
        context: Context<'_>,
        no_tee: bool,
        decision: &Decision,
    ) -> Vec<Message> {
        self.emit(Some(frame.network_id), RULES, |d| {
            let accepted = if decision.accepted() && decision.redirect == 0 {
                1 + u64::from(decision.super_accept)
            } else {
                0
            };
            d.write("event", b"2006")?;
            d.uint("networkId", frame.network_id)?;
            d.uint("sourceZtAddr", context.source & MASK)?;
            d.uint("destZtAddr", context.destination & MASK)?;
            macs(d, frame)?;
            d.uint("etherType", u64::from(frame.ether_type))?;
            d.uint("vlanId", 0)?;
            d.write("filterNoTee", if no_tee { b"1" } else { b"0" })?;
            d.write("filterInbound", if context.inbound { b"1" } else { b"0" })?;
            d.uint("filterResult", accepted)?;
            d.write("filterBaseRuleLog", &decision.log)?;
            d.uint("frameLength", frame.payload.len() as u64)?;
            if let Some(capability) = decision.capability {
                d.write("filterCapRuleLog", &decision.capability_log)?;
                d.uint("filterMatchingCapId", u64::from(capability))?;
            }
            if !frame.payload.is_empty() {
                d.write("frameData", &frame.payload[..frame.payload.len().min(256)])?;
            }
            Ok(())
        })
    }

    pub fn outgoing_frame_drop(&self, frame: &Frame, reason: &str) -> Vec<Message> {
        self.emit(Some(frame.network_id), VERBOSE, |d| {
            d.write("event", b"2000")?;
            d.uint("networkId", frame.network_id)?;
            macs(d, frame)?;
            d.uint("etherType", u64::from(frame.ether_type))?;
            d.uint("vlanId", 0)?;
            d.uint("frameLength", frame.payload.len() as u64)?;
            if !reason.is_empty() {
                d.write("reason", reason.as_bytes())?;
            }
            Ok(())
        })
    }

    pub fn incoming_frame_drop(
        &self,
        frame: &Frame,
        path: PathKey,
        packet: &Packet,
        reason: &str,
    ) -> Vec<Message> {
        self.emit(Some(frame.network_id), VERBOSE, |d| {
            d.write("event", b"2002")?;
            packet_path(d, path, packet)?;
            d.uint("networkId", frame.network_id)?;
            macs(d, frame)?;
            if !reason.is_empty() {
                d.write("reason", reason.as_bytes())?;
            }
            Ok(())
        })
    }

    pub fn network_access_denied(&self, id: u64, path: PathKey, packet: &Packet) -> Vec<Message> {
        self.emit(Some(id), VERBOSE, |d| {
            d.write("event", b"2001")?;
            packet_path(d, path, packet)?;
            d.uint("networkId", id)
        })
    }

    pub fn invalid_packet(&self, path: PathKey, bytes: &[u8], reason: &str) -> Vec<Message> {
        if !(packet::MIN_SIZE..=packet::MAX_SIZE).contains(&bytes.len()) {
            return Vec::new();
        }
        self.emit(None, DEBUG, |d| {
            let packet = Packet::parse(bytes.to_vec())?;
            d.write("event", b"1005")?;
            packet_path(d, path, &packet)?;
            d.uint("packetHops", u64::from(packet.hops()))?;
            d.write("reason", reason.as_bytes())
        })
    }

    pub fn authentication_failure(
        &self,
        path: PathKey,
        packet: &Packet,
        reason: &str,
    ) -> Vec<Message> {
        self.emit(None, DEBUG, |d| {
            d.write("event", b"1004")?;
            d.uint("packetId", packet.id())?;
            d.uint("packetHops", u64::from(packet.hops()))?;
            peer_path(d, path, packet.source())?;
            d.write("reason", reason.as_bytes())
        })
    }

    /// Rejected HELLO uses the invalid packet event, without hops or verb.
    pub fn dropped_hello(&self, path: PathKey, packet: &Packet, reason: &str) -> Vec<Message> {
        self.emit(None, DEBUG, |d| {
            d.write("event", b"1005")?;
            d.uint("packetId", packet.id())?;
            peer_path(d, path, packet.source())?;
            d.write("reason", reason.as_bytes())
        })
    }

    pub fn network_config_request(&self, id: u64, controller: u64) -> Vec<Message> {
        self.emit(None, DEBUG, |d| {
            d.write("event", b"2005")?;
            d.uint("networkId", id)?;
            d.uint("networkControllerId", controller & MASK)
        })
    }

    pub fn peer_learned_path(
        &self,
        id: u64,
        peer: u64,
        path: PathKey,
        packet_id: u64,
    ) -> Vec<Message> {
        self.emit((id != 0).then_some(id), NORMAL, |d| {
            d.write("event", b"1002")?;
            d.uint("packetId", packet_id)?;
            peer_path(d, path, peer)?;
            if id != 0 {
                d.uint("networkId", id)?;
            }
            Ok(())
        })
    }

    #[inline]
    pub fn peer_confirming_path(
        &self,
        id: u64,
        peer: u64,
        path: PathKey,
        packet_id: u64,
        verb: u8,
    ) -> Vec<Message> {
        self.emit((id != 0).then_some(id), NORMAL, |d| {
            d.write("event", b"1001")?;
            d.uint("packetId", packet_id)?;
            d.uint("packetVerb", u64::from(verb))?;
            peer_path(d, path, peer)?;
            if id != 0 {
                d.uint("networkId", id)?;
            }
            Ok(())
        })
    }

    pub fn peer_redirected(&self, peer: u64, path: PathKey) -> Vec<Message> {
        self.emit(None, NORMAL, |d| {
            d.write("event", b"1003")?;
            peer_path(d, path, peer)
        })
    }

    pub fn credential_rejected(
        &self,
        id: u64,
        credential: Credential,
        reason: &str,
    ) -> Vec<Message> {
        self.emit(Some(id), NORMAL, |d| {
            d.write("event", b"2003")?;
            d.uint("networkId", id)?;
            d.uint("credType", u64::from(credential.kind))?;
            d.uint("credId", u64::from(credential.id))?;
            d.uint("credTs", credential.timestamp)?;
            d.uint("credIssuedTo", credential.issued_to & MASK)?;
            d.write("reason", reason.as_bytes())?;
            if let Some(info) = credential.info {
                d.uint("credInfo", info)?;
            }
            Ok(())
        })
    }

    pub fn revocation_rejected(
        &self,
        id: u64,
        credential_id: u32,
        target: u64,
        reason: &str,
    ) -> Vec<Message> {
        self.emit(Some(id), NORMAL, |d| {
            d.write("event", b"2003")?;
            d.uint("networkId", id)?;
            d.uint("credType", u64::from(REVOCATION))?;
            d.uint("credId", u64::from(credential_id))?;
            d.uint("credRevocationTarget", target & MASK)?;
            d.write("reason", reason.as_bytes())
        })
    }

    pub fn surface_reset(
        &self,
        reporter: u64,
        remote: SocketAddr,
        local: SocketAddr,
        scope: i32,
    ) -> Vec<Message> {
        self.encode(
            std::iter::once(self.global).chain(self.networks.values().copied()),
            NORMAL,
            |d| {
                d.write("event", b"1000")?;
                d.uint("remoteZtAddr", reporter & MASK)?;
                d.write("remotePhyAddr", remote.to_string().as_bytes())?;
                d.write("localPhyAddr", local.to_string().as_bytes())?;
                d.uint("phyAddrIpScope", scope as u64)
            },
        )
    }
}

fn peer_path(d: &mut Writer, path: PathKey, peer: u64) -> Result<()> {
    d.uint("remoteZtAddr", peer & MASK)?;
    d.write("remotePhyAddr", path.endpoint.to_string().as_bytes())?;
    d.uint("localSocket", path.local_socket as u64)
}

fn packet_path(d: &mut Writer, path: PathKey, packet: &Packet) -> Result<()> {
    d.uint("packetId", packet.id())?;
    d.uint("packetVerb", u64::from(packet.verb()))?;
    peer_path(d, path, packet.source())
}

fn macs(d: &mut Writer, frame: &Frame) -> Result<()> {
    d.uint("sourceMac", frame.source.as_u64())?;
    d.uint("destMac", frame.destination.as_u64())
}
