// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Exchange authenticated network membership and delegated capabilities.

use super::*;
use crate::{
    config::{ACTIVE_BRIDGE, Config, MULTICAST_REPLICATOR, NETWORK_RELAY},
    controller,
    credential::*,
};

#[derive(Default)]
pub(super) struct Member {
    membership: Option<Membership>,
    pub(super) tags: Vec<Credential>,
    pub(super) capabilities: Vec<Credential>,
    pub(super) ownership: Vec<Credential>,
    revoked: HashMap<(u8, u32), u64>,
}

impl Member {
    fn revoked(&self, kind: u8, id: u32, timestamp: u64) -> bool {
        [id, 0].into_iter().any(|key| {
            self.revoked
                .get(&(kind, key))
                .is_some_and(|&threshold| timestamp <= threshold)
        })
    }
    fn claims(&mut self, kind: u8) -> &mut Vec<Credential> {
        match kind {
            TAG => &mut self.tags,
            CAPABILITY => &mut self.capabilities,
            OWNERSHIP => &mut self.ownership,
            _ => unreachable!(),
        }
    }
    fn revoke(&mut self, kind: u8, id: u32, threshold: u64) -> bool {
        let current = self.revoked.entry((kind, id)).or_default();
        if *current >= threshold {
            return false;
        }
        *current = threshold;
        // Revoking any signed claim advances the baseline membership threshold.
        let membership = self.revoked.entry((MEMBERSHIP, 0)).or_default();
        *membership = (*membership).max(threshold);
        if kind == MEMBERSHIP {
            self.membership.take_if(|com| com.timestamp() <= threshold);
        } else {
            self.claims(kind)
                .retain(|c| (id != 0 && c.id != id) || c.timestamp > threshold);
        }
        true
    }
    fn insert(&mut self, value: Credential) -> bool {
        let kind = value.kind();
        if self.revoked(kind, value.id, value.timestamp) {
            return false;
        }
        let claims = self.claims(kind);
        if let Some(current) = claims.iter_mut().find(|c| c.id == value.id) {
            if current.timestamp > value.timestamp {
                return false;
            }
            *current = value;
        } else if claims.len() >= if kind == OWNERSHIP { 4 } else { 128 } {
            return false;
        } else {
            claims.push(value);
        }
        true
    }
    fn clean(&mut self, cfg: &Config) {
        let thresholds = &self.revoked;
        for claims in [&mut self.tags, &mut self.capabilities, &mut self.ownership] {
            claims.retain(|c| {
                cfg.current(c)
                    && ![c.id, 0].into_iter().any(|id| {
                        thresholds
                            .get(&(c.kind(), id))
                            .is_some_and(|&threshold| c.timestamp <= threshold)
                    })
            });
        }
    }
    fn has_claims(&self) -> bool {
        self.membership.is_some()
            || !self.tags.is_empty()
            || !self.capabilities.is_empty()
            || !self.ownership.is_empty()
    }
}

struct Deferred {
    source: u64,
    signer: u64,
    data: Vec<u8>,
    received: Instant,
}

#[derive(Default)]
pub(super) struct Credentials {
    pub(super) members: HashMap<u64, Member>,
    pub(super) associated: HashMap<u64, Instant>,
    pub(super) sent: HashMap<u64, Instant>,
    received: HashMap<u64, Instant>,
    requested: HashMap<u64, Instant>,
    deferred: VecDeque<Deferred>,
}

impl Credentials {
    pub(super) fn remove_peer(&mut self, address: u64) {
        self.sent.remove(&address);
        self.received.remove(&address);
        self.requested.remove(&address);
    }
}

impl Node {
    pub(super) fn recipients(&self) -> BTreeSet<u64> {
        let creds = &self.network.credentials;
        let mut targets: BTreeSet<_> = creds.associated.keys().copied().collect();
        targets.extend(
            creds
                .members
                .iter()
                .filter_map(|(&id, claims)| claims.has_claims().then_some(id)),
        );
        if let Some(cfg) = self.network.config.as_ref() {
            targets.extend(cfg.specialists(ACTIVE_BRIDGE | NETWORK_RELAY | MULTICAST_REPLICATOR));
        }
        targets
    }
    pub(super) fn propagate(&mut self, sender: u64, verb: u8, data: &[u8]) {
        for address in self.recipients() {
            if [sender, self.address(), controller(self.network.id)].contains(&address) {
                continue;
            }
            if verb == verb::NETWORK_CONFIG {
                self.lookup(address);
            }
            if self.peers.contains_key(&address)
                && let Ok(packet) = Packet::new(address, self.address(), verb, data)
            {
                let _ = self.send(packet, None);
            }
        }
    }
    pub fn allows(&self, address: u64) -> bool {
        let Some(cfg) = self.network.ready() else {
            return false;
        };
        if cfg.is_public() {
            return true;
        }
        let Some(peer) = self.peer(address) else {
            return false;
        };
        let Some(member) = self.network.credentials.members.get(&address) else {
            return false;
        };
        let (Some(local), Some(remote)) = (&cfg.membership, &member.membership) else {
            return false;
        };
        !member.revoked(MEMBERSHIP, 0, remote.timestamp()) && local.agrees_with(remote, peer)
    }
    pub(super) fn trust(&mut self, address: u64) {
        let last = self
            .network
            .credentials
            .associated
            .insert(address, self.now);
        if elapsed(self.now, last) >= SECOND * 600 {
            self.network.multicast.announcements.remove(&address);
            self.announce_peer(address);
        }
    }

    pub(super) fn membership(&mut self, value: Membership) -> std::result::Result<bool, u64> {
        let issuer = controller(self.network.id);
        let Some(id) = self.peer(issuer) else {
            return Err(issuer);
        };
        let target = value.issued_to();
        if value.network_id() != self.network.id || target == 0 || !value.verify(id) {
            return Ok(false);
        }
        let member = self.network.credentials.members.entry(target).or_default();
        if member.revoked(MEMBERSHIP, 0, value.timestamp())
            || member
                .membership
                .as_ref()
                .is_some_and(|old| old.timestamp() > value.timestamp())
        {
            return Ok(false);
        }
        member.membership = Some(value);
        Ok(true)
    }
    fn claim(&mut self, source: u64, value: Credential) -> std::result::Result<bool, u64> {
        if !value.verify(|id| self.peer(id))? {
            return Ok(false);
        }
        let member = self
            .network
            .credentials
            .members
            .entry(value.issued_to())
            .or_default();
        if let Claim::Revocation {
            credential_type,
            credential_id,
            threshold,
            flags,
        } = value.claim
        {
            if member.revoke(credential_type, credential_id, threshold) && flags & 1 != 0 {
                let mut data = vec![0, 0, 0, 0, 0, 0, 1];
                data.extend_from_slice(value.bytes());
                data.extend_from_slice(&[0; 2]);
                self.propagate(source, verb::NETWORK_CREDENTIALS, &data);
            }
            return Ok(true);
        }
        Ok(member.insert(value))
    }
    pub(super) fn handle_credentials(&mut self, source: u64, data: &[u8]) -> Result<bool> {
        let last = self.network.credentials.received.get(&source).copied();
        if elapsed(self.now, last) < SECOND {
            return Ok(false);
        }
        self.network.credentials.received.insert(source, self.now);
        self.parse_credentials(source, data, self.now)
    }
    fn parse_credentials(&mut self, source: u64, data: &[u8], received: Instant) -> Result<bool> {
        let mut input = Reader::new(data);
        let mut trusted = false;
        let mut missing = BTreeSet::new();
        while input.remaining() > 0 && input.rest()[0] != 0 {
            let value = Membership::read(&mut input)?;
            if value.network_id() == self.network.id {
                let record = crate::trace::Credential {
                    kind: MEMBERSHIP,
                    id: 0,
                    timestamp: value.timestamp(),
                    issued_to: value.issued_to(),
                    info: None,
                };
                match self.membership(value) {
                    Ok(true) => trusted = true,
                    Ok(false) => self.trace_messages(self.trace.credential_rejected(
                        self.network.id,
                        record,
                        INVALID,
                    )),
                    Err(id) => {
                        missing.insert(id);
                    }
                }
            }
        }
        let mut complete = true;
        if input.remaining() > 0 {
            input.u8()?;
            if input.remaining() > 0 {
                for (kind, limit) in [
                    (CAPABILITY, 128),
                    (TAG, 128),
                    (REVOCATION, 64),
                    (OWNERSHIP, 4),
                ] {
                    if input.remaining() == 0 {
                        complete = false;
                        break;
                    }
                    let count = input.u16()?;
                    if count > limit {
                        return Err(INVALID.into());
                    }
                    for _ in 0..count {
                        let value = Credential::read(&mut input, kind)?;
                        if value.network_id != self.network.id {
                            continue;
                        }
                        let record = crate::trace::Credential {
                            kind,
                            id: value.id,
                            timestamp: value.timestamp,
                            issued_to: value.issued_to(),
                            info: match value.claim {
                                Claim::Tag(v) => Some(u64::from(v)),
                                _ => None,
                            },
                        };
                        match self.claim(source, value) {
                            Ok(true) => trusted = true,
                            Ok(false) if kind == REVOCATION => {
                                self.trace_messages(self.trace.revocation_rejected(
                                    self.network.id,
                                    record.id,
                                    record.issued_to,
                                    INVALID,
                                ))
                            }
                            Ok(false) => self.trace_messages(self.trace.credential_rejected(
                                self.network.id,
                                record,
                                INVALID,
                            )),
                            Err(id) => {
                                missing.insert(id);
                            }
                        }
                    }
                }
                if input.remaining() > 0 {
                    return Err(INVALID.into());
                }
            }
        }
        if !missing.is_empty() {
            for signer in missing {
                let queue = &mut self.network.credentials.deferred;
                if queue.len() < 32
                    && !queue
                        .iter()
                        .any(|d| d.source == source && d.signer == signer && d.data == data)
                {
                    queue.push_back(Deferred {
                        source,
                        signer,
                        received,
                        data: data.to_vec(),
                    });
                }
                self.query(signer);
            }
            return Ok(false);
        }
        if complete && trusted {
            self.trust(source);
        }
        Ok(complete)
    }
    pub(super) fn retry_credentials(&mut self) {
        for item in std::mem::take(&mut self.network.credentials.deferred) {
            if self.now.saturating_duration_since(item.received) > QUEUE_EXPIRATION {
                continue;
            }
            if self.peers.contains_key(&item.signer) {
                let _ = self.parse_credentials(item.source, &item.data, item.received);
            } else {
                self.query(item.signer);
                self.network.credentials.deferred.push_back(item);
            }
        }
    }
    pub(super) fn clean_credentials(&mut self) {
        let creds = &mut self.network.credentials;
        let now = self.now;
        creds
            .associated
            .retain(|_, since| now.saturating_duration_since(*since) < SECOND * 600);
        if let Some(config) = &self.network.config {
            creds.members.retain(|_, member| {
                member.clean(config);
                member.has_claims() || !member.revoked.is_empty()
            });
        }
        self.retry_credentials();
    }
    pub(super) fn send_credentials(&mut self, destination: u64, requested: bool) -> Result<()> {
        let Some(cfg) = self.network.config.clone() else {
            return Err("ZeroTier network is not ready".into());
        };
        let creds = &mut self.network.credentials;
        if requested {
            if elapsed(self.now, creds.requested.get(&destination).copied()) < SECOND {
                return Ok(());
            }
            creds.requested.insert(destination, self.now);
            creds.sent.remove(&destination);
        }
        if elapsed(self.now, creds.sent.get(&destination).copied()) < SECOND * 60 {
            return Ok(());
        }
        if cfg.is_public()
            && cfg.ownership.is_empty()
            && cfg.tags.is_empty()
            && cfg.capabilities.is_empty()
        {
            return Ok(());
        }
        if !cfg.is_public() && cfg.membership.is_none() {
            return Err("ZeroTier network is not ready".into());
        }
        for payload in encode_credentials(&cfg)? {
            let mut packet = Packet::new(
                destination,
                self.address(),
                verb::NETWORK_CREDENTIALS,
                &payload,
            )?;
            packet.compress()?;
            self.send(packet, None)?;
        }
        self.network.credentials.sent.insert(destination, self.now);
        Ok(())
    }
}

fn encode_credentials(cfg: &Config) -> Result<Vec<Vec<u8>>> {
    const SIZE: usize = packet::MAX_SIZE - packet::MIN_SIZE;
    let mut membership = cfg.membership.as_ref();
    let mut remaining = [
        cfg.capabilities.as_slice(),
        cfg.tags.as_slice(),
        &[],
        cfg.ownership.as_slice(),
    ];
    let mut packets = Vec::new();
    while membership.is_some() || remaining.iter().any(|entries| !entries.is_empty()) {
        let mut payload = membership
            .take()
            .map_or_else(Vec::new, |com| com.bytes().to_vec());
        payload.push(0);
        for (i, entries) in remaining.iter_mut().enumerate() {
            let position = payload.len();
            payload.extend_from_slice(&[0; 2]);
            let available = SIZE - (3 - i) * 2;
            let count = entries
                .iter()
                .take_while(|claim| {
                    if payload.len() + claim.bytes().len() > available {
                        return false;
                    }
                    payload.extend_from_slice(claim.bytes());
                    true
                })
                .count();
            if count == 0 && !entries.is_empty() {
                return Err(INVALID.into());
            }
            payload[position..position + 2].copy_from_slice(&(count as u16).to_be_bytes());
            *entries = &entries[count..];
        }
        packets.push(payload);
    }
    Ok(packets)
}
