// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Neighbor resolution, bounded packet queues and delayed reachability checks.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::Mac;

const RETRY: Duration = Duration::from_secs(1);
const EXPIRES: Duration = Duration::from_secs(10);
const REACHABLE: Duration = Duration::from_secs(10 * 60);
const DELAY: Duration = Duration::from_secs(5);
const MAX_PROBES: u8 = 3;
const MAX_NEIGHBORS: usize = 4096;
const MAX_DESTINATIONS: usize = 256;
const MAX_PACKETS: usize = 32 * 1024;
const MAX_BYTES: usize = 4 * 1024 * 1024;

struct Entry {
    mac: Mac,
    deadline: Instant,
    // None is reachable. Zero is the delay before the first unicast probe.
    probes: Option<u8>,
}

impl Entry {
    fn advance(&mut self, now: Instant) -> Option<bool> {
        if now < self.deadline {
            return Some(false);
        }
        match self.probes {
            None => {
                self.probes = Some(0);
                self.deadline = now + DELAY;
                Some(false)
            }
            Some(n) if n < MAX_PROBES => {
                self.probes = Some(n + 1);
                self.deadline = now + RETRY;
                Some(true)
            }
            Some(_) => None,
        }
    }
}

pub(super) struct Pending {
    pub packets: Vec<Vec<u8>>,
    pub ether_type: u16,
    source: IpAddr,
    bytes: usize,
    created: Instant,
    last_request: Option<Instant>,
}

impl Pending {
    fn request_due(&mut self, now: Instant) -> bool {
        if self
            .last_request
            .is_some_and(|last| now.saturating_duration_since(last) < RETRY)
        {
            return false;
        }
        self.last_request = Some(now);
        true
    }
}

pub(super) struct Probe {
    pub preferred: Option<IpAddr>,
    pub target: IpAddr,
    pub unicast: Option<Mac>,
}

#[derive(Default)]
pub(super) struct Neighbors {
    cache: HashMap<IpAddr, Entry>,
    pending: HashMap<IpAddr, Pending>,
    packets: usize,
    bytes: usize,
    next_expiration: Option<Instant>,
}

impl Neighbors {
    fn expire(&mut self, now: Instant) {
        if self.next_expiration.is_none_or(|deadline| now < deadline) {
            return;
        }
        self.next_expiration = None;
        self.pending.retain(|_, pending| {
            let deadline = pending.created + EXPIRES;
            if deadline <= now {
                self.packets -= pending.packets.len();
                self.bytes -= pending.bytes;
                false
            } else {
                self.next_expiration = Some(
                    self.next_expiration
                        .map_or(deadline, |old| old.min(deadline)),
                );
                true
            }
        });
    }

    pub fn lookup(&mut self, target: IpAddr, now: Instant) -> Option<(Mac, bool)> {
        self.expire(now);
        let entry = self.cache.get_mut(&target)?;
        if let Some(probe) = entry.advance(now) {
            return Some((entry.mac, probe));
        }
        self.cache.remove(&target);
        None
    }

    pub fn queue(
        &mut self,
        source: IpAddr,
        target: IpAddr,
        ether_type: u16,
        packet: &[u8],
        now: Instant,
    ) -> Result<bool, String> {
        let existing = self.pending.get(&target);
        if existing.is_none() && self.pending.len() >= MAX_DESTINATIONS {
            return Err("too many unresolved ZeroTier neighbor destinations".into());
        }
        if existing.is_some_and(|item| {
            item.packets.len() >= MAX_PACKETS / 2 || packet.len() > MAX_BYTES / 4 - item.bytes
        }) {
            return Err("ZeroTier unresolved neighbor destination queue is full".into());
        }
        if self.packets >= MAX_PACKETS || packet.len() > MAX_BYTES - self.bytes {
            return Err("ZeroTier unresolved neighbor queue is full".into());
        }
        let pending = self.pending.entry(target).or_insert_with(|| Pending {
            packets: Vec::new(),
            ether_type,
            source,
            bytes: 0,
            created: now,
            last_request: None,
        });
        pending.packets.push(packet.to_vec());
        pending.bytes += packet.len();
        self.bytes += packet.len();
        self.packets += 1;
        self.next_expiration.get_or_insert(now + EXPIRES);
        Ok(pending.request_due(now))
    }

    pub fn learn(
        &mut self,
        address: IpAddr,
        mac: Mac,
        replace: bool,
        now: Instant,
    ) -> Option<Pending> {
        let ip = address.to_canonical();
        if ip.is_unspecified() || ip.is_multicast() || mac.as_u64() == 0 || mac.is_multicast() {
            return None;
        }
        self.expire(now);
        if let Some(previous) = self.cache.get(&address) {
            if previous.mac != mac && !replace {
                return None;
            }
        } else if self.cache.len() >= MAX_NEIGHBORS
            && let Some((&oldest, _)) = self.cache.iter().min_by_key(|(_, entry)| entry.deadline)
        {
            self.cache.remove(&oldest);
        }
        self.cache.insert(
            address,
            Entry {
                mac,
                deadline: now + REACHABLE,
                probes: None,
            },
        );
        let pending = self.pending.remove(&address)?;
        self.packets -= pending.packets.len();
        self.bytes -= pending.bytes;
        Some(pending)
    }

    pub fn due(&mut self, now: Instant) -> Vec<Probe> {
        self.expire(now);
        let mut requests = Vec::new();
        for (&target, pending) in &mut self.pending {
            if pending.request_due(now) {
                requests.push(Probe {
                    target,
                    preferred: Some(pending.source),
                    unicast: None,
                });
            }
        }
        self.cache.retain(|&target, entry| {
            // A stale entry starts its delay only on the first data packet.
            if entry.probes.is_none() {
                return true;
            }
            let Some(due) = entry.advance(now) else {
                return false;
            };
            if due {
                requests.push(Probe {
                    target,
                    preferred: None,
                    unicast: Some(entry.mac),
                });
            }
            true
        });
        requests
    }
}

#[cfg(test)]
mod tests;
