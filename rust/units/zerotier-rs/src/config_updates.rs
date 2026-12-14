// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Authenticate, bound and combine controller updates before applying policy.

use crate::{Identity, Result, config::MAX_SIZE, controller, packet::INVALID, wire::Reader};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

struct Assembly {
    data: Vec<u8>,
    received: Vec<bool>,
    count: usize,
    updated: Instant,
}

#[derive(Default)]
pub struct Updates {
    inflight: BTreeMap<u64, Assembly>,
    last_id: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Change {
    pub propagate: bool,
    pub complete: Option<u64>,
}

impl Updates {
    /// Only directly received legacy updates may omit a signature. A signed
    /// update may arrive via another member or in overlapping pieces.
    pub fn receive(
        &mut self,
        network_id: u64,
        packet_id: u64,
        source: u64,
        payload: &[u8],
        issuer: Option<&Identity>,
        now: Instant,
    ) -> Result<Change> {
        let mut input = Reader::new(payload);
        let id = input.u64()?;
        let chunk = input.sized()?;
        if id != network_id {
            return Ok(Change::default());
        }
        let mut fast = false;
        let (update, size, index) = if input.remaining() == 0 {
            if source != controller(network_id) {
                return Err(INVALID.into());
            }
            (packet_id, chunk.len(), 0)
        } else {
            fast = input.u8()? & 1 != 0;
            let update = input.u64()?;
            let size = input.u32()? as usize;
            let index = input.u32()? as usize;
            if update == 0
                || !(1..=MAX_SIZE).contains(&size)
                || index > size
                || chunk.len() > size - index
            {
                return Err(INVALID.into());
            }
            let message = &payload[..input.position()];
            if input.u8()? != 1 || input.u16()? != 96 {
                return Err(INVALID.into());
            }
            let signature = input.take(96)?;
            if !issuer.is_some_and(|identity| {
                identity.address == controller(network_id) && identity.verify(message, signature)
            }) {
                return Err(INVALID.into());
            }
            (update, size, index)
        };
        if update == self.last_id {
            return Ok(Change::default());
        }
        if !self.inflight.contains_key(&update) && self.inflight.len() >= 3 {
            let oldest = *self
                .inflight
                .iter()
                .min_by_key(|(_, a)| a.updated)
                .unwrap()
                .0;
            self.inflight.remove(&oldest);
        }
        if self
            .inflight
            .get(&update)
            .is_none_or(|a| a.data.len() != size)
        {
            self.inflight.insert(
                update,
                Assembly {
                    data: vec![0; size],
                    received: vec![false; size],
                    count: 0,
                    updated: now,
                },
            );
        }
        let assembly = self.inflight.get_mut(&update).unwrap();
        assembly.updated = now;
        let range = index..index + chunk.len();
        if chunk
            .iter()
            .zip(range.clone())
            .any(|(&b, pos)| assembly.received[pos] && assembly.data[pos] != b)
        {
            return Err(INVALID.into());
        }
        let new = assembly.received[range.clone()]
            .iter()
            .filter(|&&set| !set)
            .count();
        assembly.data[range.clone()].copy_from_slice(chunk);
        assembly.received[range].fill(true);
        assembly.count += new;
        Ok(Change {
            propagate: fast && new != 0,
            complete: (assembly.count == size).then_some(update),
        })
    }

    pub fn ready(&self) -> impl Iterator<Item = u64> + '_ {
        self.inflight
            .iter()
            .filter_map(|(&id, a)| (a.count == a.data.len()).then_some(id))
    }
    pub fn data(&self, id: u64) -> Option<&[u8]> {
        self.inflight
            .get(&id)
            .filter(|a| a.count == a.data.len())
            .map(|a| a.data.as_slice())
    }
    pub fn finish(&mut self, id: u64, accepted: bool) {
        self.inflight.remove(&id);
        if accepted {
            self.last_id = id;
        }
    }
    pub fn expire(&mut self, now: Instant) {
        self.inflight
            .retain(|_, a| now.saturating_duration_since(a.updated) <= Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_updates_are_direct_only_and_evicted_after_thirty_seconds() {
        let mut updates = Updates::default();
        let now = Instant::now();
        let network = 0x1234_5678_9000_0042u64;
        let issuer = controller(network);
        let mut payload = network.to_be_bytes().to_vec();
        payload.extend_from_slice(b"\0\x02AB");
        assert!(
            updates
                .receive(network, 1, issuer + 1, &payload, None, now)
                .is_err()
        );
        for id in 1..=4 {
            let result = updates
                .receive(
                    network,
                    id,
                    issuer,
                    &payload,
                    None,
                    now + Duration::from_secs(id),
                )
                .unwrap();
            assert_eq!(result.complete, Some(id));
        }
        assert_eq!(updates.ready().collect::<Vec<_>>(), [2, 3, 4]);
        updates.expire(now + Duration::from_secs(34));
        assert_eq!(updates.ready().collect::<Vec<_>>(), [4]);
    }
}
