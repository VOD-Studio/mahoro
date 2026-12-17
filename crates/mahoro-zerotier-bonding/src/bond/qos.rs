// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Wire QoS records deliberately use native byte order. All internal times
//! are monotonic and only per-packet holding time crosses the wire.

use super::{Bond, MAX_PEER_PATHS, PathKey, PathState, elapsed_ns};
use crate::{NO_FLOW_ID, Policy};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const RECORD_BYTES: usize = 10;
const MEASUREMENT_BYTES: usize = 1400;
const RECORDS: usize = MEASUREMENT_BYTES / RECORD_BYTES;
const PENDING: usize = RECORDS * 3;
const WINDOW: usize = 64;
const MINIMUM: usize = 4;
const MILLIS: i64 = 1_000_000;

#[derive(Clone, Debug, Default)]
pub(super) struct Timing {
    incoming: BTreeMap<u64, Instant>,
    outgoing: BTreeMap<u64, Instant>,
    samples: Vec<Duration>,
    next: usize,
}

impl PathState {
    pub fn pending_incoming(&self) -> usize {
        self.timing.incoming.len()
    }
    pub fn pending_outgoing(&self) -> usize {
        self.timing.outgoing.len()
    }

    fn expire(&mut self, now: Instant, expiration: i64) {
        self.timing.outgoing.retain(|_, &mut time| {
            if elapsed_ns(now, time) < expiration {
                return true;
            }
            self.loss = self.loss * 0.95 + 0.05;
            false
        });
        self.timing
            .incoming
            .retain(|_, &mut time| elapsed_ns(now, time) < expiration);
    }

    fn sample(&mut self, latency: Duration) {
        let samples = &mut self.timing.samples;
        if samples.len() < WINDOW {
            samples.push(latency);
        } else {
            samples[self.timing.next] = latency;
            self.timing.next = (self.timing.next + 1) % WINDOW;
        }
        if samples.len() < MINIMUM {
            return;
        }
        let mean = samples.iter().map(|d| d.as_nanos() as f64).sum::<f64>() / samples.len() as f64;
        let variance = samples
            .iter()
            .map(|d| {
                let delta = d.as_nanos() as f64 - mean;
                delta * delta
            })
            .sum::<f64>()
            / (samples.len() - 1) as f64;
        self.bond_latency = Duration::from_nanos(mean as u64);
        self.jitter = Duration::from_nanos(variance.sqrt() as u64);
    }
}

impl Bond {
    pub fn qos_interval(&self) -> Duration {
        self.options.failover_interval * 2
    }

    pub fn next_qos(&self, now: Instant) -> Option<Instant> {
        self.paths
            .values()
            .filter(|p| !p.timing.incoming.is_empty())
            .map(|p| {
                p.last_qos_sent
                    .and_then(|sent| sent.checked_add(self.qos_interval()))
                    .unwrap_or(now)
            })
            .min()
    }

    fn monitored_path(&mut self, key: PathKey) -> Option<&mut PathState> {
        if self.root || self.policy == Policy::None || !self.options.allows(key) {
            return None;
        }
        self.paths.get_mut(&key)
    }

    pub fn record_outgoing(&mut self, key: PathKey, packet_id: u64, verb: u8, now: Instant) {
        let Some(path) = self.monitored_path(key) else {
            return;
        };
        if matches!(verb, 6..=8) {
            path.packets_out = path.packets_out.wrapping_add(1);
        }
        if !matches!(verb, 18 | 19) && packet_id & 1 != 0 && path.timing.outgoing.len() < PENDING {
            path.timing.outgoing.insert(packet_id, now);
        }
    }

    pub fn record_incoming(
        &mut self,
        key: PathKey,
        packet_id: u64,
        verb: u8,
        flow_id: i32,
        now: Instant,
    ) {
        let Some(path) = self.monitored_path(key) else {
            return;
        };
        path.packet_error *= 0.984375;
        if matches!(verb, 6..=8) {
            path.packets_in = path.packets_in.wrapping_add(1);
        }
        if !matches!(verb, 18 | 19) && packet_id & 1 != 0 && path.timing.incoming.len() < PENDING {
            path.timing.incoming.insert(packet_id, now);
        }
        if flow_id != NO_FLOW_ID
            && matches!(
                self.policy,
                Policy::BalanceRoundRobin | Policy::BalanceXor | Policy::BalanceAware
            )
            && !self.flows.contains_key(&flow_id)
        {
            self.assign(flow_id, key, now);
        }
    }

    /// Emit one QoS payload per due path. The node wraps it with verb 19.
    /// The sampled IDs are consumed even if the ensuing wire send fails.
    pub fn send_qos(&mut self, now: Instant, mut send: impl FnMut(PathKey, &[u8])) {
        if self.policy == Policy::None || self.root {
            return;
        }
        let interval = self.qos_interval().as_nanos() as i64;
        for (&key, path) in &mut self.paths {
            if !self.options.allows(key) {
                continue;
            }
            path.expire(now, interval.wrapping_mul(3));
            let incoming = &mut path.timing.incoming;
            if incoming.is_empty()
                || path
                    .last_qos_sent
                    .is_some_and(|sent| elapsed_ns(now, sent) < interval)
            {
                continue;
            }
            let mut payload = Vec::with_capacity(incoming.len().min(RECORDS) * RECORD_BYTES);
            for _ in 0..RECORDS {
                let Some((packet_id, received)) = incoming.pop_first() else {
                    break;
                };
                let holding = (elapsed_ns(now, received) / MILLIS).max(0) as u16;
                payload.extend_from_slice(&packet_id.to_ne_bytes());
                payload.extend_from_slice(&holding.to_ne_bytes());
            }
            path.last_qos_sent = Some(now);
            send(key, &payload);
        }
    }

    /// Match authenticated peer measurements to previously transmitted packets.
    pub fn handle_qos(&mut self, key: PathKey, payload: &[u8], now: Instant) {
        if self.policy == Policy::None || self.root {
            return;
        }
        let interval = self.qos_interval().as_nanos() as i64 / MAX_PEER_PATHS as i64;
        if !self.qos_rate.accept(now, interval)
            || !(RECORD_BYTES..=MEASUREMENT_BYTES).contains(&payload.len())
            || !payload.len().is_multiple_of(RECORD_BYTES)
        {
            return;
        }
        let Some(path) = self.monitored_path(key) else {
            return;
        };
        path.last_qos_receive = Some(now);
        for &[a, b, c, d, e, f, g, h, i, j] in payload.as_chunks::<RECORD_BYTES>().0 {
            let packet_id = u64::from_ne_bytes([a, b, c, d, e, f, g, h]);
            let holding = i64::from(u16::from_ne_bytes([i, j]));
            let Some(sent) = path.timing.outgoing.remove(&packet_id) else {
                continue;
            };
            let round_trip = elapsed_ns(now, sent) / MILLIS;
            if round_trip >= holding {
                path.sample(Duration::from_millis(((round_trip - holding) / 2) as u64));
                path.loss *= 0.95;
            }
        }
    }
}
