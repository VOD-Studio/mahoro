// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::{Bond, MAX_PEER_PATHS, OPTIMIZE, PathKey, Rate};
use crate::{LinkSelectMethod, Policy};
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(60);
const TRIES: u8 = 3;

#[derive(Debug, Default)]
pub(super) struct Negotiation {
    last: Option<Instant>,
    last_send: Option<Instant>,
    rate: Rate,
    local_utility: i16,
    tries: u8,
}

impl Bond {
    pub fn negotiated(&self) -> Option<PathKey> {
        self.negotiated
    }
    pub fn utility(&self) -> i16 {
        self.negotiation.local_utility
    }
    pub fn negotiation_tries(&self) -> u8 {
        self.negotiation.tries
    }

    /// Exchange a signed utility proposal when traffic is asymmetric.
    /// Wrap the payload in verb 22 and return whether transmission succeeded.
    pub fn negotiate(&mut self, now: Instant, send: impl FnOnce(PathKey, &[u8]) -> bool) {
        let n = &mut self.negotiation;
        if self.root
            || self.policy != Policy::ActiveBackup
            || self.options.link_select_method != LinkSelectMethod::Optimize
            || n.last
                .is_some_and(|at| now.saturating_duration_since(at) < OPTIMIZE)
        {
            return;
        }
        n.last = Some(now);
        let mut incoming = (0, None);
        let mut outgoing = (0, None);
        for (&key, state) in &mut self.paths {
            if state.packets_in > incoming.0 {
                incoming = (state.packets_in, Some(key));
            }
            if state.packets_out > outgoing.0 {
                outgoing = (state.packets_out, Some(key));
            }
            state.packets_in = 0;
            state.packets_out = 0;
        }
        let (Some(rx), Some(tx)) = (incoming.1, outgoing.1) else {
            return;
        };
        if rx == tx {
            return;
        }
        let path = &self.paths[&tx];
        let mut utility = i64::from(path.score) - i64::from(self.paths[&rx].score);
        if path.negotiated {
            utility -= 5000;
        }
        n.local_utility = utility.clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16;
        let since_send = n
            .last_send
            .map_or(Duration::MAX, |at| now.saturating_duration_since(at));
        if since_send > WINDOW {
            n.tries = 0;
        }
        if n.tries < TRIES && n.local_utility >= 0 {
            if send(tx, &n.local_utility.to_be_bytes()) {
                n.tries += 1;
                n.last_send = Some(now);
            }
        } else if n.tries >= TRIES && utility == 0 && since_send > 2 * OPTIMIZE {
            self.negotiated = Some(rx);
        }
    }

    /// Apply an authenticated peer's proposal. On equal utility the higher
    /// node address decides which path to nominate for the next maintenance.
    pub fn handle_negotiation(
        &mut self,
        key: PathKey,
        payload: &[u8],
        now: Instant,
        local: u64,
        remote: u64,
    ) {
        let [a, b] = payload else {
            return;
        };
        if !self
            .negotiation
            .rate
            .accept(now, WINDOW.as_nanos() as i64 / MAX_PEER_PATHS as i64)
            || self.policy != Policy::ActiveBackup
            || self.options.link_select_method != LinkSelectMethod::Optimize
            || self.negotiation.last.is_none()
        {
            return;
        }
        self.maintain(now);
        let Some(state) = self.paths.get_mut(&key).filter(|p| p.eligible) else {
            return;
        };
        let utility = i16::from_be_bytes([*a, *b]);
        if utility > self.negotiation.local_utility
            || (utility == self.negotiation.local_utility && remote > local)
        {
            self.negotiated = Some(key);
            state.negotiated = true;
        }
    }
}
