// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::{Bond, OPTIMIZE, PathKey};
use crate::LinkSelectMethod;
use std::{cmp::Reverse, time::Instant};

impl Bond {
    pub(super) fn maintain_active(&mut self, paths: &mut [PathKey], now: Instant) {
        self.failover.clear();
        if paths.is_empty() {
            self.active = None;
            return;
        }
        let previous = self.active;
        let options = &self.options;
        let explicit = options
            .links
            .iter()
            .any(|link| !link.failover_to.is_empty());
        let method = options.link_select_method;
        for &key in paths.iter() {
            let Some(state) = self.paths.get_mut(&key) else {
                continue;
            };
            let mut score = (state.quality * 255.0).round() as i32;
            if options.preferred(key) {
                score += 500;
            }
            if options.primary(key) && (method != LinkSelectMethod::Optimize || explicit) {
                score += 1000;
            }
            state.score = score;
        }
        // Each pass propagates a source's rank one step along the user's
        // failover chain. A target with a stronger rank retains it.
        if explicit {
            for _ in 0..options.links.len() {
                for &source in paths.iter() {
                    let Some(link) = options
                        .configured(source)
                        .filter(|l| !l.failover_to.is_empty())
                    else {
                        continue;
                    };
                    let inherited = self.paths[&source].score - 10;
                    for &target in paths.iter() {
                        if options
                            .configured(target)
                            .is_some_and(|l| l.name == link.failover_to)
                            && let Some(state) = self.paths.get_mut(&target)
                        {
                            state.score = state
                                .score
                                .max(inherited - i32::from(!options.preferred(target)));
                        }
                    }
                }
            }
        }
        let initial = paths
            .iter()
            .copied()
            .find(|&key| options.primary(key) && options.preferred(key))
            .or_else(|| paths.iter().copied().find(|&key| options.primary(key)))
            .unwrap_or(paths[0]);
        paths.sort_by_key(|key| Reverse(self.paths[key].score));
        let best = paths[0];
        let mut active = match previous {
            Some(key) if paths.contains(&key) => key,
            Some(_) => best,
            None => initial,
        };
        if let Some(key) = self.negotiated
            && paths.contains(&key)
        {
            active = key;
            if let Some(state) = self.paths.get_mut(&key) {
                state.negotiated = true;
            }
            self.negotiated = None;
        }
        if active != best {
            let returning = !options.primary(active) && options.primary(best);
            let improvement = self.paths[&best].score - self.paths[&active].score;
            let switch = match method {
                LinkSelectMethod::Always => returning,
                LinkSelectMethod::Better => returning && improvement > 0,
                LinkSelectMethod::Optimize => {
                    let threshold = if explicit {
                        0
                    } else {
                        (self.paths[&active].quality * 255.0 * 0.10).ceil() as i32
                    };
                    self.last_active_change
                        .is_none_or(|at| now.saturating_duration_since(at) >= OPTIMIZE)
                        && improvement > threshold
                }
                LinkSelectMethod::Failure | LinkSelectMethod::Unknown(_) => false,
            };
            if switch {
                active = best;
            }
        }
        self.active = Some(active);
        if self.active != previous {
            self.last_active_change = Some(now);
            for key in paths.iter() {
                if let Some(state) = self.paths.get_mut(key) {
                    state.packets_in = 0;
                    state.packets_out = 0;
                }
            }
        }
        self.failover
            .extend(paths.iter().copied().filter(|&key| key != active));
    }
}
