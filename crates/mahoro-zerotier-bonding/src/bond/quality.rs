// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::{Bond, PathKey};

impl Bond {
    pub(super) fn estimate_quality(&mut self, paths: &[PathKey]) {
        let capacity = |key| self.options.configured(key).map_or(1, |link| link.capacity);
        let max_capacity = paths.iter().map(|&key| capacity(key)).max().unwrap_or(0);
        let q = self.options.quality;
        let limits = [
            q.latency_max.as_nanos() as f64,
            q.jitter_max.as_nanos() as f64,
            q.packet_loss_max,
            q.packet_error_max,
        ];
        let weights = [
            q.latency_weight,
            q.jitter_weight,
            q.packet_loss_weight,
            q.packet_error_weight,
        ];
        let mut maxima = [0.0_f64; 4];
        let mut metrics = Vec::with_capacity(paths.len());
        for &key in paths {
            let Some(p) = self.paths.get_mut(&key) else {
                continue;
            };
            p.capacity = if max_capacity == 0 {
                1.0
            } else {
                f64::from(capacity(key)) / f64::from(max_capacity)
            };
            let mut scores = [
                p.bond_latency.as_nanos() as f64,
                p.jitter.as_nanos() as f64,
                p.loss,
                p.packet_error,
            ];
            p.avoid = p.bond_latency > q.latency_max
                || p.jitter > q.jitter_max
                || p.loss > q.packet_loss_max
                || p.packet_error > q.packet_error_max;
            for i in 0..4 {
                let mut value = scores[i];
                if value < 0.0 {
                    value = 0.0;
                }
                if value > limits[i] {
                    value = limits[i];
                }
                scores[i] = (-4.0 * value / limits[i]).exp();
                maxima[i] = maxima[i].max(scores[i]);
            }
            metrics.push((key, scores));
        }
        let mut total = 0.0;
        for (key, scores) in metrics {
            let Some(p) = self.paths.get_mut(&key) else {
                continue;
            };
            let mut score = 0.0;
            for i in 0..4 {
                if maxima[i] > 0.0 {
                    score += weights[i] * (scores[i] / maxima[i]);
                }
            }
            p.quality = score * p.capacity;
            total += p.quality;
        }
        if total > 0.0 {
            for key in paths {
                if let Some(p) = self.paths.get_mut(key) {
                    p.quality /= total;
                }
            }
        }
    }

    pub(super) fn aware_path(&self, flow_id: i32) -> PathKey {
        let mut ordered = self.bonded.clone();
        for i in (1..ordered.len()).rev() {
            let mut bytes = [0; 8];
            if getrandom::fill(&mut bytes).is_err() {
                break;
            }
            let at = (u64::from_be_bytes(bytes) % (i as u64 + 1)) as usize;
            ordered.swap(i, at);
        }
        let mut byte = [0; 1];
        let gate = if getrandom::fill(&mut byte).is_ok() {
            f64::from(byte[0]) / 255.0
        } else {
            f64::from((flow_id as u32).wrapping_mul(2_654_435_761)) / f64::from(u32::MAX)
        };
        let mut best = ordered[0];
        let mut quality = -1.0;
        for key in ordered {
            let Some(state) = self.paths.get(&key) else {
                continue;
            };
            if !state.avoid && gate <= state.capacity {
                return key;
            }
            if state.quality > quality {
                best = key;
                quality = state.quality;
            }
        }
        best
    }
}
