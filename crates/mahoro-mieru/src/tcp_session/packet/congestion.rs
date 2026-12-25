//! Packet-session CUBIC and the Mieru RTT estimator. The timer includes a
//! delayed ACK allowance and uses the sender's integral backoff factors.

use std::time::Duration;

use tokio::time::Instant;

pub(super) const MAX_WINDOW: usize = 4096;
pub(super) const MIN_WINDOW: usize = 16;
pub(super) const ACK_DELAY: Duration = Duration::from_millis(1);

pub(super) struct Congestion {
    window: usize,
    loss: Option<Reduction>,
    smoothed: Duration,
    deviation: Duration,
}

struct Reduction {
    at: Instant,
    window: usize,
    acks: usize,
}

impl Default for Congestion {
    fn default() -> Self {
        Self {
            window: MIN_WINDOW,
            loss: None,
            smoothed: Duration::ZERO,
            deviation: Duration::ZERO,
        }
    }
}

impl Congestion {
    pub(super) fn window(&self) -> usize {
        self.window
    }

    pub(super) fn acknowledge(&mut self, sent: Instant, now: Instant) {
        let sample = now.saturating_duration_since(sent);
        let micros = |value: Duration| value.as_micros() as f32;
        if !sample.is_zero() {
            if self.smoothed.is_zero() {
                self.smoothed = sample;
                self.deviation = sample / 2;
            } else {
                self.deviation = Duration::from_micros(
                    (micros(self.deviation) * 0.75 + micros(self.smoothed.abs_diff(sample)) * 0.25)
                        as u64,
                );
                self.smoothed = Duration::from_micros(
                    (micros(self.smoothed) * 0.875 + micros(sample) * 0.125) as u64,
                );
            }
        }
        let Some(loss) = self.loss.as_mut() else {
            self.window = (self.window + 1).min(MAX_WINDOW);
            return;
        };
        loss.acks += 1;
        let k = (loss.window as f64 * 0.3 / 0.4).cbrt();
        let elapsed = now.saturating_duration_since(loss.at).as_secs_f64();
        let target = (0.4 * (elapsed - k).powi(3) + loss.window as f64) as usize;
        self.window = target
            .saturating_add(loss.acks / 16)
            .clamp(MIN_WINDOW, MAX_WINDOW);
    }

    pub(super) fn reduce(&mut self, now: Instant, timeout: bool) {
        if timeout {
            self.window = MIN_WINDOW;
            self.loss = None;
        } else {
            self.loss = Some(Reduction {
                at: now,
                window: self.window,
                acks: 0,
            });
            self.window = ((self.window as f64 * 0.7) as usize).max(MIN_WINDOW);
        }
    }

    pub(super) fn rto(&self) -> Duration {
        if self.smoothed.is_zero() {
            Duration::from_secs(2)
        } else {
            self.smoothed + (self.deviation * 4).max(Duration::from_millis(10)) + ACK_DELAY
        }
    }

    pub(super) fn remote_close_grace(&self) -> Duration {
        if self.smoothed.is_zero() {
            Duration::from_millis(500)
        } else {
            (self.rto() * 4).clamp(Duration::from_millis(100), Duration::from_secs(1))
        }
    }

    pub(super) fn retransmit_after(&self, transmissions: u8) -> Duration {
        const MAX_BACKOFF: Duration = Duration::from_secs(5);
        let exponent = i32::from(transmissions.saturating_sub(1));
        let backoff = self.rto().as_secs_f64() * 1.5_f64.powi(exponent);
        if !backoff.is_finite() || backoff >= MAX_BACKOFF.as_secs_f64() {
            MAX_BACKOFF
        } else {
            Duration::from_secs_f64(backoff)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_backoff_and_congestion_match_reference_transitions() {
        let mut state = Congestion::default();
        assert_eq!(state.retransmit_after(1), Duration::from_secs(2));
        assert_eq!(state.retransmit_after(2), Duration::from_secs(3));
        assert_eq!(state.retransmit_after(3), Duration::from_millis(4500));
        assert_eq!(state.retransmit_after(4), Duration::from_secs(5));
        assert_eq!(state.retransmit_after(200), Duration::from_secs(5));
        assert_eq!(state.remote_close_grace(), Duration::from_millis(500));
        let sent = Instant::now();
        let now = sent + Duration::from_millis(20);
        state.acknowledge(sent, now);
        assert_eq!(state.retransmit_after(1), Duration::from_millis(61));
        for _ in 0..63 {
            state.acknowledge(sent, now);
        }
        assert_eq!(state.window(), 80);
        assert_eq!(state.retransmit_after(1), Duration::from_millis(31));
        assert_eq!(state.remote_close_grace(), Duration::from_millis(124));
        state.reduce(now, false);
        assert_eq!(state.window(), 56);
        state.acknowledge(now, now + Duration::from_secs(1));
        assert!(state.window() > 56);
        state.reduce(now, true);
        assert_eq!(state.window(), MIN_WINDOW);
        state.acknowledge(sent, now);
        assert_eq!(state.window(), MIN_WINDOW + 1);
    }
}
