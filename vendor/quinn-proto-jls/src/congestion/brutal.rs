use std::{any::Any, num::NonZeroU64, sync::Arc};

use super::{Controller, ControllerFactory, ControllerMetrics, Pacing};
use crate::{Duration, Instant, connection::RttEstimator};

const INITIAL_WINDOW: u64 = 10_240;
const SAMPLE_SLOTS: usize = 5;
const MIN_SAMPLES: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
const MIN_PACING_DELAY: Duration = Duration::from_millis(1);
const NANOS_PER_SECOND: u128 = 1_000_000_000;

/// Builds fixed-bandwidth QUIC Brutal congestion controllers.
#[derive(Debug, Clone)]
pub struct BrutalConfig {
    target: NonZeroU64,
}

impl BrutalConfig {
    /// Use `target` bytes per second before compensating for packet loss.
    pub fn new(target: NonZeroU64) -> Self {
        Self { target }
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Brutal {
            target: self.target,
            epoch: now,
            samples: [Sample::default(); SAMPLE_SLOTS],
            ack_rate: 1.0,
            smoothed_rtt: None,
            mtu: current_mtu,
            last_sent: None,
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Sample {
    second: u64,
    acked: u64,
    lost: u64,
}

/// QUIC Brutal's fixed-bandwidth controller and token bucket.
#[derive(Debug, Clone)]
pub struct Brutal {
    target: NonZeroU64,
    epoch: Instant,
    samples: [Sample; SAMPLE_SLOTS],
    ack_rate: f64,
    smoothed_rtt: Option<Duration>,
    mtu: u16,
    // Timestamp and remaining tokens after the most recent packet.
    last_sent: Option<(Instant, u64)>,
}

impl Brutal {
    fn bytes_per_second(&self) -> u64 {
        (self.target.get() as f64 / self.ack_rate) as u64
    }

    fn budget(&self, now: Instant) -> u64 {
        let rate = u128::from(self.bytes_per_second());
        let burst = rate * (4 * MIN_PACING_DELAY).as_nanos() / NANOS_PER_SECOND;
        let capacity = burst.max(10 * u128::from(self.mtu));
        let Some((sent_at, after_send)) = self.last_sent else {
            return capacity as u64;
        };
        let elapsed = now.saturating_duration_since(sent_at).as_nanos();
        let refill = rate.saturating_mul(elapsed) / NANOS_PER_SECOND;
        capacity.min(u128::from(after_send) + refill) as u64
    }
}

impl Controller for Brutal {
    fn on_path_takeover(&mut self, rtt: &RttEstimator) {
        self.smoothed_rtt = rtt.smoothed();
    }

    fn on_packet_feedback(&mut self, now: Instant, acked: u64, lost: u64, rtt: &RttEstimator) {
        self.smoothed_rtt = rtt.smoothed();
        let second = now.saturating_duration_since(self.epoch).as_secs();
        let slot = &mut self.samples[(second % SAMPLE_SLOTS as u64) as usize];
        if slot.second != second {
            *slot = Sample {
                second,
                ..Sample::default()
            };
        }
        slot.acked += acked;
        slot.lost += lost;

        let cutoff = second.saturating_sub(SAMPLE_SLOTS as u64);
        let (acked, lost) = self
            .samples
            .iter()
            .filter(|slot| slot.second >= cutoff)
            .fold((0, 0), |(acked, lost), slot| {
                (acked + slot.acked, lost + slot.lost)
            });
        let total = acked + lost;
        self.ack_rate = if total < MIN_SAMPLES {
            1.0
        } else {
            (acked as f64 / total as f64).max(MIN_ACK_RATE)
        };
    }

    fn can_send(&self, in_flight: u64, pending: u64, _datagram_size: u64) -> bool {
        in_flight + pending <= self.window()
    }

    fn pacing(&self, now: Instant, pending: u64, datagram_size: u64) -> Pacing {
        let needed = pending + datagram_size.max(u64::from(self.mtu));
        if self.budget(now) >= needed {
            return Pacing::Ready;
        }

        let (sent_at, after_send) = self.last_sent.expect("initial burst fits a datagram");
        let missing = needed.saturating_sub(after_send);
        let nanos =
            (u128::from(missing) * NANOS_PER_SECOND).div_ceil(u128::from(self.bytes_per_second()));
        let wait = MIN_PACING_DELAY.max(Duration::from_nanos(nanos as u64));
        Pacing::WaitUntil(sent_at + wait)
    }

    fn on_paced_transmit(&mut self, now: Instant, bytes: u64) {
        self.last_sent = Some((now, self.budget(now).saturating_sub(bytes)));
    }

    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: bool, _: u64) {}

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
    }

    fn window(&self) -> u64 {
        match self.smoothed_rtt {
            Some(rtt) if !rtt.is_zero() => {
                let window = self.target.get() as f64 * rtt.as_secs_f64() * 2.0 / self.ack_rate;
                (window as u64).max(u64::from(self.mtu))
            }
            _ => INITIAL_WINDOW,
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            pacing_rate: Some(self.bytes_per_second().saturating_mul(8)),
            ..ControllerMetrics::default()
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        INITIAL_WINDOW
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_mihomo_trace() {
        // Expected windows, bursts and deadlines from shadowquic-brutal-trace.go.
        // (time in µs, RTT in µs, ACKs, losses, MTU, window, burst count, wait in ns)
        let standard_rate = [
            (0, 0, 0, 0, 1280, 10240, 10, 1280000),
            (1000, 0, 0, 0, 1280, 10240, 0, 280000),
            (1280, 0, 0, 0, 1280, 10240, 1, 1280000),
            (1_000_000, 20_000, 49, 0, 1280, 40000, 10, 1280000),
            (1_000_000, 20_000, 0, 1, 1280, 40816, 0, 1254401),
            (2_000_000, 20_000, 0, 40, 1280, 50000, 10, 1024000),
            (3_000_000, 20_000, 200, 0, 1280, 46586, 10, 1099036),
            (8_000_000, 400, 1, 0, 1400, 1400, 10, 1400000),
            (14_000_000, 10_000, 40, 10, 1400, 25000, 10, 1120000),
        ];
        let high_rate = [
            (0, 0, 0, 0, 1280, 10240, 31, 1000000),
            (1000, 0, 0, 0, 1280, 10240, 8, 1000000),
        ];
        let start = Instant::now();
        for (rate, rows) in [(1_000_000, &standard_rate[..]), (10_000_000, &high_rate)] {
            let mut sender =
                Arc::new(BrutalConfig::new(NonZeroU64::new(rate).unwrap())).build(start, 1280);
            for &(at, rtt, acked, lost, mtu, window, burst, wait) in rows {
                let now = start + Duration::from_micros(at);
                sender.on_mtu_update(mtu);
                if acked != 0 || lost != 0 {
                    let mut estimator = RttEstimator::new(Duration::from_millis(333));
                    estimator.update(Duration::ZERO, Duration::from_micros(rtt));
                    sender.on_packet_feedback(now, acked, lost, &estimator);
                }
                let size = u64::from(mtu);
                for _ in 0..burst {
                    assert!(matches!(sender.pacing(now, 0, size), Pacing::Ready));
                    sender.on_paced_transmit(now, size);
                }
                assert!(
                    matches!(sender.pacing(now, 0, size), Pacing::WaitUntil(deadline)
                    if deadline == now + Duration::from_nanos(wait)),
                    "row at {at} µs with {rate} bytes/s"
                );
                assert_eq!(sender.window(), window);
                assert!(sender.can_send(window, 0, size));
                assert!(!sender.can_send(window, 1, size));
            }
        }
    }
}
