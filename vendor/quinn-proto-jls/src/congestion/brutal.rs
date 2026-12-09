use std::{any::Any, num::NonZeroU64, sync::Arc};

use super::{Controller, ControllerFactory, ControllerMetrics, Pacing, meta_pacer::MetaPacer};
use crate::{Duration, Instant, connection::RttEstimator};

const INITIAL_WINDOW: u64 = 10_240;
const SAMPLE_SLOTS: usize = 5;
const MIN_SAMPLES: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
const HYSTERIA_INITIAL_MTU: u16 = 1252;

/// Builds fixed-bandwidth QUIC Brutal congestion controllers.
#[derive(Debug, Clone)]
pub struct BrutalConfig {
    target: NonZeroU64,
    hysteria: bool,
}

impl BrutalConfig {
    /// Use `target` bytes per second before compensating for packet loss.
    pub fn new(target: NonZeroU64) -> Self {
        Self {
            target,
            hysteria: false,
        }
    }

    /// Use the original Hysteria window and pacing rules.
    pub fn hysteria(target: NonZeroU64) -> Self {
        Self {
            target,
            hysteria: true,
        }
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let (mtu, pacer) = if self.hysteria {
            (
                HYSTERIA_INITIAL_MTU,
                MetaPacer::with_burst_interval(HYSTERIA_INITIAL_MTU, Duration::from_millis(2)),
            )
        } else {
            (current_mtu, MetaPacer::new(current_mtu))
        };
        Box::new(Brutal {
            target: self.target,
            hysteria: self.hysteria,
            epoch: now,
            samples: [Sample::default(); SAMPLE_SLOTS],
            ack_rate: 1.0,
            window_rtt: None,
            mtu,
            pacer,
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
    hysteria: bool,
    epoch: Instant,
    samples: [Sample; SAMPLE_SLOTS],
    ack_rate: f64,
    window_rtt: Option<Duration>,
    mtu: u16,
    pacer: MetaPacer,
}

impl Brutal {
    fn bytes_per_second(&self) -> u64 {
        (self.target.get() as f64 / self.ack_rate) as u64
    }

    fn update_rtt(&mut self, rtt: &RttEstimator) {
        self.window_rtt = rtt.smoothed().map(|smoothed| {
            if self.hysteria {
                smoothed.max(rtt.latest())
            } else {
                smoothed
            }
        });
    }
}

impl Controller for Brutal {
    fn on_path_takeover(&mut self, rtt: &RttEstimator) {
        self.update_rtt(rtt);
    }

    fn on_packet_feedback(&mut self, now: Instant, acked: u64, lost: u64, rtt: &RttEstimator) {
        self.update_rtt(rtt);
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
        let occupied = in_flight.saturating_add(pending);
        if self.hysteria {
            occupied < self.window()
        } else {
            occupied <= self.window()
        }
    }

    fn pacing(&self, now: Instant, pending: u64, datagram_size: u64) -> Pacing {
        let mtu = u64::from(self.mtu);
        let needed = pending
            + if self.hysteria {
                mtu
            } else {
                datagram_size.max(mtu)
            };
        self.pacer.pacing(now, needed, self.bytes_per_second())
    }

    fn on_paced_transmit(&mut self, now: Instant, bytes: u64) {
        self.pacer.sent(now, bytes, self.bytes_per_second());
    }

    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: bool, _: u64) {}

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
        self.pacer.update_mtu(new_mtu);
    }

    fn window(&self) -> u64 {
        match self.window_rtt {
            Some(rtt) if !rtt.is_zero() => {
                let bandwidth_delay = self.target.get() as f64 * rtt.as_secs_f64();
                if self.hysteria {
                    (bandwidth_delay * 1.5 / self.ack_rate) as u64
                } else {
                    ((bandwidth_delay * 2.0 / self.ack_rate) as u64).max(u64::from(self.mtu))
                }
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
    fn matches_hysteria_trace() {
        // Expected results from hysteria-brutal-trace.go.
        // (time in µs, new RTT sample in µs, ACKs, losses, MTU, window, burst, wait in ns)
        let standard_rate = [
            (0, 0, 0, 0, 1252, 10240, 10, 1252000),
            (1000, 0, 0, 0, 1252, 10240, 0, 252000),
            (1252, 0, 0, 0, 1252, 10240, 1, 1252000),
            (1_000_000, 20_000, 49, 0, 1252, 30000, 10, 1252000),
            (1_000_000, 0, 0, 1, 1252, 30612, 0, 1226961),
            (2_000_000, 40_000, 0, 40, 1252, 75000, 10, 1001600),
            (3_000_000, 10_000, 200, 0, 1252, 36577, 10, 1074994),
            (8_000_000, 0, 1, 0, 1400, 31406, 10, 1400000),
            (14_000_000, 0, 40, 10, 1400, 39257, 10, 1120000),
        ];
        let low_rtt = [(0, 400, 1, 0, 1252, 600, 10, 1252000)];
        let high_rate = [
            (0, 0, 0, 0, 1252, 10240, 15, 1000000),
            (1000, 0, 0, 0, 1252, 10240, 8, 1000000),
        ];
        let start = Instant::now();
        for (rate, rows) in [
            (1_000_000, &standard_rate[..]),
            (1_000_000, &low_rtt[..]),
            (10_000_000, &high_rate[..]),
        ] {
            let mut sender =
                Arc::new(BrutalConfig::hysteria(NonZeroU64::new(rate).unwrap())).build(start, 1200);
            let mut estimator = RttEstimator::new(Duration::from_millis(333));
            let mut previous_mtu = 1252;
            for &(at, rtt, acked, lost, mtu, window, burst, wait) in rows {
                let now = start + Duration::from_micros(at);
                if previous_mtu != mtu {
                    sender.on_mtu_update(mtu);
                    previous_mtu = mtu;
                }
                if rtt != 0 {
                    estimator.update(Duration::ZERO, Duration::from_micros(rtt));
                }
                if acked != 0 || lost != 0 {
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
                assert!(sender.can_send(window - 1, 0, size));
                assert!(!sender.can_send(window - 1, 1, size));
            }
        }
    }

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
