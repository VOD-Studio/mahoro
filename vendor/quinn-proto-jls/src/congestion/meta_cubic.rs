//! The pinned Mihomo CUBIC and NewReno sender used by ShadowQUIC.

use std::{any::Any, sync::Arc};

use crate::{Duration, Instant, connection::RttEstimator};

use super::{
    Controller, ControllerFactory, ControllerMetrics, Pacing, TrackedPacket, meta_pacer::MetaPacer,
};

const INITIAL_MTU: u16 = 1280;
const MAX_WINDOW_PACKETS: u64 = 20_000;
const MIN_WINDOW_PACKETS: u64 = 2;
const NO_SLOW_START_THRESHOLD: u64 = (1 << 62) - 1;

/// CUBIC and NewReno modes from Mihomo's QUIC transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaCubicConfig {
    /// Use Mihomo's CUBIC window growth after slow start.
    Cubic,
    /// Use NewReno's per-packet ACK counter after slow start.
    NewReno,
    /// Use the JLS QUIC default sender and its handshake pacing.
    JlsNewReno,
}

impl ControllerFactory for MetaCubicConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(MetaCubic::new(*self, current_mtu))
    }
}

#[derive(Clone)]
struct MetaCubic {
    mode: MetaCubicConfig,
    initial_window: u64,
    window: u64,
    threshold: u64,
    mtu: u16,
    hybrid: HybridSlowStart,
    curve: CubicCurve,
    reno_acks: u64,
    largest_sent: Option<u64>,
    largest_acked: Option<u64>,
    recovery_end: Option<u64>,
    acked: Vec<(u64, u64)>,
    smoothed_rtt: Option<Duration>,
    pacer: MetaPacer,
}

impl MetaCubic {
    fn new(mode: MetaCubicConfig, current_mtu: u16) -> Self {
        let jls = mode == MetaCubicConfig::JlsNewReno;
        let mtu = if jls { current_mtu } else { INITIAL_MTU };
        let initial_window = 32 * u64::from(mtu);
        Self {
            mode,
            initial_window,
            window: initial_window,
            threshold: NO_SLOW_START_THRESHOLD,
            mtu,
            hybrid: HybridSlowStart::default(),
            curve: CubicCurve::default(),
            reno_acks: 0,
            largest_sent: None,
            largest_acked: None,
            recovery_end: None,
            acked: Vec::new(),
            smoothed_rtt: jls.then_some(RttEstimator::JLS_INITIAL_RTT),
            pacer: if jls {
                MetaPacer::for_jls(INITIAL_MTU)
            } else {
                MetaPacer::with_burst_interval(1252, Duration::from_millis(2))
            },
        }
    }

    fn in_slow_start(&self) -> bool {
        self.window < self.threshold
    }

    fn in_recovery(&self) -> bool {
        self.largest_acked
            .zip(self.recovery_end)
            .is_some_and(|(acked, end)| acked <= end)
    }

    fn pacing_rate(&self) -> u64 {
        // Go expresses the rate in bits per second, then gives the pacer 25% headroom.
        let rate = self
            .smoothed_rtt
            .filter(|rtt| !rtt.is_zero())
            .map_or(u64::MAX / 8, |rtt| {
                (u128::from(self.window) * 1_000_000_000 / rtt.as_nanos()) as u64
            });
        rate * 5 / 4
    }

    fn ack(&mut self, number: u64, bytes: u64, in_flight: u64, now: Instant, min_rtt: Duration) {
        self.largest_acked = self.largest_acked.max(Some(number));
        if self.in_recovery() {
            return;
        }
        let mtu = u64::from(self.mtu);
        let max_window = MAX_WINDOW_PACKETS * mtu;
        let limited = self.window.saturating_sub(in_flight) <= 3 * mtu
            || (self.in_slow_start() && in_flight > self.window / 2);
        if !limited {
            self.curve.epoch = None;
        } else if self.window < max_window {
            if self.in_slow_start() {
                self.window += mtu;
            } else {
                match self.mode {
                    MetaCubicConfig::Cubic => {
                        self.window = self
                            .curve
                            .after_ack(self.window, bytes, now, min_rtt)
                            .min(max_window);
                    }
                    MetaCubicConfig::NewReno | MetaCubicConfig::JlsNewReno => {
                        self.reno_acks += 1;
                        if self.reno_acks >= self.window / mtu {
                            self.window += mtu;
                            self.reno_acks = 0;
                        }
                    }
                }
            }
        }
        if self.in_slow_start()
            && self
                .hybrid
                .round
                .as_ref()
                .is_some_and(|round| number > round.end)
        {
            self.hybrid.round = None;
        }
    }
}

impl Controller for MetaCubic {
    fn on_tracked_send(&mut self, _: Instant, packet: TrackedPacket, _: u64, bytes: u64) {
        if bytes != 0 {
            self.largest_sent = Some(packet.number);
        }
    }

    fn on_rtt_sample(&mut self, rtt: &RttEstimator) {
        self.smoothed_rtt = rtt.smoothed();
        if self.in_slow_start()
            && self.hybrid.should_exit(
                self.largest_sent.unwrap_or_default(),
                self.window / u64::from(self.mtu),
                rtt.latest(),
                rtt.min(),
            )
        {
            self.threshold = self.window;
        }
    }

    fn on_tracked_ack(&mut self, packet: TrackedPacket, bytes: u64) {
        self.acked.push((packet.number, bytes));
    }

    fn on_tracked_congestion(&mut self, packet: TrackedPacket) {
        if self.recovery_end.is_some_and(|end| packet.number <= end) {
            return;
        }
        let reduced = match self.mode {
            MetaCubicConfig::Cubic => self.curve.after_loss(self.window),
            MetaCubicConfig::NewReno | MetaCubicConfig::JlsNewReno => {
                (self.window as f64 * 0.7) as u64
            }
        };
        self.window = reduced.max(MIN_WINDOW_PACKETS * u64::from(self.mtu));
        self.threshold = self.window;
        self.recovery_end = self.largest_sent;
        self.reno_acks = 0;
    }

    fn on_recovery_batch(&mut self, now: Instant, prior_in_flight: u64, rtt: &RttEstimator) {
        let mut acked = std::mem::take(&mut self.acked);
        for (number, bytes) in acked.drain(..) {
            self.ack(number, bytes, prior_in_flight, now, rtt.min());
        }
        self.acked = acked;
    }

    fn on_tracking_reset(&mut self, _: u8) {
        self.acked.clear();
    }

    fn on_path_takeover(&mut self, rtt: &RttEstimator) {
        self.smoothed_rtt = rtt.smoothed();
    }

    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: bool, _: u64) {}

    fn can_send(&self, in_flight: u64, pending: u64, _: u64) -> bool {
        in_flight + pending < self.window
    }

    fn pacing(&self, now: Instant, pending: u64, _: u64) -> Pacing {
        self.pacer
            .pacing_at_mtu(now, pending, self.mtu, self.pacing_rate())
    }

    fn on_paced_transmit(&mut self, now: Instant, bytes: u64) {
        self.pacer.sent(now, bytes, self.pacing_rate());
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        if self.window == MIN_WINDOW_PACKETS * u64::from(self.mtu) {
            self.window = MIN_WINDOW_PACKETS * u64::from(new_mtu);
        }
        self.mtu = new_mtu;
        self.pacer.update_mtu(new_mtu);
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window,
            ssthresh: Some(self.threshold),
            pacing_rate: Some(self.pacing_rate().saturating_mul(8)),
            bandwidth_estimate: None,
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.initial_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[derive(Clone, Default)]
struct HybridSlowStart {
    round: Option<ReceiveRound>,
    found_delay_increase: bool,
}

#[derive(Clone, Default)]
struct ReceiveRound {
    end: u64,
    samples: u32,
    min_rtt: Duration,
}

impl HybridSlowStart {
    fn should_exit(
        &mut self,
        last_sent: u64,
        window_packets: u64,
        latest: Duration,
        min: Duration,
    ) -> bool {
        let round = self.round.get_or_insert_with(|| ReceiveRound {
            end: last_sent,
            ..Default::default()
        });
        if self.found_delay_increase {
            return true;
        }
        round.samples += 1;
        if round.samples <= 8 && (round.min_rtt.is_zero() || latest < round.min_rtt) {
            round.min_rtt = latest;
        }
        if round.samples == 8 {
            let threshold = (min.as_micros() / 8).clamp(4000, 16000) as u64;
            self.found_delay_increase = round.min_rtt > min + Duration::from_micros(threshold);
        }
        window_packets >= 16 && self.found_delay_increase
    }
}

#[derive(Clone, Default)]
struct CubicCurve {
    epoch: Option<Instant>,
    last_max: u64,
    tcp_window: u64,
    origin: u64,
    time_to_origin: i64,
}

impl CubicCurve {
    fn after_loss(&mut self, window: u64) -> u64 {
        if window + u64::from(INITIAL_MTU) < self.last_max {
            self.last_max = (0.85f32 * window as f32) as u64;
        } else {
            self.last_max = window;
        }
        self.epoch = None;
        (window as f32 * 0.7) as u64
    }

    fn after_ack(&mut self, window: u64, bytes: u64, now: Instant, min_rtt: Duration) -> u64 {
        const SCALE: i64 = 410;
        const FACTOR: u64 = (1 << 40) / SCALE as u64 / INITIAL_MTU as u64;
        if self.epoch.is_none() {
            self.epoch = Some(now);
            self.tcp_window = window;
            self.origin = self.last_max.max(window);
            self.time_to_origin =
                ((FACTOR * self.last_max.saturating_sub(window)) as f64).cbrt() as i64;
        }

        let elapsed =
            (now.saturating_duration_since(self.epoch.unwrap_or(now)) + min_rtt).as_micros();
        let elapsed = ((elapsed << 10) / 1_000_000) as i64;
        let offset = (self.time_to_origin - elapsed).abs();
        let delta = SCALE
            .wrapping_mul(offset.wrapping_pow(3))
            .wrapping_mul(i64::from(INITIAL_MTU))
            >> 40;
        let target = if elapsed > self.time_to_origin {
            self.origin as i64 + delta
        } else {
            self.origin as i64 - delta
        };
        let target = target.clamp(0, (window + bytes / 2) as i64) as u64;
        const ALPHA: f32 = 3.0 * (1.0 - 0.7) / (1.0 + 0.7);
        self.tcp_window +=
            (bytes as f32 * ALPHA * f32::from(INITIAL_MTU) / self.tcp_window as f32) as u64;
        target.max(self.tcp_window)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TransportConfig, packet::SpaceId};

    #[test]
    fn matches_pinned_mihomo_cubic_and_reno_trace() {
        replay(
            include_str!("../../../../rust/app-cases/fixtures/shadowquic-cubic-trace.txt"),
            1000,
            108,
        );
    }

    #[test]
    fn matches_pinned_jls_default_congestion() {
        replay(
            include_str!(
                "../../../../rust/app-cases/fixtures/shadowquic-default-congestion-trace.txt"
            ),
            1,
            18,
        );
    }

    fn replay(trace: &str, ns_per_tick: u64, expected_checks: usize) {
        let start = Instant::now();
        let mut model = MetaCubic::new(MetaCubicConfig::Cubic, INITIAL_MTU);
        let mut rtt = RttEstimator::new(Duration::from_millis(20));
        let number = |word: &str| word.parse::<u64>().unwrap();
        let time = |word| start + Duration::from_nanos(number(word) * ns_per_tick);
        let packet = |word| TrackedPacket::new(SpaceId::Data, number(word));
        let flag = |word: &str| word.parse::<bool>().unwrap();
        let mut checks = 0;

        for line in trace.lines() {
            let words: Vec<_> = line.split_ascii_whitespace().collect();
            match words.as_slice() {
                ["start", mode] => {
                    let mode = match *mode {
                        "default" => MetaCubicConfig::JlsNewReno,
                        "true" => MetaCubicConfig::NewReno,
                        "false" => MetaCubicConfig::Cubic,
                        _ => panic!("unknown congestion mode {mode}"),
                    };
                    model = MetaCubic::new(mode, INITIAL_MTU);
                    if mode == MetaCubicConfig::JlsNewReno {
                        rtt = RttEstimator::from_config(TransportConfig::default().jls_recovery());
                    } else {
                        rtt = RttEstimator::new(Duration::from_millis(20));
                        rtt.update(Duration::ZERO, Duration::from_millis(20));
                    }
                    model.on_path_takeover(&rtt);
                }
                ["send", now, pn, bytes, tracked] => {
                    model.on_paced_transmit(time(now), number(bytes));
                    if flag(tracked) {
                        model.on_tracked_send(time(now), packet(pn), 0, number(bytes));
                    }
                }
                ["ack", now, pn, bytes, flight] => {
                    model.on_tracked_ack(packet(pn), number(bytes));
                    model.on_recovery_batch(time(now), number(flight), &rtt);
                }
                ["rtt", ms] => {
                    rtt.update(Duration::ZERO, Duration::from_millis(number(ms)));
                    model.on_rtt_sample(&rtt);
                }
                ["retry", ns] => {
                    rtt.update_from_retry(Duration::from_nanos(number(ns)));
                    model.on_path_takeover(&rtt);
                }
                ["sample", sent, received, ack_delay] => {
                    rtt.update_from_ack(
                        time(sent),
                        time(received),
                        Duration::from_nanos(number(ack_delay)),
                    );
                    model.on_rtt_sample(&rtt);
                }
                ["check-rtt", latest, min, smoothed, pto, delayed_pto] => {
                    let actual = [
                        rtt.latest(),
                        rtt.min(),
                        rtt.get(),
                        rtt.pto_base(),
                        rtt.pto_with_ack_delay(Duration::from_millis(25)),
                    ];
                    let expected = [latest, min, smoothed, pto, delayed_pto];
                    for (value, expected) in actual.into_iter().zip(expected) {
                        assert_eq!(value, Duration::from_nanos(number(expected)), "{line}");
                    }
                    checks += 1;
                }
                ["congestion", pn] => model.on_tracked_congestion(packet(pn)),
                ["mtu", mtu] => model.on_mtu_update(mtu.parse().unwrap()),
                [
                    "check",
                    now,
                    flight,
                    window,
                    slow_start,
                    recovery,
                    can_send,
                    ready,
                    wait,
                ] => {
                    let now = time(now);
                    let mtu = u64::from(model.mtu);
                    let (pacing_ready, nanos) = match model.pacing(now, 0, mtu) {
                        Pacing::Ready => (true, 0),
                        Pacing::WaitUntil(deadline) => {
                            (false, deadline.duration_since(now).as_nanos())
                        }
                        Pacing::Default => panic!("unexpected default pacing"),
                    };
                    assert_eq!(model.window(), number(window), "{line}");
                    assert_eq!(model.in_slow_start(), flag(slow_start), "{line}");
                    assert_eq!(model.in_recovery(), flag(recovery), "{line}");
                    assert_eq!(
                        model.can_send(number(flight), 0, mtu),
                        flag(can_send),
                        "{line}"
                    );
                    assert_eq!(
                        (pacing_ready, nanos),
                        (flag(ready), u128::from(number(wait))),
                        "{line}"
                    );
                    checks += 1;
                }
                _ => panic!("invalid congestion trace row {line}"),
            }
        }
        assert_eq!(checks, expected_checks);
    }
}
