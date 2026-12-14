// SPDX-License-Identifier: MPL-2.0 OR GPL-3.0-only
// BBRv1 model adapted from mipstack's congestion_bbr.go at 9a80a07eaeb9.
// The Mozilla Public License is available at https://mozilla.org/MPL/2.0/.

#[cfg(not(target_has_atomic = "64"))]
use portable_atomic::AtomicU64;
use std::sync::Arc;
#[cfg(target_has_atomic = "64")]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tcpip::tcp::congestion::{Algorithm, Congestion, CongestionEvent, RateSample, Sender};
use tcpip::time::Instant;

const STARTUP_GAIN: f64 = 739.0 / 256.0;
const DRAIN_GAIN: f64 = 88.0 / 256.0;
const PACING_MARGIN: f64 = 0.99;
const PROBE_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const MAX_WINDOW: u32 = 65_535 << 14;

pub(super) fn algorithm() -> Algorithm {
    Algorithm::Other(Arc::new(|mss| Box::new(Bbr::new(mss))))
}

#[derive(Clone, Copy)]
enum Mode {
    Startup,
    Drain,
    ProbeBandwidth {
        phase: usize,
        since: Instant,
    },
    ProbeRtt {
        until: Option<Instant>,
        round_elapsed: bool,
    },
}

#[derive(Clone, Copy)]
enum Recovery {
    Open,
    Fast { entered: bool, conserving: bool },
    Timeout,
}

struct Bbr {
    mode: Mode,
    mss: u32,
    window: u32,
    threshold: u32,
    rate: f64,
    has_srtt: bool,
    bandwidth: Bandwidth,
    min_rtt: Option<(Duration, Instant)>,
    next_round_delivered: u64,
    round: u32,
    full_bandwidth: f64,
    full_rounds: u8,
    filled_pipe: bool,
    ack_aggregation: AckAggregation,
    policer: Policer,
    delivered_at: Instant,
    next_send: Instant,
    idle_restart: bool,
    recovery: Recovery,
    prior_window: u32,
    random: u64,
}

impl Bbr {
    fn new(mss: u32) -> Self {
        let mss = mss.clamp(1, u32::from(u16::MAX));
        let window = 10 * mss;
        Self {
            mode: Mode::Startup,
            mss,
            window,
            threshold: MAX_WINDOW,
            rate: initial_rate(window, Duration::from_millis(1)),
            has_srtt: false,
            bandwidth: Bandwidth::default(),
            min_rtt: None,
            next_round_delivered: 0,
            round: 0,
            full_bandwidth: 0.0,
            full_rounds: 0,
            filled_pipe: false,
            ack_aggregation: AckAggregation::default(),
            policer: Policer::default(),
            delivered_at: Instant::ZERO,
            next_send: Instant::ZERO,
            idle_restart: false,
            recovery: Recovery::Open,
            prior_window: window,
            random: 0,
        }
    }

    fn minimum_window(&self) -> u32 {
        4 * self.mss
    }

    fn update_mss(&mut self, now: Instant, sender: &Sender) {
        if self.mss != sender.mss {
            self.mss = sender.mss;
            self.next_send = now;
        }
    }

    fn bandwidth(&self) -> f64 {
        self.policer.selected.unwrap_or(self.bandwidth.max())
    }

    fn gain(&self) -> f64 {
        match self.mode {
            Mode::Startup => STARTUP_GAIN,
            Mode::Drain => DRAIN_GAIN,
            Mode::ProbeBandwidth { phase, .. } if self.policer.selected.is_none() => {
                PROBE_GAINS[phase]
            }
            _ => 1.0,
        }
    }

    fn bdp(&self, bandwidth: f64, gain: f64) -> u64 {
        match self.min_rtt {
            Some((rtt, _)) => (bandwidth * rtt.as_secs_f64() * gain).ceil() as u64,
            None => u64::from(10 * self.mss),
        }
        .min(u64::from(MAX_WINDOW))
    }

    fn send_quantum(&self) -> u32 {
        let minimum = if self.rate >= 150_000.0 { 2 } else { 1 };
        let target = (self.rate / 1024.0).min(65_535.0) as u32;
        (target / self.mss).clamp(minimum, 127) * self.mss
    }

    fn quantize(&self, bytes: u64, probe_high: bool) -> u32 {
        let mss = u64::from(self.mss);
        let segments = (bytes + u64::from(3 * self.send_quantum())).div_ceil(mss);
        let even = segments.next_multiple_of(2);
        let probing = if probe_high { 2 } else { 0 };
        ((even + probing) * mss).clamp(u64::from(self.minimum_window()), u64::from(MAX_WINDOW))
            as u32
    }

    fn network_flight(&self, now: Instant, in_flight: u32, gain: f64) -> u32 {
        let reserved = if gain > 1.0 { self.send_quantum() } else { 0 };
        let due = self.bandwidth() * self.next_send.since(now).as_secs_f64();
        in_flight
            .saturating_add(reserved)
            .saturating_sub(due as u32)
    }

    fn start_probe_bandwidth(&mut self) {
        static CONNECTION_SEQUENCE: AtomicU64 = AtomicU64::new(0);
        const STEP: u64 = 0x9e3779b97f4a7c15;
        if self.random == 0 {
            self.random = self.delivered_at.as_nanos()
                ^ CONNECTION_SEQUENCE
                    .fetch_add(STEP, Ordering::Relaxed)
                    .wrapping_add(STEP);
        }
        // SplitMix64 with uniform reduction to the seven eligible phases.
        let choices = PROBE_GAINS.len() as u64 - 1;
        let phase = loop {
            self.random = self.random.wrapping_add(STEP);
            let mut value = self.random;
            value = (value ^ (value >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
            value = (value ^ (value >> 27)).wrapping_mul(0x94d049bb133111eb);
            let product = u128::from(value ^ (value >> 31)) * u128::from(choices);
            if product as u64 >= choices.wrapping_neg() % choices {
                break (PROBE_GAINS.len() - (product >> 64) as usize) % PROBE_GAINS.len();
            }
        };
        self.mode = Mode::ProbeBandwidth {
            phase,
            since: self.delivered_at,
        };
    }

    fn check_startup_and_drain(&mut self, now: Instant, in_flight: u32, check_growth: bool) {
        if !self.filled_pipe && check_growth {
            let bandwidth = self.bandwidth.max();
            if bandwidth >= self.full_bandwidth * 1.25 {
                self.full_bandwidth = bandwidth;
                self.full_rounds = 0;
            } else {
                self.full_rounds += 1;
                self.filled_pipe = self.full_rounds >= 3;
            }
        }
        let gain = self.gain();
        let entering = matches!(self.mode, Mode::Startup) && self.filled_pipe;
        if entering {
            self.mode = Mode::Drain;
        }
        if matches!(self.mode, Mode::Drain) {
            let target = self.quantize(self.bdp(self.bandwidth.max(), 1.0), false);
            if entering {
                self.threshold = target;
            }
            if self.network_flight(now, in_flight, gain) <= target {
                self.start_probe_bandwidth();
            }
        }
    }

    fn advance_probe_cycle(&mut self, now: Instant, sample: &RateSample) {
        let Mode::ProbeBandwidth { phase, since } = self.mode else {
            return;
        };
        let Some((rtt, _)) = self.min_rtt else {
            return;
        };
        let full_round = self.delivered_at.since(since) > rtt;
        let gain = self.gain();
        let flight = self.network_flight(now, sample.prior_in_flight, gain);
        let target_gain = gain.max(1.0);
        let target = self.quantize(self.bdp(self.bandwidth(), target_gain), phase == 0);
        let advance = match gain {
            x if x > 1.0 => full_round && (sample.lost > 0 || flight >= target),
            x if x < 1.0 => full_round || flight <= target,
            _ => full_round,
        };
        if advance {
            self.mode = Mode::ProbeBandwidth {
                phase: (phase + 1) % PROBE_GAINS.len(),
                since: self.delivered_at,
            };
        }
    }

    fn save_window(&mut self) {
        self.prior_window = if matches!(self.recovery, Recovery::Open)
            && !matches!(self.mode, Mode::ProbeRtt { .. })
        {
            self.window
        } else {
            self.prior_window.max(self.window)
        };
    }

    fn leave_probe_rtt(&mut self, now: Instant) {
        if let Some((_, stamp)) = &mut self.min_rtt {
            *stamp = now;
        }
        self.window = self.window.max(self.prior_window);
        if self.filled_pipe {
            self.start_probe_bandwidth();
        } else {
            self.mode = Mode::Startup;
        }
    }

    fn probe_rtt(&mut self, now: Instant, sample: &RateSample, sender: &Sender, new_round: bool) {
        let expired = self
            .min_rtt
            .is_some_and(|(_, stamp)| now.since(stamp) > Duration::from_secs(10));
        if let Some(rtt) = sample.rtt.filter(|rtt| !rtt.is_zero())
            && (expired || self.min_rtt.is_none_or(|(old, _)| rtt < old))
        {
            self.min_rtt = Some((rtt, now));
        }
        if expired && !self.idle_restart && !matches!(self.mode, Mode::ProbeRtt { .. }) {
            self.save_window();
            self.mode = Mode::ProbeRtt {
                until: None,
                round_elapsed: false,
            };
            self.next_send = now;
        }
        if let Mode::ProbeRtt {
            mut until,
            mut round_elapsed,
        } = self.mode
        {
            if until.is_none() && sender.in_flight <= self.minimum_window() {
                until = Some(now + Duration::from_millis(200));
                self.next_round_delivered = sender.delivered;
            } else if until.is_some() {
                round_elapsed |= new_round;
            }
            if round_elapsed && until.is_some_and(|deadline| now >= deadline) {
                self.leave_probe_rtt(now);
            } else {
                self.mode = Mode::ProbeRtt {
                    until,
                    round_elapsed,
                };
            }
        }
    }

    fn set_rate(&mut self, smoothed_rtt: Option<Duration>) {
        if !self.has_srtt
            && let Some(rtt) = smoothed_rtt.filter(|rtt| !rtt.is_zero())
        {
            self.rate = initial_rate(self.window, rtt);
            self.has_srtt = true;
        }
        if self.bandwidth() > 0.0 {
            let next = self.bandwidth() * self.gain() * PACING_MARGIN;
            if self.filled_pipe || next > self.rate {
                self.rate = next;
            }
        }
    }

    fn update_window(&mut self, sample: &RateSample, sender: &Sender) {
        let minimum = self.minimum_window();
        if sample.delivered != 0 {
            let mss = self.mss;
            if sample.lost > 0 {
                self.window = self.window.saturating_sub(sample.lost).max(mss);
            }
            if let Recovery::Fast {
                entered,
                conserving,
            } = &mut self.recovery
            {
                let conserved = sender.in_flight.saturating_add(sample.delivered);
                if !*entered {
                    *entered = true;
                    *conserving = true;
                    self.next_round_delivered = sender.delivered;
                    self.window = conserved;
                }
                if *conserving {
                    self.window = self.window.max(conserved).clamp(minimum, MAX_WINDOW);
                    if matches!(self.mode, Mode::ProbeRtt { .. }) {
                        self.window = minimum;
                    }
                    return;
                }
            }
            if !matches!(self.mode, Mode::ProbeRtt { .. }) {
                let gain = match self.mode {
                    Mode::Startup | Mode::Drain => STARTUP_GAIN,
                    _ => 2.0,
                };
                let bandwidth = self.bandwidth();
                let mut target = self.bdp(bandwidth, gain);
                if self.filled_pipe {
                    target += self.ack_aggregation.allowance(bandwidth);
                }
                let high = matches!(self.mode, Mode::ProbeBandwidth { phase: 0, .. });
                let target = self.quantize(target, high);
                let grown = self.window.saturating_add(sample.delivered).min(MAX_WINDOW);
                if self.filled_pipe {
                    self.window = grown.min(target);
                } else if self.window < target || sender.delivered < u64::from(10 * mss) {
                    self.window = grown;
                }
                self.window = self.window.max(minimum);
            }
        }
        if matches!(self.mode, Mode::ProbeRtt { .. }) {
            self.window = self.window.min(minimum);
        }
    }
}

fn initial_rate(window: u32, rtt: Duration) -> f64 {
    f64::from(window) / rtt.as_secs_f64() * STARTUP_GAIN * PACING_MARGIN
}

impl Congestion for Bbr {
    fn on_sent(&mut self, now: Instant, bytes: u32, sender: &Sender) {
        self.update_mss(now, sender);
        if self.min_rtt.is_none() {
            self.min_rtt = sender.min_rtt.map(|rtt| (rtt, now));
        }
        if !self.has_srtt {
            self.set_rate(sender.smoothed_rtt);
        }
        if sender.in_flight == 0 {
            self.delivered_at = now;
            self.next_send = now;
            if sender.app_limited || self.idle_restart {
                self.idle_restart = true;
                if matches!(self.mode, Mode::ProbeBandwidth { .. }) && self.bandwidth() > 0.0 {
                    self.rate = self.bandwidth() * PACING_MARGIN;
                }
                self.ack_aggregation.epoch = now;
                self.ack_aggregation.bytes = 0;
                if let Mode::ProbeRtt {
                    until: Some(deadline),
                    ..
                } = self.mode
                    && now >= deadline
                {
                    self.leave_probe_rtt(now);
                }
            }
        }
        if sender.paced {
            // tcpip owns the actual pacer. Keep a bounded estimate of the
            // next send time for the ProbeBW and Drain inflight model.
            let interval = Duration::from_secs_f64(f64::from(bytes) / self.rate.max(1.0));
            let horizon =
                Duration::from_secs_f64(f64::from(4 * self.send_quantum()) / self.rate.max(1.0));
            self.next_send = (self.next_send.max(now) + interval).min(now + horizon);
        }
    }

    fn on_ack(&mut self, now: Instant, sample: &RateSample, sender: &Sender) {
        self.update_mss(now, sender);
        if sample.delivered > 0 {
            self.delivered_at = now;
        }
        let mut new_round = false;
        if sample.rate.is_some() && !sample.interval.is_zero() {
            new_round = sample.prior_delivered >= self.next_round_delivered;
            if new_round {
                self.next_round_delivered = sender.delivered;
                self.round = self.round.wrapping_add(1);
                if let Recovery::Fast { conserving, .. } = &mut self.recovery {
                    *conserving = false;
                }
            }
            let probe_bw = matches!(self.mode, Mode::ProbeBandwidth { .. });
            if self.policer.observe(
                self.delivered_at,
                sender,
                sample.lost != 0,
                sample.app_limited,
                new_round,
                probe_bw,
            ) {
                self.start_probe_bandwidth();
            }
            let rate = sample.span_delivered as f64 / sample.interval.as_secs_f64();
            if !sample.app_limited || rate >= self.bandwidth.max() {
                self.bandwidth.update(self.round, rate);
            }
            self.ack_aggregation.observe(
                now,
                sample.delivered,
                self.bandwidth(),
                self.window,
                self.mss,
                new_round,
            );
        }
        self.advance_probe_cycle(now, sample);
        self.check_startup_and_drain(now, sender.in_flight, new_round && !sample.app_limited);
        self.probe_rtt(now, sample, sender, new_round);
        if sample.delivered > 0 {
            self.idle_restart = false;
        }
        self.set_rate(sender.smoothed_rtt);
        self.update_window(sample, sender);
    }

    fn on_congestion(&mut self, now: Instant, event: CongestionEvent, sender: &Sender) {
        self.update_mss(now, sender);
        self.save_window();
        match event {
            CongestionEvent::Loss | CongestionEvent::Ecn => {
                if matches!(self.recovery, Recovery::Open) {
                    self.recovery = Recovery::Fast {
                        entered: false,
                        conserving: false,
                    };
                    self.window = sender.in_flight.max(self.minimum_window());
                }
            }
            CongestionEvent::Timeout { repeated } => {
                self.recovery = Recovery::Timeout;
                self.window = if repeated {
                    sender.in_flight.saturating_add(self.mss).min(MAX_WINDOW)
                } else {
                    self.mss
                };
                self.full_bandwidth = 0.0;
                let probe_bw = matches!(self.mode, Mode::ProbeBandwidth { .. });
                if self
                    .policer
                    .observe(self.delivered_at, sender, true, false, true, probe_bw)
                {
                    self.start_probe_bandwidth();
                }
            }
        }
    }

    fn on_recovered(&mut self, _now: Instant, undone: bool) {
        self.recovery = Recovery::Open;
        if undone {
            self.full_bandwidth = 0.0;
            self.full_rounds = 0;
            self.policer = Policer::default();
        }
        self.window = self.window.max(self.prior_window);
        if matches!(self.mode, Mode::ProbeRtt { .. }) {
            self.window = self.window.min(self.minimum_window());
        }
    }

    fn on_handshake_repeated(&mut self, now: Instant, sender: &Sender) {
        self.update_mss(now, sender);
        self.window = self.mss;
    }

    fn on_idle(&mut self, _now: Instant, _idle: Duration) {
        self.idle_restart = true;
    }

    fn window(&self) -> u32 {
        self.window
    }

    fn slow_start_threshold(&self) -> u32 {
        self.threshold
    }

    fn pacing_rate(&self) -> Option<u64> {
        Some((self.rate as u64).max(1))
    }

    fn name(&self) -> &'static str {
        "bbr1"
    }
}

#[derive(Clone, Copy, Default)]
struct BandwidthSample {
    rate: f64,
    round: u32,
}

#[derive(Default)]
struct Bandwidth([BandwidthSample; 3]);

impl Bandwidth {
    fn max(&self) -> f64 {
        self.0[0].rate
    }

    fn update(&mut self, round: u32, rate: f64) {
        const WINDOW: u32 = 10;
        let current = BandwidthSample { rate, round };
        let samples = &mut self.0;
        let age = |sample: BandwidthSample| round.wrapping_sub(sample.round);
        if rate >= samples[0].rate || age(samples[2]) > WINDOW {
            *samples = [current; 3];
            return;
        }
        if rate >= samples[1].rate {
            samples[1] = current;
            samples[2] = current;
        } else if rate >= samples[2].rate {
            samples[2] = current;
        }
        let delta = age(samples[0]);
        if delta > WINDOW {
            *samples = [samples[1], samples[2], current];
            if age(samples[0]) > WINDOW {
                *samples = [samples[1], samples[2], current];
            }
        } else if samples[1].round == samples[0].round && delta > WINDOW / 4 {
            samples[1] = current;
            samples[2] = current;
        } else if samples[2].round == samples[1].round && delta > WINDOW / 2 {
            samples[2] = current;
        }
    }
}

#[derive(Default)]
struct AckAggregation {
    epoch: Instant,
    bytes: u64,
    maxima: [u32; 2],
    index: usize,
    rounds: u8,
}

impl AckAggregation {
    fn observe(
        &mut self,
        now: Instant,
        acknowledged: u32,
        rate: f64,
        window: u32,
        mss: u32,
        new_round: bool,
    ) {
        if acknowledged == 0 {
            return;
        }
        if new_round {
            self.rounds += 1;
            if self.rounds == 5 {
                self.rounds = 0;
                self.index ^= 1;
                self.maxima[self.index] = 0;
            }
        }
        let acknowledged = u64::from(acknowledged);
        let limit = (1 << 20) * u64::from(mss);
        let mut expected = (rate * now.since(self.epoch).as_secs_f64()) as u64;
        if self.bytes <= expected || self.bytes + acknowledged >= limit {
            self.epoch = now;
            self.bytes = 0;
            expected = 0;
        }
        self.bytes = (self.bytes + acknowledged).min(limit - 1);
        let extra = (self.bytes - expected).min(u64::from(window)) as u32;
        self.maxima[self.index] = self.maxima[self.index].max(extra);
    }

    fn allowance(&self, rate: f64) -> u64 {
        u64::from(self.maxima[0].max(self.maxima[1])).min((rate * 0.1) as u64)
    }
}

#[derive(Default)]
struct Policer {
    interval: Option<(Instant, u64, u64)>,
    rounds: u8,
    previous: Option<f64>,
    selected: Option<f64>,
}

impl Policer {
    // Returns whether the regular bandwidth probe needs to restart.
    fn observe(
        &mut self,
        delivered_at: Instant,
        sender: &Sender,
        loss: bool,
        app_limited: bool,
        new_round: bool,
        probe_bw: bool,
    ) -> bool {
        if self.selected.is_some() {
            if probe_bw && new_round {
                self.rounds += 1;
                if self.rounds == 48 {
                    *self = Self::default();
                    return true;
                }
            }
            return false;
        }
        let start = (delivered_at, sender.delivered, sender.lost);
        if self.interval.is_none() && loss {
            self.interval = Some(start);
        }
        let Some((since, start_delivered, start_lost)) = self.interval else {
            return false;
        };
        self.rounds += u8::from(new_round);
        if app_limited || self.rounds > 16 {
            *self = Self::default();
            return false;
        }
        if self.rounds < 4 || !loss {
            return false;
        }
        let delivered = sender.delivered - start_delivered;
        let lost = sender.lost - start_lost;
        let elapsed = delivered_at.since(since);
        if delivered == 0
            || (lost as f64) < delivered as f64 * (50.0 / 256.0)
            || elapsed < Duration::from_millis(1)
        {
            return false;
        }
        let rate = delivered as f64 / elapsed.as_secs_f64();
        if let Some(previous) = self.previous {
            let difference = (rate - previous).abs();
            if difference <= (previous / 8.0).max(500.0 / PACING_MARGIN) {
                self.selected = Some((rate + previous) / 2.0);
                self.rounds = 0;
                return false;
            }
        }
        self.previous = Some(rate);
        self.interval = Some(start);
        self.rounds = 0;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTT: Duration = Duration::from_millis(100);

    fn sender() -> Sender {
        Sender {
            mss: 1000,
            in_flight: 0,
            flight: 0,
            sacked: 0,
            smoothed_rtt: Some(RTT),
            min_rtt: None,
            delivered: 0,
            lost: 0,
            window_limited: true,
            app_limited: false,
            paced: true,
        }
    }

    #[test]
    fn matches_pinned_mipstack_ack_trace() {
        let trace = include_str!("../tests/fixtures/bbr-v1-trace.txt");
        let mut cc = Bbr::new(1000);
        cc.random = 3;
        cc.set_rate(Some(RTT));
        let mut sender = sender();
        for line in trace.lines().filter(|line| !line.starts_with('#')) {
            let mut fields = line.split_whitespace();
            let mut number = || fields.next().unwrap().parse::<u32>().unwrap();
            let ms = number();
            let acked = number();
            sender.in_flight = number();
            let app_limited = number() != 0;
            let window = number();
            let threshold = number();
            let pacing = u64::from(number());
            let expected_mode = fields.next().unwrap();

            let interval = if app_limited { 2 * RTT } else { RTT };
            let now = Instant::from_secs(100) + Duration::from_millis(u64::from(ms));
            let sample = RateSample {
                delivered: acked,
                acked,
                prior_delivered: sender.delivered,
                span_delivered: u64::from(acked),
                rate: (acked != 0).then(|| u64::from(acked) * 1000 / interval.as_millis() as u64),
                interval,
                rtt: (acked != 0).then_some(RTT),
                app_limited,
                prior_in_flight: sender.in_flight + acked,
                ..RateSample::default()
            };
            sender.delivered += u64::from(acked);
            cc.on_ack(now, &sample, &sender);
            let mode = match cc.mode {
                Mode::Startup => "STARTUP",
                Mode::Drain => "DRAIN",
                Mode::ProbeBandwidth { .. } => "PROBE_BW",
                Mode::ProbeRtt { .. } => "PROBE_RTT",
            };
            assert_eq!(
                (
                    cc.window(),
                    cc.slow_start_threshold(),
                    cc.pacing_rate(),
                    mode
                ),
                (window, threshold, Some(pacing), expected_mode),
                "after {ms} ms",
            );
        }
    }

    #[test]
    fn policer_uses_two_loss_intervals_and_reprobes_after_48_rounds() {
        let mut sender = sender();
        let mut policer = Policer::default();
        for round in 0..=8 {
            let now = Instant::from_millis(100 * round);
            sender.delivered = round * 1000;
            sender.lost = (round / 4) * 1000;
            assert!(!policer.observe(now, &sender, round % 4 == 0, false, true, true));
            if round < 8 {
                assert_eq!(policer.selected, None);
            }
        }
        assert_eq!(policer.selected, Some(10_000.0));
        for round in 1..=48 {
            let now = Instant::from_millis(800 + 100 * round);
            assert_eq!(
                policer.observe(now, &sender, false, false, true, true),
                round == 48
            );
        }
        assert_eq!(policer.selected, None);
    }

    #[test]
    fn recovery_conserves_the_first_round_and_restores_window() {
        let mut cc = Bbr::new(1000);
        let mut sender = sender();
        sender.in_flight = 5000;
        let now = Instant::from_millis(100);
        cc.on_congestion(now, CongestionEvent::Loss, &sender);
        sender.delivered = 1000;
        let ack = RateSample {
            delivered: 1000,
            acked: 1000,
            lost: 1000,
            ..RateSample::default()
        };
        cc.on_ack(now, &ack, &sender);
        assert_eq!(cc.window(), 6000);
        cc.on_recovered(now, true);
        assert_eq!(cc.window(), 10_000);
        cc.on_congestion(now, CongestionEvent::Timeout { repeated: false }, &sender);
        assert_eq!(cc.window(), 1000);
        cc.on_congestion(now, CongestionEvent::Timeout { repeated: true }, &sender);
        assert_eq!(cc.window(), 6000);
        cc.on_recovered(now, false);
        assert_eq!(cc.window(), 10_000);
    }
}
