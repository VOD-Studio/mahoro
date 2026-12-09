//! The BBR controller and profiles selected by Mihomo's `bbr` and `bbr_meta_v2`.

use std::{any::Any, sync::Arc};

use rand::RngExt;

use crate::{Duration, Instant, connection::RttEstimator};

use super::{
    Controller, ControllerFactory, ControllerMetrics, Pacing, TrackedPacket, meta_pacer::MetaPacer,
};

mod sampler;
use sampler::{Sampler, SendState, WindowedMax};

const INITIAL_MTU: u16 = 1280;
const MAX_PACKET_BUFFER: u64 = 1452;
const MIN_WINDOW_PACKETS: u64 = 4;
const MAX_WINDOW_PACKETS: u64 = 20_000;
const DEFAULT_RTT: Duration = Duration::from_millis(100);
const MIN_RTT_LIFETIME: Duration = Duration::from_secs(10);
const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
const PACING_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

/// Tuning profile for the Mihomo BBR Meta v2 sender.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum BbrProfile {
    /// Earlier startup exit and protection against ACK compression.
    Conservative,
    /// Default startup and probing gains.
    #[default]
    Standard,
    /// Longer startup and allowance for ACK aggregation while ramping up.
    Aggressive,
}

impl BbrProfile {
    /// Parse the profile names accepted by Mihomo. Unknown names use the standard profile.
    pub fn from_name(name: &str) -> Self {
        match name {
            "conservative" => Self::Conservative,
            "aggressive" => Self::Aggressive,
            _ => Self::Standard,
        }
    }

    fn gains(self) -> Gains {
        match self {
            Self::Conservative => Gains {
                startup_rate: 2.25,
                startup_window: 1.75,
                probe_window: 1.75,
                startup_rounds: 2,
            },
            Self::Standard => Gains {
                startup_rate: 2.885,
                startup_window: 2.0,
                probe_window: 2.0,
                startup_rounds: 3,
            },
            Self::Aggressive => Gains {
                startup_rate: 3.0,
                startup_window: 2.25,
                probe_window: 2.5,
                startup_rounds: 4,
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Gains {
    startup_rate: f64,
    startup_window: f64,
    probe_window: f64,
    startup_rounds: u8,
}

/// Factory for the Mihomo BBR Meta v2 controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaBbrV2Config {
    cwnd: u64,
    profile: BbrProfile,
}

impl MetaBbrV2Config {
    /// Set the initial window in packets. Zero uses the reference default of 32.
    pub fn new(cwnd: i64, profile: BbrProfile) -> Self {
        let cwnd = if cwnd == 0 { 32 } else { cwnd.max(0) as u64 };
        Self { cwnd, profile }
    }
}

impl ControllerFactory for MetaBbrV2Config {
    fn build(self: Arc<Self>, _: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(MetaBbrV2::new(*self, current_mtu))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Startup,
    Drain,
    ProbeBandwidth,
    ProbeRtt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recovery {
    None,
    Conservation,
    Growth,
}

#[derive(Debug, Clone)]
struct MetaBbrV2 {
    config: MetaBbrV2Config,
    gains: Gains,
    sampler: Sampler,
    pacer: MetaPacer,
    mtu: u16,
    mode: Mode,
    recovery: Recovery,
    recovery_end: Option<u64>,
    window: u64,
    recovery_window: u64,
    pacing_rate: u64,
    pacing_gain: f64,
    window_gain: f64,
    cycle: Option<(usize, Instant)>,
    round: u64,
    round_end: Option<u64>,
    last_sent: Option<u64>,
    min_rtt: Option<(Duration, Instant)>,
    path_min_rtt: Option<Duration>,
    probe_rtt: Option<(Instant, bool)>,
    exiting_quiescence: bool,
    bandwidth: WindowedMax<u64>,
    full_bandwidth: bool,
    last_round_bandwidth: u64,
    rounds_without_growth: u8,
    loss_events: u64,
    lost_this_round: u64,
    lost_during_overshoot: u64,
    detect_overshoot: bool,
    last_sample_app_limited: bool,
    saw_non_app_limited_sample: bool,
    acks: Vec<(TrackedPacket, u64)>,
    losses: Vec<(TrackedPacket, u64)>,
}

impl MetaBbrV2 {
    fn new(config: MetaBbrV2Config, mtu: u16) -> Self {
        let gains = config.profile.gains();
        let conservative = config.profile == BbrProfile::Conservative;
        Self {
            config,
            gains,
            sampler: Sampler::new(conservative),
            pacer: MetaPacer::new(INITIAL_MTU),
            mtu,
            mode: Mode::Startup,
            recovery: Recovery::None,
            recovery_end: None,
            window: config.cwnd.saturating_mul(u64::from(mtu)),
            recovery_window: MAX_WINDOW_PACKETS * u64::from(mtu),
            pacing_rate: 0,
            pacing_gain: gains.startup_rate,
            window_gain: gains.startup_window,
            cycle: None,
            round: 0,
            round_end: None,
            last_sent: None,
            min_rtt: None,
            path_min_rtt: None,
            probe_rtt: None,
            exiting_quiescence: false,
            bandwidth: WindowedMax::default(),
            full_bandwidth: false,
            last_round_bandwidth: 0,
            rounds_without_growth: 0,
            loss_events: 0,
            lost_this_round: 0,
            lost_during_overshoot: 0,
            detect_overshoot: conservative,
            last_sample_app_limited: false,
            saw_non_app_limited_sample: false,
            acks: Vec::new(),
            losses: Vec::new(),
        }
    }

    fn mtu(&self) -> u64 {
        self.mtu.into()
    }

    fn minimum_window(&self) -> u64 {
        MIN_WINDOW_PACKETS * self.mtu()
    }

    fn min_rtt(&self) -> Duration {
        self.min_rtt
            .map(|(rtt, _)| rtt)
            .or(self.path_min_rtt)
            .unwrap_or(DEFAULT_RTT)
    }

    fn target_window(&self, gain: f64) -> u64 {
        let bdp = bytes_at_rate(self.bandwidth.best(), self.min_rtt());
        let window = (gain * bdp as f64) as i64;
        let target = if window == 0 {
            (gain * self.initial_window() as f64) as u64
        } else {
            window.max(0) as u64
        };
        target.max(self.minimum_window())
    }

    fn pacing_bits_per_second(&self) -> u64 {
        if self.pacing_rate == 0 {
            (self.gains.startup_rate
                * bandwidth_from_delta(self.initial_window(), self.min_rtt()) as f64)
                as u64
        } else {
            self.pacing_rate
        }
    }

    fn pacing_bytes_per_second(&self) -> u64 {
        ((self.pacing_bits_per_second() as f64 / 8.0) as u64).max(65_536)
    }

    fn start_probe_bandwidth(&mut self, now: Instant) {
        let mut offset = rand::rng().random_range(0..10_000) % (PACING_GAINS.len() - 1);
        // High gain can start a cycle, followed by low gain. Low gain cannot start one.
        if offset >= 1 {
            offset += 1;
        }
        self.mode = Mode::ProbeBandwidth;
        self.window_gain = self.gains.probe_window;
        self.pacing_gain = PACING_GAINS[offset];
        self.cycle = Some((offset, now));
    }

    fn update_gain_cycle(&mut self, now: Instant, prior: u64, in_flight: u64, has_loss: bool) {
        let Some((offset, start)) = self.cycle else {
            return;
        };
        let mut advance = now > start + self.min_rtt();
        if self.pacing_gain > 1.0 && !has_loss && prior < self.target_window(self.pacing_gain) {
            advance = false;
        }
        if self.pacing_gain < 1.0 && in_flight <= self.target_window(1.0) {
            advance = true;
        }
        if advance {
            let offset = (offset + 1) % PACING_GAINS.len();
            let gain = PACING_GAINS[offset];
            self.cycle = Some((offset, now));
            let still_draining = self.config.profile == BbrProfile::Conservative
                && self.pacing_gain < 1.0
                && gain == 1.0
                && in_flight > self.target_window(1.0);
            if !still_draining {
                self.pacing_gain = gain;
            }
        }
    }

    fn update_startup_growth(&mut self, last: Option<SendState>) {
        if self.last_sample_app_limited {
            return;
        }
        let bandwidth = self.bandwidth.best();
        if bandwidth >= (self.last_round_bandwidth as f64 * 1.25) as u64 {
            self.last_round_bandwidth = bandwidth;
            self.rounds_without_growth = 0;
            if self.config.profile == BbrProfile::Aggressive {
                self.sampler.reset_ack_height(self.round);
            }
        } else {
            self.rounds_without_growth += 1;
            let excessive_loss = self.loss_events >= 8
                && last.is_some_and(|state| {
                    state.in_flight != 0
                        && self.lost_this_round > (state.in_flight as f64 * 0.02) as u64
                });
            self.full_bandwidth =
                self.rounds_without_growth >= self.gains.startup_rounds || excessive_loss;
        }
    }

    fn update_rtt_probe(&mut self, now: Instant, in_flight: u64, round_start: bool, expired: bool) {
        if expired && !self.exiting_quiescence && self.mode != Mode::ProbeRtt {
            self.mode = Mode::ProbeRtt;
            self.pacing_gain = 1.0;
            self.probe_rtt = None;
        }
        self.exiting_quiescence = false;

        if self.mode != Mode::ProbeRtt {
            return;
        }
        self.sampler.mark_app_limited(self.last_sent);
        if let Some((deadline, round_passed)) = &mut self.probe_rtt {
            *round_passed |= round_start;
            if now >= *deadline && *round_passed {
                if let Some((_, measured)) = &mut self.min_rtt {
                    *measured = now;
                }
                if self.full_bandwidth {
                    self.start_probe_bandwidth(now);
                } else {
                    self.mode = Mode::Startup;
                    self.pacing_gain = self.gains.startup_rate;
                    self.window_gain = self.gains.startup_window;
                }
            }
        } else if in_flight < self.minimum_window() + MAX_PACKET_BUFFER {
            self.probe_rtt = Some((now + PROBE_RTT_DURATION, false));
        }
    }

    fn update_recovery(&mut self, last_ack: u64, has_loss: bool, round_start: bool) {
        if !self.full_bandwidth {
            return;
        }
        if has_loss {
            self.recovery_end = self.last_sent;
        }
        match self.recovery {
            Recovery::None if has_loss => {
                self.recovery = Recovery::Conservation;
                self.recovery_window = 0;
                self.round_end = self.last_sent;
            }
            Recovery::Conservation | Recovery::Growth => {
                if round_start {
                    self.recovery = Recovery::Growth;
                }
                if !has_loss && self.recovery_end.is_none_or(|end| last_ack > end) {
                    self.recovery = Recovery::None;
                }
            }
            Recovery::None => {}
        }
    }

    fn update_pacing_rate(&mut self, bytes_lost: u64) {
        let bandwidth = self.bandwidth.best();
        if bandwidth == 0 {
            return;
        }
        let target = (self.pacing_gain * bandwidth as f64) as u64;
        if self.full_bandwidth {
            self.pacing_rate = target;
            return;
        }
        let minimum = self
            .path_min_rtt
            .map(|rtt| bandwidth_from_delta(self.initial_window(), rtt));
        if self.pacing_rate == 0
            && let Some(minimum) = minimum
        {
            self.pacing_rate = minimum;
            return;
        }
        if self.detect_overshoot {
            self.lost_during_overshoot += bytes_lost;
            if self.pacing_rate > target
                && self.lost_during_overshoot != 0
                && (self.saw_non_app_limited_sample
                    || self.lost_during_overshoot > self.initial_window())
            {
                self.pacing_rate = target.max(minimum.unwrap_or(0));
                self.lost_during_overshoot = 0;
                self.detect_overshoot = false;
            }
        }
        self.pacing_rate = self.pacing_rate.max(target);
    }

    fn update_windows(&mut self, acked: u64, lost: u64, in_flight: u64, extra_acked: u64) {
        if self.mode != Mode::ProbeRtt {
            let target = self.target_window(self.window_gain);
            if self.full_bandwidth {
                self.window = (target + self.sampler.ack_height()).min(self.window + acked);
            } else {
                let allowance = if self.config.profile == BbrProfile::Aggressive {
                    extra_acked
                } else {
                    0
                };
                if self.window < target + allowance
                    || self.sampler.delivered < self.initial_window()
                {
                    self.window += acked;
                }
            }
            self.window = self
                .window
                .clamp(self.minimum_window(), MAX_WINDOW_PACKETS * self.mtu());
        }

        if self.recovery == Recovery::None {
            return;
        }
        let required = (in_flight + acked).max(self.minimum_window());
        if self.recovery_window == 0 {
            self.recovery_window = required;
        } else {
            let remaining = self.recovery_window.checked_sub(lost).unwrap_or(self.mtu());
            let bonus = if self.recovery == Recovery::Growth {
                acked
            } else {
                0
            };
            self.recovery_window = required.max(remaining + bonus);
        }
    }
}

impl Controller for MetaBbrV2 {
    fn on_tracked_send(&mut self, now: Instant, packet: TrackedPacket, in_flight: u64, bytes: u64) {
        self.last_sent = Some(packet.number);
        self.exiting_quiescence |= in_flight == 0;
        if bytes != 0 {
            self.sampler.sent(now, packet, in_flight, bytes);
        }
    }

    fn on_tracked_ack(&mut self, packet: TrackedPacket, bytes: u64) {
        self.acks.push((packet, bytes));
    }

    fn on_tracked_loss(&mut self, packet: TrackedPacket, bytes: u64) {
        self.losses.push((packet, bytes));
    }

    fn on_tracking_reset(&mut self, space: u8) {
        self.sampler.reset_space(space);
    }

    fn on_path_takeover(&mut self, rtt: &RttEstimator) {
        self.path_min_rtt = rtt
            .smoothed()
            .map(|_| rtt.min())
            .filter(|rtt| !rtt.is_zero());
    }

    fn on_recovery_batch(&mut self, now: Instant, prior: u64, rtt: &RttEstimator) {
        self.on_path_takeover(rtt);
        if prior < self.target_window(1.0) {
            self.sampler.mark_app_limited(self.last_sent);
        }

        let mut round_start = false;
        let has_loss = !self.losses.is_empty();
        let lost_bytes: u64 = self.losses.iter().map(|(_, bytes)| *bytes).sum();
        let acked_bytes: u64 = self.acks.iter().map(|(_, bytes)| *bytes).sum();
        let in_flight = prior.saturating_sub(acked_bytes + lost_bytes);

        if let Some((last_ack, _)) = self.acks.last() {
            round_start = self.round_end.is_none_or(|end| last_ack.number > end);
            if round_start {
                self.round += 1;
                self.round_end = self.last_sent;
            }
            self.update_recovery(last_ack.number, has_loss, round_start);
        }

        let sample = self.sampler.event(
            now,
            &self.acks,
            &self.losses,
            self.round,
            self.bandwidth.best(),
        );
        self.acks.clear();
        self.losses.clear();
        if let Some(last) = sample.last {
            self.last_sample_app_limited = last.app_limited;
            self.saw_non_app_limited_sample |= !last.app_limited;
        }
        if sample.acked != 0 && (!sample.app_limited || sample.bandwidth > self.bandwidth.best()) {
            self.bandwidth
                .update(sample.bandwidth, self.round, |value| value);
        }

        let mut expired = false;
        if let Some(rtt) = sample.rtt {
            expired = self
                .min_rtt
                .is_some_and(|(_, measured)| now > measured + MIN_RTT_LIFETIME);
            if expired || self.min_rtt.is_none_or(|(old, _)| rtt < old) {
                self.min_rtt = Some((rtt, now));
            }
        }
        if has_loss {
            self.loss_events += 1;
            self.lost_this_round += lost_bytes;
        }
        if self.mode == Mode::ProbeBandwidth {
            self.update_gain_cycle(now, prior, in_flight, has_loss);
        }
        if round_start && !self.full_bandwidth {
            self.update_startup_growth(sample.last);
        }
        if self.mode == Mode::Startup && self.full_bandwidth {
            self.mode = Mode::Drain;
            self.pacing_gain = 1.0 / self.gains.startup_rate;
            self.window_gain = self.gains.startup_window;
        }
        if self.mode == Mode::Drain && in_flight <= self.target_window(1.0) {
            self.start_probe_bandwidth(now);
        }
        self.update_rtt_probe(now, in_flight, round_start, expired);
        self.update_pacing_rate(lost_bytes);
        self.update_windows(sample.acked, lost_bytes, in_flight, sample.extra_acked);
        if round_start {
            self.loss_events = 0;
            self.lost_this_round = 0;
        }
    }

    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: bool, _: u64) {}

    fn can_send(&self, in_flight: u64, pending: u64, _: u64) -> bool {
        in_flight + pending < self.window()
    }

    fn pacing(&self, now: Instant, pending: u64, datagram_size: u64) -> Pacing {
        self.pacer.pacing(
            now,
            pending + datagram_size.max(self.mtu()),
            self.pacing_bytes_per_second(),
        )
    }

    fn on_paced_transmit(&mut self, now: Instant, bytes: u64) {
        self.pacer.sent(now, bytes, self.pacing_bytes_per_second());
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        let old_minimum = self.minimum_window();
        let old_initial = self.initial_window();
        self.mtu = mtu;
        self.pacer.update_mtu(mtu);
        let maximum = MAX_WINDOW_PACKETS * self.mtu();
        self.window = if self.window == old_minimum {
            self.minimum_window()
        } else if self.window == old_initial {
            self.initial_window()
        } else {
            self.window.clamp(self.minimum_window(), maximum)
        };
        self.recovery_window = self.recovery_window.clamp(self.minimum_window(), maximum);
    }

    fn window(&self) -> u64 {
        if self.mode == Mode::ProbeRtt {
            self.minimum_window()
        } else if self.recovery == Recovery::None {
            self.window
        } else {
            self.window.min(self.recovery_window)
        }
    }

    fn initial_window(&self) -> u64 {
        self.config.cwnd.saturating_mul(self.mtu())
    }

    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            pacing_rate: Some(self.pacing_bytes_per_second().saturating_mul(8)),
            bandwidth_estimate: Some(self.bandwidth.best()),
            ..ControllerMetrics::default()
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

fn bandwidth_from_delta(bytes: u64, delta: Duration) -> u64 {
    (bytes.wrapping_mul(1_000_000_000) / delta.as_nanos() as u64).wrapping_mul(8)
}

fn bytes_at_rate(bits_per_second: u64, delta: Duration) -> i64 {
    let bit_nanos = (bits_per_second as i64).wrapping_mul(delta.as_nanos() as i64);
    bit_nanos / 8_000_000_000
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::SpaceId;

    #[test]
    fn matches_pinned_mihomo_profiles() {
        let start = Instant::now();
        let mut rtt = RttEstimator::new(DEFAULT_RTT);
        rtt.update(Duration::ZERO, Duration::from_millis(20));
        let input = include_str!("../../../../rust/app-cases/fixtures/shadowquic-bbr-v2-trace.txt");
        let number = |value: &str| value.parse::<u64>().unwrap();
        let now = |micros| start + Duration::from_micros(number(micros));
        let id = |packet: &str| TrackedPacket::new(SpaceId::Data, number(packet));
        let numbers = |list: &str| {
            list.split(',')
                .filter(|&entry| entry != "-")
                .map(id)
                .collect::<Vec<_>>()
        };

        let mut sender = MetaBbrV2::new(MetaBbrV2Config::new(0, BbrProfile::Standard), INITIAL_MTU);
        let mut checks = 0;
        for line in input.lines() {
            let parts: Vec<_> = line.split_ascii_whitespace().collect();
            match parts.as_slice() {
                ["start", profile, cwnd] => {
                    let cwnd = if *cwnd == "32" {
                        0
                    } else {
                        number(cwnd) as i64
                    };
                    sender = MetaBbrV2::new(
                        MetaBbrV2Config::new(cwnd, BbrProfile::from_name(profile)),
                        INITIAL_MTU,
                    );
                    sender.on_path_takeover(&rtt);
                }
                ["send", at, packet, in_flight, bytes] => {
                    sender.on_paced_transmit(now(at), number(bytes));
                    sender.on_tracked_send(now(at), id(packet), number(in_flight), number(bytes));
                }
                ["feedback", at, in_flight, acks, losses] => {
                    for packet in numbers(acks) {
                        sender.on_tracked_ack(packet, u64::from(INITIAL_MTU));
                    }
                    for packet in numbers(losses) {
                        sender.on_tracked_loss(packet, u64::from(INITIAL_MTU));
                    }
                    sender.on_recovery_batch(now(at), number(in_flight), &rtt);
                }
                ["mtu", mtu] => sender.on_mtu_update(mtu.parse().unwrap()),
                ["check", at, cwnd, pacing, startup, recovery, ready, wait] => {
                    let at = now(at);
                    let (is_ready, wait_ns) = match sender.pacing(at, 0, sender.mtu()) {
                        Pacing::Ready => (true, 0),
                        Pacing::WaitUntil(deadline) => (false, (deadline - at).as_nanos()),
                        Pacing::Default => panic!("BBR Meta v2 must supply its own pacing"),
                    };
                    assert_eq!(
                        (
                            sender.window(),
                            sender.pacing_bits_per_second(),
                            sender.mode == Mode::Startup,
                            sender.recovery != Recovery::None,
                            is_ready,
                            wait_ns
                        ),
                        (
                            number(cwnd),
                            number(pacing),
                            *startup == "true",
                            *recovery == "true",
                            *ready == "true",
                            u128::from(number(wait))
                        ),
                        "{:?} cwnd={} {line}",
                        sender.config.profile,
                        sender.config.cwnd,
                    );
                    checks += 1;
                }
                _ => panic!("invalid BBR Meta v2 trace row {line}"),
            }
        }
        assert_eq!(checks, 120);
    }
}
