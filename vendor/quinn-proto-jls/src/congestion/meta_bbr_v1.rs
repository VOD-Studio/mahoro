//! The pinned Mihomo `bbr_meta_v1` QUIC controller, including its window-based pacer.

use std::{any::Any, sync::Arc};

use rustc_hash::FxHashMap;

use crate::{Duration, Instant, connection::RttEstimator};

use super::{Controller, ControllerFactory, ControllerMetrics, Pacing, TrackedPacket};

const CONFIG_PACKET_SIZE: u64 = 1280;
const MAX_WINDOW_PACKETS: u64 = 10_000;
const DEFAULT_RTT: Duration = Duration::from_millis(100);
const MIN_RTT_LIFETIME: Duration = Duration::from_secs(10);
const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
const PACING_DELAY: Duration = Duration::from_millis(1);
const NANOS_PER_SECOND: u64 = 1_000_000_000;

/// Builds the controller selected by Mihomo's `bbr_meta_v1` option.
#[derive(Debug, Clone)]
pub struct MetaBbrV1Config {
    initial_window: u64,
}

impl MetaBbrV1Config {
    /// Set the initial window in 1280-byte packets. Zero selects Mihomo's default of 32.
    pub fn new(cwnd: i64) -> Self {
        let packets = if cwnd == 0 { 32 } else { cwnd.max(0) as u64 };
        Self {
            initial_window: packets.saturating_mul(CONFIG_PACKET_SIZE),
        }
    }
}

impl ControllerFactory for MetaBbrV1Config {
    fn build(self: Arc<Self>, _: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(MetaBbrV1::new(self.initial_window, current_mtu))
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
struct MetaBbrV1 {
    initial_window: u64,
    congestion_window: u64,
    mtu: u64,
    pacing_mtu: u64,
    smoothed_rtt: Option<Duration>,
    mode: Mode,
    window_gain: f64,
    round: u64,
    round_end: u64,
    last_sent: u64,
    full_bandwidth: bool,
    last_round_bandwidth: u64,
    rounds_without_growth: u8,
    min_rtt: Option<(Duration, Instant)>,
    probe_rtt_end: Option<Instant>,
    probe_rtt_round_passed: bool,
    exiting_quiescence: bool,
    recovery: Recovery,
    recovery_end: u64,
    recovery_window: u64,
    sampler: BandwidthSampler,
    ack_epoch: Option<(Instant, i64)>,
    max_ack_height: WindowedMax,
    max_sample_bandwidth: WindowedMax,
    acked: Vec<TrackedPacket>,
    lost_bytes: u64,
    pacing_budget: Option<(Instant, u64)>,
}

impl MetaBbrV1 {
    fn new(initial_window: u64, mtu: u16) -> Self {
        Self {
            initial_window,
            congestion_window: initial_window,
            mtu: mtu.into(),
            pacing_mtu: 1252,
            smoothed_rtt: None,
            mode: Mode::Startup,
            window_gain: 1.0,
            round: 0,
            round_end: 0,
            last_sent: 0,
            full_bandwidth: false,
            last_round_bandwidth: 0,
            rounds_without_growth: 0,
            min_rtt: None,
            probe_rtt_end: None,
            probe_rtt_round_passed: false,
            exiting_quiescence: false,
            recovery: Recovery::None,
            recovery_end: 0,
            recovery_window: CONFIG_PACKET_SIZE * MAX_WINDOW_PACKETS,
            sampler: BandwidthSampler::default(),
            ack_epoch: None,
            max_ack_height: WindowedMax::default(),
            max_sample_bandwidth: WindowedMax::default(),
            acked: Vec::new(),
            lost_bytes: 0,
            pacing_budget: None,
        }
    }

    fn minimum_window(&self) -> u64 {
        // This controller uses the initial window in bytes in its MTU multiplier.
        self.initial_window.saturating_mul(self.mtu)
    }

    fn bandwidth(&self) -> u64 {
        // The pinned sender estimates the pacing rate from cwnd and SRTT. The delivery
        // samples still feed its minimum RTT, ACK aggregation and startup decisions.
        self.smoothed_rtt
            .filter(|rtt| !rtt.is_zero())
            .map_or(u64::MAX, |rtt| bandwidth_from_delta(self.window(), rtt))
    }

    fn target_window(&self, gain: f64) -> u64 {
        let rtt = self.min_rtt.map_or(DEFAULT_RTT, |(rtt, _)| rtt);
        let bdp = nanos(rtt).wrapping_mul(self.bandwidth()) as i64;
        let target = (gain * bdp as f64) as i64;
        let target = if target == 0 {
            (gain * self.initial_window as f64) as i64
        } else {
            target
        };
        (target.max(0) as u64).max(self.minimum_window())
    }

    fn update_ack_height(&mut self, now: Instant, bytes: u64) {
        let (start, epoch_bytes) = self.ack_epoch.get_or_insert((now, 0));
        // Match the signed duration multiplication in the reference ACK-height filter.
        let expected = self
            .max_sample_bandwidth
            .get()
            .wrapping_mul(nanos(now.saturating_duration_since(*start)) as i64);
        if *epoch_bytes <= expected {
            *start = now;
            *epoch_bytes = bytes as i64;
        } else {
            *epoch_bytes = epoch_bytes.wrapping_add(bytes as i64);
            self.max_ack_height
                .update(self.round, epoch_bytes.wrapping_sub(expected));
        }
    }

    fn update_recovery(&mut self, round_start: bool, has_loss: bool) {
        if !has_loss {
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
                if !has_loss && self.last_sent > self.recovery_end {
                    self.recovery = Recovery::None;
                }
            }
            Recovery::None => {}
        }
    }

    fn update_mode(
        &mut self,
        now: Instant,
        flight: u64,
        round_start: bool,
        expired_rtt: bool,
        app_limited: bool,
    ) {
        if round_start && !self.full_bandwidth && !app_limited {
            let estimate = self.bandwidth();
            if estimate >= (self.last_round_bandwidth as f64 * 1.25) as u64 {
                self.last_round_bandwidth = estimate;
                self.rounds_without_growth = 0;
            } else {
                self.rounds_without_growth += 1;
                self.full_bandwidth = self.rounds_without_growth >= 3;
            }
        }
        if self.mode == Mode::Startup && self.full_bandwidth {
            self.mode = Mode::Drain;
            self.window_gain = 2.77;
        }
        if self.mode == Mode::Drain && flight <= self.target_window(1.0) {
            self.mode = Mode::ProbeBandwidth;
            self.window_gain = 2.0;
        }
        if expired_rtt && self.mode != Mode::ProbeRtt && !self.exiting_quiescence {
            self.mode = Mode::ProbeRtt;
            self.probe_rtt_end = None;
        }
        self.exiting_quiescence = false;
        if self.mode == Mode::ProbeRtt {
            self.sampler.app_limited_until = Some(self.last_sent);
            if let Some(end) = self.probe_rtt_end {
                self.probe_rtt_round_passed |= round_start;
                if now >= end && self.probe_rtt_round_passed {
                    if let Some((_, measured)) = &mut self.min_rtt {
                        *measured = now;
                    }
                    (self.mode, self.window_gain) = if self.full_bandwidth {
                        (Mode::ProbeBandwidth, 2.0)
                    } else {
                        (Mode::Startup, 2.77)
                    };
                }
            } else if flight < self.minimum_window().saturating_add(self.mtu) {
                self.probe_rtt_end = Some(now + PROBE_RTT_DURATION);
                self.probe_rtt_round_passed = false;
            }
        }
    }

    fn update_window(&mut self, bytes: u64, lost: u64, flight: u64) {
        if self.mode != Mode::ProbeRtt {
            let target = self.target_window(self.window_gain);
            if self.full_bandwidth {
                let target = target.saturating_add_signed(self.max_ack_height.get());
                self.congestion_window = target.min(self.congestion_window.saturating_add(bytes));
            } else if self.congestion_window < target
                || self.sampler.delivered < self.initial_window
            {
                self.congestion_window = self.congestion_window.saturating_add(bytes);
            }
            self.congestion_window = self
                .congestion_window
                .max(self.minimum_window())
                .min(MAX_WINDOW_PACKETS * self.mtu);
        }

        if self.recovery == Recovery::None {
            return;
        }
        let required = flight.saturating_add(bytes).max(self.minimum_window());
        if self.recovery_window == 0 {
            self.recovery_window = required;
        } else {
            let remaining = self.recovery_window.checked_sub(lost).unwrap_or(self.mtu);
            let bonus = if self.recovery == Recovery::Growth {
                bytes
            } else {
                0
            };
            self.recovery_window = required.max(remaining.saturating_add(bonus));
        }
    }

    fn pacing_rate(&self) -> u64 {
        (self.bandwidth() / 8) * 5 / 4
    }

    fn pacing_budget(&self, now: Instant) -> u64 {
        let rate = self.pacing_rate();
        let cap = ((rate.wrapping_mul(nanos(2 * PACING_DELAY)) as i64 / NANOS_PER_SECOND as i64)
            .max(0) as u64)
            .max(10 * self.pacing_mtu);
        let Some((last, budget)) = self.pacing_budget else {
            return cap;
        };
        let elapsed = nanos(now.saturating_duration_since(last));
        let refill = rate.wrapping_mul(elapsed) as i64 / NANOS_PER_SECOND as i64;
        budget.saturating_add_signed(refill).min(cap)
    }
}

impl Controller for MetaBbrV1 {
    fn on_tracked_send(&mut self, now: Instant, packet: TrackedPacket, flight: u64, bytes: u64) {
        self.last_sent = packet.number;
        if flight == 0 && self.sampler.app_limited_until.is_some() {
            self.exiting_quiescence = true;
        }
        self.ack_epoch.get_or_insert((now, 0));
        if bytes != 0 {
            self.sampler.sent(now, packet, flight, bytes);
        }
    }

    fn on_tracked_ack(&mut self, packet: TrackedPacket, _: u64) {
        self.acked.push(packet);
    }

    fn on_tracked_loss(&mut self, packet: TrackedPacket, bytes: u64) {
        self.sampler.outstanding.remove(&packet);
        self.lost_bytes += bytes;
    }

    fn on_tracking_reset(&mut self, space: u8) {
        self.sampler
            .outstanding
            .retain(|packet, _| packet.space != space);
    }

    fn on_path_takeover(&mut self, rtt: &RttEstimator) {
        self.smoothed_rtt = rtt.smoothed();
    }

    fn on_recovery_batch(&mut self, now: Instant, flight: u64, rtt: &RttEstimator) {
        self.smoothed_rtt = rtt.smoothed();
        let mut round_start = false;
        let mut app_limited = false;
        let mut expired = false;
        let start_delivered = self.sampler.delivered;
        let lost = std::mem::take(&mut self.lost_bytes);
        if let Some(last) = self.acked.last() {
            round_start = self.round_end == 0 || self.round_end < last.number;
            if round_start {
                self.round += 1;
                self.round_end = last.number;
            }

            let mut minimum = Duration::MAX;
            let bandwidth = self.bandwidth();
            for packet in self.acked.drain(..) {
                let sample = self.sampler.acknowledged(now, packet);
                app_limited = sample.app_limited;
                if !sample.rtt.is_zero() {
                    minimum = minimum.min(sample.rtt);
                }
                if !sample.app_limited || sample.bandwidth > bandwidth {
                    self.max_sample_bandwidth
                        .update(self.round, sample.bandwidth as i64);
                }
            }
            if minimum != Duration::MAX {
                expired = self
                    .min_rtt
                    .is_some_and(|(_, measured)| now > measured + MIN_RTT_LIFETIME);
                if expired || self.min_rtt.is_none_or(|(rtt, _)| minimum < rtt) {
                    self.min_rtt = Some((minimum, now));
                }
            }
            self.update_recovery(round_start, lost != 0);
            self.update_ack_height(now, self.sampler.delivered - start_delivered);
        }
        self.update_mode(now, flight, round_start, expired, app_limited);
        self.update_window(self.sampler.delivered - start_delivered, lost, flight);
    }

    fn can_send(&self, flight: u64, pending: u64, _: u64) -> bool {
        flight + pending < self.window()
    }

    fn pacing(&self, now: Instant, pending: u64, _: u64) -> Pacing {
        let need = pending + self.mtu;
        if self.pacing_budget(now) >= need {
            return Pacing::Ready;
        }
        let Some((sent, budget)) = self.pacing_budget else {
            return Pacing::WaitUntil(now + PACING_DELAY);
        };
        let rate = self.pacing_rate().max(1);
        let missing = (pending + self.pacing_mtu).saturating_sub(budget);
        let wait_ns =
            (u128::from(missing) * u128::from(NANOS_PER_SECOND)).div_ceil(u128::from(rate));
        let wait = PACING_DELAY.max(Duration::from_nanos(wait_ns as u64));
        let deadline = sent + wait;
        Pacing::WaitUntil(if deadline > now {
            deadline
        } else {
            now + PACING_DELAY
        })
    }

    fn on_paced_transmit(&mut self, now: Instant, bytes: u64) {
        self.pacing_budget = Some((now, self.pacing_budget(now).saturating_sub(bytes)));
    }

    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: bool, _: u64) {}

    fn on_mtu_update(&mut self, mtu: u16) {
        let was_minimum = self.congestion_window == self.minimum_window();
        self.mtu = mtu.into();
        self.pacing_mtu = mtu.into();
        if was_minimum {
            self.congestion_window = self.minimum_window();
        }
    }

    fn window(&self) -> u64 {
        if self.mode == Mode::ProbeRtt {
            self.minimum_window()
        } else if self.recovery == Recovery::None {
            self.congestion_window
        } else {
            self.congestion_window.min(self.recovery_window)
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            pacing_rate: Some(self.pacing_rate().saturating_mul(8)),
            bandwidth_estimate: self.smoothed_rtt.map(|_| self.bandwidth()),
            ..ControllerMetrics::default()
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

#[derive(Default, Debug, Clone)]
struct BandwidthSampler {
    sent: u64,
    delivered: u64,
    last_delivery: Option<Delivery>,
    outstanding: FxHashMap<TrackedPacket, Sent>,
    app_limited_until: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
struct Delivery {
    sent: u64,
    send_time: Instant,
    ack_time: Instant,
}

#[derive(Debug, Clone, Copy)]
struct Sent {
    time: Instant,
    size: u64,
    total_sent: u64,
    delivered: u64,
    baseline: Option<Delivery>,
    app_limited: bool,
}

#[derive(Default)]
struct Sample {
    bandwidth: u64,
    rtt: Duration,
    app_limited: bool,
}

impl BandwidthSampler {
    fn sent(&mut self, now: Instant, packet: TrackedPacket, flight: u64, bytes: u64) {
        self.sent += bytes;
        if flight == 0 {
            self.last_delivery = Some(Delivery {
                sent: self.sent,
                send_time: now,
                ack_time: now,
            });
        }
        self.outstanding.insert(
            packet,
            Sent {
                time: now,
                size: bytes,
                total_sent: self.sent,
                delivered: self.delivered,
                baseline: self.last_delivery,
                app_limited: self.app_limited_until.is_some(),
            },
        );
    }

    fn acknowledged(&mut self, now: Instant, packet: TrackedPacket) -> Sample {
        let Some(sent) = self.outstanding.remove(&packet) else {
            return Sample::default();
        };
        self.delivered += sent.size;
        self.last_delivery = Some(Delivery {
            sent: sent.total_sent,
            send_time: sent.time,
            ack_time: now,
        });
        if self
            .app_limited_until
            .is_some_and(|last| packet.number > last)
        {
            self.app_limited_until = None;
        }
        let Some(baseline) = sent.baseline else {
            return Sample::default();
        };
        if now <= baseline.ack_time {
            return Sample::default();
        }
        let send_rate = if sent.time > baseline.send_time {
            bandwidth_from_delta(
                sent.total_sent - baseline.sent,
                sent.time - baseline.send_time,
            )
        } else {
            u64::MAX
        };
        let ack_rate =
            bandwidth_from_delta(self.delivered - sent.delivered, now - baseline.ack_time);
        Sample {
            bandwidth: send_rate.min(ack_rate),
            rtt: now - sent.time,
            app_limited: sent.app_limited,
        }
    }
}

#[derive(Debug, Default, Clone)]
struct WindowedMax([(u64, i64); 3]);

impl WindowedMax {
    fn get(&self) -> i64 {
        self.0[0].1
    }

    fn update(&mut self, round: u64, value: i64) {
        let sample = (round, value);
        let [first, second, third] = self.0;
        if first.0 == 0 || value >= first.1 || round - third.0 > 10 {
            self.0.fill(sample);
            return;
        }
        if value >= second.1 {
            self.0[1..].fill(sample);
        } else if value >= third.1 {
            self.0[2] = sample;
        }
        if round - first.0 > 10 {
            self.0.rotate_left(1);
            self.0[2] = sample;
            if round - self.0[0].0 > 10 {
                self.0[0] = self.0[1];
                self.0[1] = self.0[2];
            }
        } else if self.0[1].1 == first.1 && round - self.0[1].0 > 2 {
            self.0[1..].fill(sample);
        } else if self.0[2].1 == self.0[1].1 && round - self.0[2].0 > 5 {
            self.0[2] = sample;
        }
    }
}

fn nanos(duration: Duration) -> u64 {
    duration.as_nanos() as u64
}

fn bandwidth_from_delta(bytes: u64, delta: Duration) -> u64 {
    (bytes.wrapping_mul(NANOS_PER_SECOND) / nanos(delta)).wrapping_mul(8)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use super::*;
    use crate::packet::SpaceId;

    #[test]
    fn matches_pinned_mihomo_trace() {
        let mut output = String::new();
        let start = Instant::now();
        let now = |millis| start + Duration::from_millis(millis);
        let packet = |pn| TrackedPacket::new(SpaceId::Data, pn);
        let mut rtt = RttEstimator::new(Duration::from_millis(100));
        rtt.update(Duration::ZERO, Duration::from_millis(20));

        for cwnd in [1, 8, 32] {
            let config = MetaBbrV1Config::new(if cwnd == 32 { 0 } else { cwnd });
            let mut sender = MetaBbrV1::new(config.initial_window, 1280);
            sender.on_path_takeover(&rtt);
            let mut report = |sender: &MetaBbrV1, at| {
                let (ready, wait) = match sender.pacing(now(at), 0, sender.mtu) {
                    Pacing::Ready => (true, 0),
                    Pacing::WaitUntil(deadline) => (false, (deadline - now(at)).as_nanos()),
                    Pacing::Default => panic!("BBR Meta v1 must supply its own pacing"),
                };
                writeln!(
                    output,
                    "{cwnd} {at} {} {} {} {ready} {wait}",
                    sender.window(),
                    sender.mode == Mode::Startup,
                    sender.recovery != Recovery::None,
                )
                .unwrap();
            };
            let send = |sender: &mut MetaBbrV1, at, number, flight| {
                sender.on_paced_transmit(now(at), 1280);
                sender.on_tracked_send(now(at), packet(number), flight, 1280);
            };
            let feedback = |sender: &mut MetaBbrV1, at, flight, acks: &[u64], losses: &[u64]| {
                for &number in acks {
                    sender.on_tracked_ack(packet(number), 1280);
                }
                for &number in losses {
                    sender.on_tracked_loss(packet(number), 1280);
                }
                sender.on_recovery_batch(now(at), flight, &rtt);
            };

            report(&sender, 0);
            for number in 1..=9 {
                send(&mut sender, 0, number, number * 1280);
            }
            report(&sender, 0);
            report(&sender, 1);
            feedback(&mut sender, 20, 11520, &[1, 2, 3], &[4]);
            report(&sender, 20);
            send(&mut sender, 22, 10, 7680);
            send(&mut sender, 23, 11, 8960);
            for (at, flight, acks) in [
                (42, 8960, &[6, 10][..]),
                (43, 6400, &[11]),
                (44, 5120, &[5, 7]),
            ] {
                feedback(&mut sender, at, flight, acks, &[]);
                report(&sender, at);
            }
            sender.on_mtu_update(1400);
            report(&sender, 45);
            for (at, number) in [(10090, 12), (10330, 13)] {
                send(&mut sender, at, number, 3840);
                feedback(&mut sender, at + 20, 3840, &[number], &[]);
                report(&sender, at + 20);
            }
            for number in 14..=19 {
                let at = 10400 + (number - 14) * 30;
                send(&mut sender, at, number, 1280);
                feedback(&mut sender, at + 20, 1280, &[number], &[]);
                report(&sender, at + 20);
            }
        }
        assert_eq!(
            output,
            include_str!("../../../../rust/app-cases/fixtures/shadowquic-bbr-v1-trace.txt"),
        );
    }
}
