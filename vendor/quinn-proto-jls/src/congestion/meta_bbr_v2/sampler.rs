use std::collections::{BTreeMap, VecDeque};

use crate::{Duration, Instant};

use super::{TrackedPacket, bandwidth_from_delta, bytes_at_rate};

#[derive(Debug, Clone)]
pub(super) struct Sampler {
    sent: u64,
    pub(super) delivered: u64,
    baseline: Option<Delivery>,
    outstanding: [BTreeMap<u64, Sent>; 3],
    app_limited: bool,
    app_limited_until: Option<u64>,
    ack_points: [Option<AckPoint>; 2],
    candidates: VecDeque<AckPoint>,
    aggregation: AckAggregation,
    avoid_overestimate: bool,
}

#[derive(Debug, Clone, Copy)]
struct Delivery {
    sent: u64,
    send_time: Instant,
    ack_time: Instant,
}

#[derive(Debug, Clone, Copy)]
struct AckPoint {
    time: Instant,
    bytes: u64,
}

#[derive(Debug, Clone, Copy)]
struct Sent {
    time: Instant,
    bytes: u64,
    total_sent: u64,
    delivered: u64,
    baseline: Option<Delivery>,
    state: SendState,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct SendState {
    pub(super) app_limited: bool,
    pub(super) in_flight: u64,
}

struct Sample {
    bandwidth: u64,
    rtt: Duration,
    state: SendState,
}

#[derive(Default)]
pub(super) struct EventSample {
    pub(super) bandwidth: u64,
    pub(super) rtt: Option<Duration>,
    pub(super) app_limited: bool,
    pub(super) last: Option<SendState>,
    pub(super) acked: u64,
    pub(super) extra_acked: u64,
}

impl Sampler {
    pub(super) fn new(avoid_overestimate: bool) -> Self {
        Self {
            sent: 0,
            delivered: 0,
            baseline: None,
            outstanding: std::array::from_fn(|_| BTreeMap::new()),
            app_limited: false,
            app_limited_until: None,
            ack_points: [None; 2],
            candidates: VecDeque::new(),
            aggregation: AckAggregation::default(),
            avoid_overestimate,
        }
    }

    pub(super) fn sent(&mut self, now: Instant, packet: TrackedPacket, in_flight: u64, bytes: u64) {
        self.sent += bytes;
        if in_flight == 0 {
            self.baseline = Some(Delivery {
                sent: self.sent,
                send_time: now,
                ack_time: now,
            });
            if self.avoid_overestimate {
                self.ack_points = [
                    None,
                    Some(AckPoint {
                        time: now,
                        bytes: self.delivered,
                    }),
                ];
                self.candidates.clear();
                self.candidates.extend(self.ack_points[1]);
            }
        }
        self.outstanding[packet.space as usize].insert(
            packet.number,
            Sent {
                time: now,
                bytes,
                total_sent: self.sent,
                delivered: self.delivered,
                baseline: self.baseline,
                state: SendState {
                    app_limited: self.app_limited,
                    in_flight: in_flight + bytes,
                },
            },
        );
    }

    pub(super) fn mark_app_limited(&mut self, last_sent: Option<u64>) {
        self.app_limited = true;
        self.app_limited_until = last_sent;
    }

    fn lookup(&self, packet: TrackedPacket) -> Option<Sent> {
        self.outstanding[packet.space as usize]
            .get(&packet.number)
            .copied()
    }

    fn record_ack_point(&mut self, now: Instant) {
        if self.ack_points[1].is_some_and(|point| point.time < now) {
            self.ack_points[0] = self.ack_points[1];
        }
        self.ack_points[1] = Some(AckPoint {
            time: now,
            bytes: self.delivered,
        });
    }

    fn ack_baseline(&mut self, delivered_at_send: u64) -> Option<AckPoint> {
        if self.candidates.is_empty() {
            return None;
        }
        if let Some(i) = self
            .candidates
            .iter()
            .skip(1)
            .position(|point| point.bytes > delivered_at_send)
        {
            let point = self.candidates[i];
            self.candidates.drain(..i);
            Some(point)
        } else {
            let point = self.candidates.back().copied();
            // The reference re-evaluates the queue length after each removal.
            self.candidates.drain(..self.candidates.len() / 2);
            point
        }
    }

    fn acknowledge(&mut self, now: Instant, packet: TrackedPacket) -> Option<Sample> {
        let sent = self.lookup(packet)?;
        self.delivered += sent.bytes;
        self.baseline = Some(Delivery {
            sent: sent.total_sent,
            send_time: sent.time,
            ack_time: now,
        });
        if self.avoid_overestimate {
            self.record_ack_point(now);
        }
        if self.app_limited
            && self
                .app_limited_until
                .is_none_or(|last| packet.number > last)
        {
            self.app_limited = false;
        }

        let baseline = sent.baseline?;
        let send_rate = if sent.time > baseline.send_time {
            bandwidth_from_delta(
                sent.total_sent - baseline.sent,
                sent.time - baseline.send_time,
            )
        } else {
            u64::MAX
        };
        let ack_point = self
            .avoid_overestimate
            .then(|| self.ack_baseline(sent.delivered))
            .flatten()
            .unwrap_or(AckPoint {
                time: baseline.ack_time,
                bytes: sent.delivered,
            });
        let ack_interval = now.saturating_duration_since(ack_point.time);
        if ack_interval.is_zero() {
            return None;
        }
        let ack_rate = bandwidth_from_delta(self.delivered - ack_point.bytes, ack_interval);
        Some(Sample {
            bandwidth: send_rate.min(ack_rate),
            rtt: now - sent.time,
            state: sent.state,
        })
    }

    pub(super) fn event(
        &mut self,
        now: Instant,
        acked: &[(TrackedPacket, u64)],
        lost: &[(TrackedPacket, u64)],
        round: u64,
        bandwidth: u64,
    ) -> EventSample {
        let mut event = EventSample::default();
        let mut last_acked_state = None;
        let last_lost_state = lost
            .iter()
            .rev()
            .find_map(|(packet, _)| self.lookup(*packet))
            .map(|sent| sent.state);
        let delivered_before = self.delivered;
        for &(packet, _) in acked {
            let Some(sample) = self.acknowledge(now, packet) else {
                continue;
            };
            last_acked_state = Some(sample.state);
            if !sample.rtt.is_zero() {
                event.rtt = Some(event.rtt.map_or(sample.rtt, |min| min.min(sample.rtt)));
            }
            if sample.bandwidth > event.bandwidth {
                event.bandwidth = sample.bandwidth;
                event.app_limited = sample.state.app_limited;
            }
        }
        event.last = match (last_acked_state, last_lost_state) {
            (Some(ack), Some(loss)) => {
                if lost.last().map(|(packet, _)| packet.number)
                    > acked.last().map(|(packet, _)| packet.number)
                {
                    Some(loss)
                } else {
                    Some(ack)
                }
            }
            (ack, loss) => ack.or(loss),
        };
        event.acked = self.delivered - delivered_before;
        if event.acked != 0 {
            event.extra_acked = self.aggregation.update(
                now,
                event.acked,
                round,
                bandwidth,
                event.bandwidth,
                self.avoid_overestimate,
            );
            if self.avoid_overestimate && event.extra_acked == 0 {
                let point = self.ack_points[0]
                    .filter(|point| point.bytes != 0)
                    .or(self.ack_points[1]);
                self.candidates.extend(point);
            }
        }

        // Match the reference's estimate of the earliest outstanding packet.
        if let Some((packet, _)) = acked.last() {
            self.forget_before(*packet, packet.number.saturating_sub(2));
        } else if let Some((packet, _)) = lost.last() {
            self.forget_before(*packet, packet.number + 1);
        }
        event
    }

    fn forget_before(&mut self, packet: TrackedPacket, least_unacked: u64) {
        let sent = &mut self.outstanding[packet.space as usize];
        while sent
            .first_key_value()
            .is_some_and(|(&first, _)| first < least_unacked)
        {
            sent.pop_first();
        }
    }

    pub(super) fn reset_space(&mut self, space: u8) {
        self.outstanding[space as usize].clear();
    }

    pub(super) fn ack_height(&self) -> u64 {
        self.aggregation.max.best().height
    }

    pub(super) fn reset_ack_height(&mut self, round: u64) {
        self.aggregation.max.reset(AckHeight::default(), round);
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct AckHeight {
    height: u64,
    bytes: u64,
    elapsed: Duration,
}

#[derive(Debug, Clone, Default)]
struct AckAggregation {
    epoch: Option<(Instant, u64)>,
    max: WindowedMax<AckHeight>,
}

impl AckAggregation {
    fn update(
        &mut self,
        now: Instant,
        bytes: u64,
        round: u64,
        previous: u64,
        sample: u64,
        conservative: bool,
    ) -> u64 {
        let rate = previous.max(sample);
        if conservative && sample > previous {
            let saved = self.max.0.map(|(event, _)| event);
            self.max = WindowedMax::default();
            for mut event in saved {
                let expected = bytes_at_rate(rate, event.elapsed);
                if expected < event.bytes as i64 {
                    event.height = event.bytes.saturating_add_signed(-expected);
                    // The Go ACK-height event leaves its stored round at zero.
                    self.max.update(event, 0, |event| event.height);
                }
            }
        }

        let Some((start, old_bytes)) = self.epoch else {
            self.epoch = Some((now, bytes));
            return 0;
        };
        let elapsed = now - start;
        let expected = bytes_at_rate(rate, elapsed);
        let threshold = if conservative { 2 } else { 1 };
        if old_bytes as i64 <= expected * threshold {
            self.epoch = Some((now, bytes));
            return 0;
        }
        let bytes = old_bytes + bytes;
        self.epoch = Some((start, bytes));
        let height = bytes.saturating_add_signed(-expected);
        self.max.update(
            AckHeight {
                height,
                bytes,
                elapsed,
            },
            round,
            |event| event.height,
        );
        height
    }
}

/// Three samples in packet-round time, shared by bandwidth and ACK height.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct WindowedMax<T>([(T, u64); 3]);

impl<T: Copy> WindowedMax<T> {
    pub(super) fn best(&self) -> T {
        self.0[0].0
    }

    fn reset(&mut self, value: T, round: u64) {
        self.0.fill((value, round));
    }

    pub(super) fn update(&mut self, value: T, round: u64, key: impl Fn(T) -> u64) {
        let [best, second, third] = self.0;
        let new = (value, round);
        let value_key = key(value);
        if key(best.0) == 0 || value_key >= key(best.0) || round - third.1 > 10 {
            self.reset(value, round);
            return;
        }

        if value_key >= key(second.0) {
            self.0[1..].fill(new);
        } else if value_key >= key(third.0) {
            self.0[2] = new;
        }

        if round - best.1 > 10 {
            self.0.rotate_left(1);
            self.0[2] = new;
            if round - self.0[0].1 > 10 {
                self.0[0] = self.0[1];
                self.0[1] = new;
            }
        } else if key(self.0[1].0) == key(best.0) && round - self.0[1].1 > 2 {
            self.0[1..].fill(new);
        } else if key(self.0[2].0) == key(self.0[1].0) && round - self.0[2].1 > 5 {
            self.0[2] = new;
        }
    }
}
