//! Ordered delivery, pacing and retransmission for an mKCP conversation.

use std::collections::{BTreeMap, HashMap, VecDeque};

use bytes::{Buf, Bytes};

use super::{COMMAND_PING, COMMAND_TERMINATE, OPTION_CLOSE, Payload, Segment};

const ACK_BATCH: usize = 128;
const IDLE_TIMEOUT: u32 = 30_000;
const PING_INTERVAL: u32 = 3_000;

#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub(super) tick: u32,
    pub(super) mss: usize,
    pub(super) send_queue: usize,
    pub(super) receive_bytes: usize,
    pub(super) send_window: u32,
    pub(super) receive_window: u32,
    pub(super) congestion: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Active,
    Closing,
    PeerClosed,
    Terminating,
    PeerTerminating,
    Terminated,
}

struct Pending {
    number: u32,
    bytes: Bytes,
    retry: Option<u32>,
}

struct Ack {
    timestamp: u32,
    retry: u32,
}

pub(super) struct Session {
    limits: Limits,
    conversation: u16,
    state: State,
    state_since: u32,
    last_input: u32,
    last_ping: u32,
    send: VecDeque<Pending>,
    send_next: u32,
    send_base_changed: bool,
    remote_window: u32,
    congestion_window: u32,
    receive_next: u32,
    receive: HashMap<u32, Bytes>,
    acks: BTreeMap<u32, Ack>,
    acks_changed: bool,
    ready: VecDeque<Bytes>,
    ready_bytes: usize,
    rto: u32,
    rtt: u32,
    rtt_variation: u32,
    rto_updated: u32,
}

fn before(number: u32, other: u32) -> bool {
    (number.wrapping_sub(other) as i32) < 0
}

impl Session {
    pub(super) fn new(conversation: u16, limits: Limits) -> Self {
        Self {
            limits,
            conversation,
            state: State::Active,
            state_since: 0,
            last_input: 0,
            last_ping: 0,
            send: VecDeque::new(),
            send_next: 0,
            send_base_changed: false,
            remote_window: 32,
            congestion_window: limits.send_window,
            receive_next: 0,
            receive: HashMap::new(),
            acks: BTreeMap::new(),
            acks_changed: false,
            ready: VecDeque::new(),
            ready_bytes: 0,
            rto: 100,
            rtt: 0,
            rtt_variation: 0,
            rto_updated: 0,
        }
    }

    pub(super) fn can_queue(&self) -> bool {
        self.state == State::Active && self.send.len() < self.limits.send_queue
    }

    pub(super) fn queue(&mut self, bytes: Bytes) {
        debug_assert!(self.can_queue());
        self.send.push_back(Pending {
            number: self.send_next,
            bytes,
            retry: None,
        });
        self.send_next = self.send_next.wrapping_add(1);
    }

    pub(super) fn ready(&self) -> &[u8] {
        self.ready.front().map_or(&[], Bytes::as_ref)
    }

    pub(super) fn consume(&mut self, count: usize) {
        let front = self
            .ready
            .front_mut()
            .expect("bytes were offered to the reader");
        front.advance(count);
        self.ready_bytes -= count;
        if front.is_empty() {
            self.ready.pop_front();
        }
        self.deliver();
    }

    pub(super) fn read_closed(&self) -> bool {
        matches!(
            self.state,
            State::Terminating | State::PeerTerminating | State::Terminated
        ) && self.ready.is_empty()
    }

    pub(super) fn terminated(&self) -> bool {
        self.state == State::Terminated
    }

    pub(super) fn close(&mut self, now: u32) {
        match self.state {
            State::Active => self.transition(State::Closing, now),
            State::PeerClosed => self.transition(State::Terminating, now),
            State::PeerTerminating => self.transition(State::Terminated, now),
            _ => {}
        }
    }

    fn transition(&mut self, state: State, now: u32) {
        if self.state != state {
            self.state = state;
            self.state_since = now;
            if !matches!(state, State::Active | State::Closing) {
                self.send.clear();
            }
        }
    }

    fn send_base(&self) -> u32 {
        self.send
            .front()
            .map_or(self.send_next, |packet| packet.number)
    }

    fn acknowledge_before(&mut self, next: u32) {
        let previous = self.send_base();
        self.send.retain(|packet| !before(packet.number, next));
        self.send_base_changed |= previous != self.send_base();
    }

    fn acknowledge(&mut self, numbers: Vec<u32>, timestamp: u32, now: u32) {
        let previous = self.send_base();
        let mut latest = None;
        for number in numbers {
            if let Some(index) = self.send.iter().position(|packet| packet.number == number) {
                self.send.remove(index);
                if latest.is_none_or(|value| before(value, number)) {
                    latest = Some(number);
                }
            }
        }
        self.send_base_changed |= previous != self.send_base();
        if let Some(latest) = latest {
            let reduction = self.rto / 3;
            for packet in self
                .send
                .iter_mut()
                .take_while(|packet| before(packet.number, latest))
            {
                if let Some(retry) = &mut packet.retry {
                    *retry = retry.wrapping_sub(reduction);
                }
            }
            let elapsed = now.wrapping_sub(timestamp);
            if elapsed < 10_000 {
                self.update_rtt(elapsed, now);
            }
        }
    }

    fn discard_old_acks(&mut self, next: u32) {
        let previous = self.acks.len();
        self.acks.retain(|number, _| !before(*number, next));
        self.acks_changed |= previous != self.acks.len();
    }

    fn deliver(&mut self) {
        while let Some(bytes) = self.receive.get(&self.receive_next) {
            if self.ready_bytes != 0
                && self.ready_bytes.saturating_add(bytes.len()) > self.limits.receive_bytes
            {
                break;
            }
            let bytes = self.receive.remove(&self.receive_next).unwrap();
            self.receive_next = self.receive_next.wrapping_add(1);
            if !bytes.is_empty() {
                self.ready_bytes += bytes.len();
                self.ready.push_back(bytes);
            }
        }
    }

    pub(super) fn input(&mut self, segments: Vec<Segment>, now: u32) {
        for segment in segments {
            if segment.conversation != self.conversation || self.terminated() {
                break;
            }
            self.last_input = now;
            if segment.options & OPTION_CLOSE != 0 {
                match self.state {
                    State::Active => self.transition(State::PeerClosed, now),
                    State::Closing => self.transition(State::Terminating, now),
                    _ => {}
                }
            }
            match segment.payload {
                Payload::Data {
                    timestamp,
                    number,
                    sending_next,
                    bytes,
                } => {
                    self.discard_old_acks(sending_next);
                    if number.wrapping_sub(self.receive_next) < self.limits.receive_window {
                        self.acks.insert(
                            number,
                            Ack {
                                timestamp,
                                retry: now,
                            },
                        );
                        self.acks_changed = true;
                        self.receive.entry(number).or_insert(bytes);
                    }
                    self.deliver();
                }
                Payload::Ack {
                    receiving_window,
                    receiving_next,
                    timestamp,
                    numbers,
                } => {
                    if before(self.remote_window, receiving_window) {
                        self.remote_window = receiving_window;
                    }
                    self.acknowledge_before(receiving_next);
                    self.acknowledge(numbers, timestamp, now);
                }
                Payload::Control {
                    command,
                    sending_next,
                    receiving_next,
                    peer_rto,
                } => {
                    if command == COMMAND_TERMINATE {
                        match self.state {
                            State::Active | State::PeerClosed => {
                                self.transition(State::PeerTerminating, now)
                            }
                            State::Closing => self.transition(State::Terminating, now),
                            State::Terminating => self.transition(State::Terminated, now),
                            _ => {}
                        }
                    }
                    self.acknowledge_before(receiving_next);
                    self.discard_old_acks(sending_next);
                    if peer_rto != 0 && now.wrapping_sub(self.rto_updated) >= PING_INTERVAL {
                        self.rto_updated = now;
                        self.rto = peer_rto.min(12_500);
                    }
                }
            }
        }
    }

    fn update_rtt(&mut self, elapsed: u32, now: u32) {
        if self.rtt == 0 {
            self.rtt = elapsed;
            self.rtt_variation = elapsed / 2;
        } else {
            self.rtt_variation = (3 * self.rtt_variation + self.rtt.abs_diff(elapsed)) / 4;
            self.rtt = ((7 * self.rtt + elapsed) / 8).max(self.limits.tick);
        }
        let variation = if self.limits.tick < 4 * self.rtt_variation {
            4 * self.rtt_variation
        } else {
            self.rtt_variation
        };
        self.rto = (self.rtt + variation).min(10_000) * 5 / 4;
        self.rto_updated = now;
    }

    fn control(&mut self, command: u8, now: u32) -> Segment {
        self.last_ping = now;
        Segment {
            conversation: self.conversation,
            options: if self.state == State::Closing {
                OPTION_CLOSE
            } else {
                0
            },
            payload: Payload::Control {
                command,
                sending_next: self.send_base(),
                receiving_next: self.receive_next,
                peer_rto: self.rto,
            },
        }
    }

    fn flush_acks(&mut self, now: u32, output: &mut Vec<Segment>) {
        if self.acks.is_empty() {
            return;
        }
        let mut due = Vec::new();
        let mut upcoming = Vec::new();
        let retry = now.wrapping_add((self.rto / 2).max(20));
        for (&number, ack) in &mut self.acks {
            if !before(now, ack.retry) {
                due.push((number, ack.timestamp));
                ack.retry = retry;
            } else if upcoming.len() < ACK_BATCH {
                upcoming.push((number, ack.timestamp));
            }
        }
        let tail = due.len() % ACK_BATCH;
        if tail != 0 || (due.is_empty() && self.acks_changed) {
            due.extend(upcoming.into_iter().take(ACK_BATCH - tail));
        }
        for group in due.chunks(ACK_BATCH) {
            output.push(Segment {
                conversation: self.conversation,
                options: if self.state == State::Closing {
                    OPTION_CLOSE
                } else {
                    0
                },
                payload: Payload::Ack {
                    receiving_window: self.receive_next.wrapping_add(self.limits.receive_window),
                    receiving_next: self.receive_next,
                    timestamp: group.iter().map(|(_, stamp)| *stamp).max().unwrap_or(0),
                    numbers: group.iter().map(|(number, _)| *number).collect(),
                },
            });
        }
        self.acks_changed = false;
    }

    fn flush_send(&mut self, now: u32, output: &mut Vec<Segment>) {
        let base = self.send_base();
        if self.send.is_empty() {
            if self.send_base_changed {
                output.push(self.control(COMMAND_PING, now));
                self.send_base_changed = false;
            }
            return;
        }
        let window = self.remote_window.wrapping_sub(base);
        let mut limit = self.limits.send_window.min(window);
        if self.limits.congestion {
            limit = limit.min(self.congestion_window);
        }
        let burst = limit.saturating_mul(20).max(1) as usize;
        let mut pending = self
            .send
            .iter()
            .filter(|packet| packet.retry.is_some())
            .count();
        let mut lost = 0;
        let start = output.len();
        for packet in self
            .send
            .iter_mut()
            .filter(|packet| packet.retry.is_none_or(|retry| !before(now, retry)))
            .take(burst)
        {
            if packet.retry.is_some() {
                lost += 1;
            } else {
                pending += 1;
            }
            packet.retry = Some(now.wrapping_add(self.rto.max(self.limits.tick)));
            output.push(Segment {
                conversation: self.conversation,
                options: if self.state == State::Closing {
                    OPTION_CLOSE
                } else {
                    0
                },
                payload: Payload::Data {
                    timestamp: now,
                    number: packet.number,
                    sending_next: base,
                    bytes: packet.bytes.clone(),
                },
            });
        }
        if self.limits.congestion && output.len() > start && pending != 0 {
            let loss = lost * 100 / pending;
            if loss >= 15 {
                self.congestion_window = self.congestion_window * 3 / 4;
            } else if loss <= 5 {
                self.congestion_window += self.congestion_window / 4;
            }
            self.congestion_window = self
                .congestion_window
                .clamp(16, self.limits.send_window.saturating_mul(2));
        }
        self.send_base_changed = false;
    }

    pub(super) fn flush(&mut self, now: u32) -> Vec<Segment> {
        if self.terminated() {
            return Vec::new();
        }
        if self.state == State::Active && now.wrapping_sub(self.last_input) >= IDLE_TIMEOUT {
            self.transition(State::Closing, now);
        }
        let elapsed = now.wrapping_sub(self.state_since);
        if (self.state == State::Closing && (self.send.is_empty() || elapsed > 15_000))
            || (self.state == State::PeerTerminating && elapsed > 4_000)
            || (self.state == State::PeerClosed && elapsed > 15_000)
        {
            self.transition(State::Terminating, now);
        }
        if self.state == State::Terminating {
            let terminate = self.control(COMMAND_TERMINATE, now);
            if now.wrapping_sub(self.state_since) > 8_000 {
                self.transition(State::Terminated, now);
            }
            return vec![terminate];
        }
        let mut output = Vec::new();
        self.flush_acks(now, &mut output);
        self.flush_send(now, &mut output);
        if now.wrapping_sub(self.last_ping) >= PING_INTERVAL {
            output.push(self.control(COMMAND_PING, now));
        }
        output
    }
}
