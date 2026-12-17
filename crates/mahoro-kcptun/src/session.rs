//! A standard KCP byte stream driven by datagrams and a monotonic clock.

use std::collections::{HashMap, VecDeque};
use std::io;

use crate::Config;
use crate::packet::MAX_UDP_MTU;
use crate::wire::{Command, HEADER_LEN, Segment};

const INITIAL_RTO: u32 = 200;
const MAX_RTO: u32 = 60_000;
const INITIAL_REMOTE_WINDOW: u16 = 32;
const INITIAL_PROBE_WAIT: u32 = 500;
const MAX_PROBE_WAIT: u32 = 120_000;
const DEAD_LINK_TRANSMISSIONS: u32 = 20;
const MIN_SLOW_START_THRESHOLD: u32 = 2;

/// KCP's settings after applying WndSize and NoDelay to a new session.
#[derive(Clone, Copy, Debug)]
pub struct SessionSettings {
    send_window: u16,
    receive_window: u32,
    no_delay: bool,
    minimum_rto: u32,
    interval_ms: u32,
    fast_resend: u32,
    congestion_control: bool,
    ack_no_delay: bool,
}

impl SessionSettings {
    /// Convert a default-filled Kcptun config. kcp-go tests the signed input
    /// before narrowing it, so a positive window can wrap to zero.
    pub fn configured(config: &Config) -> Self {
        let window = |value: i64| if value > 0 { value as u32 } else { 32 };
        let resend = config.resend.max(0) as i32;
        Self {
            send_window: window(config.snd_wnd).min(u32::from(u16::MAX)) as u16,
            receive_window: window(config.rcv_wnd),
            // The minimum RTO uses the original integer, but timer backoff
            // tests the narrowed nodelay field.
            no_delay: config.no_delay > 0 && config.no_delay as u32 != 0,
            minimum_rto: if config.no_delay > 0 { 30 } else { 100 },
            interval_ms: if config.interval < 0 {
                100
            } else {
                config.interval.clamp(10, 5000) as u32
            },
            fast_resend: if resend < 0 { u32::MAX } else { resend as u32 },
            congestion_control: config.no_congestion <= 0 || config.no_congestion as i32 == 0,
            ack_no_delay: config.ack_no_delay,
        }
    }

    pub fn interval_ms(self) -> u32 {
        self.interval_ms
    }

    pub(crate) fn explicit(send_window: u16, receive_window: u32) -> io::Result<Self> {
        if send_window == 0 || receive_window == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid KCP settings",
            ));
        }
        Ok(Self {
            send_window,
            receive_window,
            no_delay: false,
            minimum_rto: 100,
            interval_ms: 100,
            fast_resend: 0,
            congestion_control: false,
            ack_no_delay: false,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlushMode {
    AckOnly,
    Full,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PacketSource {
    Regular,
    Recovered,
}

pub struct Session {
    conversation: u32,
    mtu: usize,
    send_window: usize,
    receive_window: usize,
    remote_window: u16,
    next_send: u32,
    next_receive: u32,
    written_bytes: u64,
    transmitted_bytes: u64,
    queued: VecDeque<Vec<u8>>,
    in_flight: VecDeque<Outgoing>,
    reordered: HashMap<u32, Vec<u8>>,
    readable: VecDeque<Vec<u8>>,
    read_offset: usize,
    acks: Vec<(u32, u32)>,
    ack_no_delay: bool,
    advertise_window: bool,
    window_probe: Option<WindowProbe>,
    dead_link: bool,
    retransmission: Retransmission,
    congestion: Congestion,
}

struct WindowProbe {
    wait: u32,
    deadline: u32,
}

struct Congestion {
    enabled: bool,
    window: u32,
    threshold: u32,
    credit: u32,
}

impl Congestion {
    fn effective_window(&self, flow_window: u32) -> u32 {
        if self.enabled {
            self.window.min(flow_window)
        } else {
            flow_window
        }
    }

    fn acknowledge(&mut self, remote_window: u32, mss: u32) {
        if !self.enabled || self.window >= remote_window {
            return;
        }
        if self.window < self.threshold {
            self.window += 1;
            self.credit = self.credit.wrapping_add(mss);
        } else {
            self.credit = self.credit.max(mss);
            self.credit = self.credit.wrapping_add(mss * mss / self.credit + mss / 16);
            if self.window.wrapping_add(1).wrapping_mul(mss) <= self.credit {
                self.window = self.credit.div_ceil(mss);
            }
        }
        if self.window > remote_window {
            self.window = remote_window;
            self.credit = remote_window * mss;
        }
    }

    fn recover_fast(&mut self, in_flight: u32, fast_resend: u32, mss: u32) {
        self.threshold = (in_flight / 2).max(MIN_SLOW_START_THRESHOLD);
        // The pinned Go engine uses the u32 maximum as the disabled fast threshold.
        let threshold = if fast_resend == 0 {
            u32::MAX
        } else {
            fast_resend
        };
        self.window = self.threshold.wrapping_add(threshold);
        self.credit = self.window.wrapping_mul(mss);
    }

    fn recover_timeout(&mut self, send_window: u32, mss: u32) {
        self.threshold = (send_window / 2).max(MIN_SLOW_START_THRESHOLD);
        self.window = 1;
        self.credit = mss;
    }

    fn ensure_minimum(&mut self, mss: u32) {
        if self.enabled && self.window == 0 {
            self.window = 1;
            self.credit = mss;
        }
    }
}

struct Outgoing {
    sequence: u32,
    data: Option<Vec<u8>>,
    sent_at: Option<u32>,
    resend_at: u32,
    resend_delay: u32,
    fast_acks: Option<u32>,
    transmissions: u32,
}

// The estimator follows the pinned kcp-go implementation. See LICENSE-kcp-go.
struct Retransmission {
    smoothed_rtt: i64,
    variation: i64,
    rto: u32,
    no_delay: bool,
    minimum_rto: u32,
    interval: u32,
    fast_resend: u32,
}

impl Retransmission {
    fn record_ack(&mut self, now: u32, timestamp: u32) {
        if before(now, timestamp) {
            return;
        }
        let sample = i64::from(now.wrapping_sub(timestamp));
        if self.smoothed_rtt == 0 {
            self.smoothed_rtt = sample;
            self.variation = sample >> 1;
        } else {
            let delta = sample - self.smoothed_rtt;
            self.smoothed_rtt += delta >> 3;
            let weight = if sample < self.smoothed_rtt - self.variation {
                5
            } else {
                2
            };
            self.variation += (delta.abs() - self.variation) >> weight;
        }
        let estimate = self.smoothed_rtt + i64::from(self.interval).max(self.variation * 4);
        self.rto = estimate.clamp(i64::from(self.minimum_rto), i64::from(MAX_RTO)) as u32;
    }
}

impl Session {
    pub fn new(
        conversation: u32,
        mtu: u16,
        send_window: u16,
        receive_window: u16,
    ) -> io::Result<Self> {
        Self::with_settings(
            conversation,
            mtu,
            SessionSettings::explicit(send_window, u32::from(receive_window))?,
        )
    }

    pub(crate) fn with_settings(
        conversation: u32,
        mtu: u16,
        settings: SessionSettings,
    ) -> io::Result<Self> {
        if mtu < 50 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid KCP settings",
            ));
        }
        Ok(Self {
            conversation,
            mtu: usize::from(mtu),
            send_window: usize::from(settings.send_window),
            receive_window: settings.receive_window as usize,
            remote_window: INITIAL_REMOTE_WINDOW,
            next_send: 0,
            next_receive: 0,
            written_bytes: 0,
            transmitted_bytes: 0,
            queued: VecDeque::new(),
            in_flight: VecDeque::new(),
            reordered: HashMap::new(),
            readable: VecDeque::new(),
            read_offset: 0,
            acks: Vec::new(),
            ack_no_delay: settings.ack_no_delay,
            advertise_window: false,
            window_probe: None,
            dead_link: false,
            retransmission: Retransmission {
                smoothed_rtt: 0,
                variation: 0,
                rto: INITIAL_RTO,
                no_delay: settings.no_delay,
                minimum_rto: settings.minimum_rto,
                interval: settings.interval_ms,
                fast_resend: settings.fast_resend,
            },
            congestion: Congestion {
                enabled: settings.congestion_control,
                window: 0,
                threshold: MIN_SLOW_START_THRESHOLD,
                credit: 0,
            },
        })
    }

    /// Configure the delay mode, update interval in milliseconds, and fast ACK threshold.
    pub fn tune_retransmission(&mut self, no_delay: bool, interval: u32, fast_resend: u32) {
        self.retransmission.no_delay = no_delay;
        self.retransmission.minimum_rto = if no_delay { 30 } else { 100 };
        self.retransmission.interval = interval.clamp(10, 5000);
        self.retransmission.fast_resend = fast_resend;
    }

    /// Request an ACK flush whenever an incoming packet queues an acknowledgment.
    pub fn set_ack_no_delay(&mut self, enabled: bool) {
        self.ack_no_delay = enabled;
    }

    /// Enable the sender congestion window in addition to the flow-control windows.
    pub fn set_congestion_control(&mut self, enabled: bool) {
        self.congestion.enabled = enabled;
    }

    /// Queue up to one local send window of bytes. Returns progress for backpressure.
    pub fn write(&mut self, input: &[u8]) -> usize {
        let maximum_payload = self.mtu - HEADER_LEN;
        let mut written = 0;
        if let Some(last) = self.queued.back_mut() {
            written = (maximum_payload - last.len()).min(input.len());
            last.extend_from_slice(&input[..written]);
        }
        let available = self.send_window - self.pending_segments();
        for chunk in input[written..].chunks(maximum_payload).take(available) {
            written += chunk.len();
            self.queued.push_back(chunk.to_vec());
        }
        self.written_bytes = self.written_bytes.wrapping_add(written as u64);
        written
    }

    pub(crate) fn send_offsets(&self) -> (u64, u64) {
        (self.written_bytes, self.transmitted_bytes)
    }

    pub fn pending_segments(&self) -> usize {
        self.queued.len() + self.in_flight.len()
    }

    fn oldest_send(&self) -> u32 {
        self.in_flight
            .front()
            .map_or(self.next_send, |outgoing| outgoing.sequence)
    }

    /// Reports when any segment has reached 20 sends. The session remains usable and the status stays latched.
    pub fn is_dead_link(&self) -> bool {
        self.dead_link
    }

    /// Read ordered data, preserving any unread portion of the first segment.
    pub fn read(&mut self, output: &mut [u8]) -> usize {
        let had_full_window = self.readable.len() == self.receive_window;
        let mut written = 0;
        while let Some(data) = self.readable.front() {
            let remaining = &data[self.read_offset..];
            let size = remaining.len().min(output.len() - written);
            output[written..written + size].copy_from_slice(&remaining[..size]);
            written += size;
            self.read_offset += size;
            if self.read_offset < data.len() {
                break;
            }
            self.readable.pop_front();
            self.read_offset = 0;
            self.promote_receivable();
        }
        if had_full_window && self.readable.len() < self.receive_window {
            self.advertise_window = true;
        }
        written
    }

    /// Process a datagram using the same monotonic milliseconds as `flush`.
    /// Returns the immediate flush requested by this input, if any.
    pub fn input(&mut self, now: u32, packet: &[u8]) -> io::Result<Option<FlushMode>> {
        self.input_from(now, packet, PacketSource::Regular)
    }

    /// Process a FEC-recovered datagram using the window and RTT from regular traffic.
    pub fn input_recovered(&mut self, now: u32, packet: &[u8]) -> io::Result<Option<FlushMode>> {
        self.input_from(now, packet, PacketSource::Recovered)
    }

    fn input_from(
        &mut self,
        now: u32,
        mut packet: &[u8],
        source: PacketSource,
    ) -> io::Result<Option<FlushMode>> {
        if packet.len() < HEADER_LEN
            || (self.receive_window > usize::from(u16::MAX)
                && packet.len() > usize::from(MAX_UDP_MTU))
        {
            return Err(invalid_packet());
        }
        let mut last_ack = None;
        let mut flush_now = false;
        let previous_una = self.oldest_send();
        while packet.len() >= HEADER_LEN {
            let segment = Segment::decode(&mut packet).ok_or_else(invalid_packet)?;
            if segment.conversation != self.conversation {
                return Err(invalid_packet());
            }
            if source == PacketSource::Regular {
                self.remote_window = segment.receiving_window;
            }
            if !before(self.next_send, segment.unacknowledged) {
                while self
                    .in_flight
                    .front()
                    .is_some_and(|sent| before(sent.sequence, segment.unacknowledged))
                {
                    self.in_flight.pop_front();
                    flush_now = true;
                }
            }
            match segment.command {
                Command::Push => self.input_data(segment),
                Command::Ack => {
                    flush_now |= self.input_ack(segment.sequence, segment.timestamp);
                    last_ack = Some(segment.timestamp);
                }
                Command::WindowAsk => self.advertise_window = true,
                Command::WindowTell => (),
            }
        }
        if source == PacketSource::Regular
            && let Some(timestamp) = last_ack
        {
            self.retransmission.record_ack(now, timestamp);
        }
        if before(previous_una, self.oldest_send()) {
            self.congestion.acknowledge(
                u32::from(self.remote_window),
                (self.mtu - HEADER_LEN) as u32,
            );
        }
        let mode = if flush_now {
            Some(FlushMode::Full)
        } else if self.acks.len() >= self.mtu / HEADER_LEN
            || (self.ack_no_delay && !self.acks.is_empty())
        {
            Some(FlushMode::AckOnly)
        } else {
            None
        };
        Ok(mode)
    }

    fn input_ack(&mut self, sequence: u32, timestamp: u32) -> bool {
        if !before(sequence, self.next_send) {
            return false;
        }
        let mut flush_now = false;
        for sent in &mut self.in_flight {
            if before(sequence, sent.sequence) {
                break;
            }
            if sequence == sent.sequence {
                // Keep the position in the send window until UNA advances past it.
                sent.data = None;
                break;
            }
            if let (Some(sent_at), Some(count)) = (sent.sent_at, &mut sent.fast_acks)
                && !before(timestamp, sent_at)
            {
                *count = count.saturating_add(1);
                flush_now |= *count >= self.retransmission.fast_resend;
            }
        }
        flush_now
    }

    fn input_data(&mut self, segment: Segment<'_>) {
        let limit = self.next_receive.wrapping_add(self.receive_window as u32);
        if !before(segment.sequence, limit) {
            return;
        }
        self.acks.push((segment.sequence, segment.timestamp));
        if !before(segment.sequence, self.next_receive) {
            self.reordered
                .entry(segment.sequence)
                .or_insert_with(|| segment.payload.to_vec());
            self.promote_receivable();
        }
    }

    fn promote_receivable(&mut self) {
        while self.readable.len() < self.receive_window {
            let Some(next) = self.reordered.remove(&self.next_receive) else {
                break;
            };
            if self.readable.len() == self.readable.capacity() && self.readable.len() >= 1024 {
                // Follow kcp-go's gradual ring growth for large queues. A wide
                // logical window never reserves slots for packets yet to arrive.
                let remaining = self.receive_window - self.readable.len();
                self.readable
                    .reserve_exact(remaining.min(self.readable.len().div_ceil(10)));
            }
            self.readable.push_back(next);
            self.next_receive = self.next_receive.wrapping_add(1);
        }
    }

    fn window_probe_due(&mut self, now: u32) -> bool {
        if self.remote_window != 0 {
            self.window_probe = None;
            return false;
        }
        let Some(probe) = &mut self.window_probe else {
            self.window_probe = Some(WindowProbe {
                wait: INITIAL_PROBE_WAIT,
                deadline: now.wrapping_add(INITIAL_PROBE_WAIT),
            });
            return false;
        };
        if before(now, probe.deadline) {
            return false;
        }
        probe.wait = (probe.wait + probe.wait / 2).min(MAX_PROBE_WAIT);
        probe.deadline = now.wrapping_add(probe.wait);
        true
    }

    /// Emit available sends, ACKs, window control, and due retransmissions.
    pub fn flush(&mut self, now: u32) -> Vec<Vec<u8>> {
        self.flush_with_mode(now, FlushMode::Full)
    }

    /// An ACK-only flush runs window control and stages sends for a later full flush.
    pub fn flush_with_mode(&mut self, now: u32, mode: FlushMode) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        let mut control = Segment {
            conversation: self.conversation,
            command: Command::Ack,
            fragment: 0,
            // KCP advertises only the low 16 bits of the local free-slot count.
            receiving_window: (self.receive_window - self.readable.len()) as u16,
            timestamp: 0,
            sequence: 0,
            unacknowledged: self.next_receive,
            payload: &[],
        };

        // UNA covers older in-order segments; keep the last ACK to echo its timestamp.
        let ack_count = self.acks.len();
        for (index, (sequence, timestamp)) in self.acks.drain(..).enumerate() {
            if !before(sequence, self.next_receive) || index + 1 == ack_count {
                control.sequence = sequence;
                control.timestamp = timestamp;
                append(&mut packets, self.mtu, control);
            }
        }
        if self.window_probe_due(now) {
            control.command = Command::WindowAsk;
            append(&mut packets, self.mtu, control);
        }
        if std::mem::take(&mut self.advertise_window) {
            control.command = Command::WindowTell;
            append(&mut packets, self.mtu, control);
        }

        let flow_window = self.send_window.min(usize::from(self.remote_window)) as u32;
        let window = self.congestion.effective_window(flow_window);
        let oldest = self.oldest_send();
        let mss = (self.mtu - HEADER_LEN) as u32;
        let first_new_sequence = self.next_send;
        while before(self.next_send, oldest.wrapping_add(window)) {
            let Some(data) = self.queued.pop_front() else {
                break;
            };
            self.in_flight.push_back(Outgoing {
                sequence: self.next_send,
                data: Some(data),
                sent_at: None,
                resend_at: 0,
                resend_delay: 0,
                fast_acks: Some(0),
                transmissions: 0,
            });
            self.next_send = self.next_send.wrapping_add(1);
        }
        if mode == FlushMode::AckOnly {
            self.congestion.ensure_minimum(mss);
            return packets;
        }
        let sent_new = self.next_send != first_new_sequence;
        let mut fast_recovery = false;
        let mut timeout = false;
        for outgoing in &mut self.in_flight {
            let Some(payload) = outgoing.data.as_deref() else {
                continue;
            };
            if outgoing.sent_at.is_some() {
                let fast_resend = self.retransmission.fast_resend;
                let hinted = outgoing.fast_acks.is_some_and(|count| {
                    (fast_resend != 0 && count >= fast_resend) || (count > 0 && !sent_new)
                });
                if hinted {
                    fast_recovery = true;
                    outgoing.fast_acks = None;
                    outgoing.resend_delay = self.retransmission.rto;
                } else if !before(now, outgoing.resend_at) {
                    timeout = true;
                    outgoing.fast_acks = Some(0);
                    let backoff = if self.retransmission.no_delay {
                        self.retransmission.rto / 2
                    } else {
                        self.retransmission.rto
                    };
                    outgoing.resend_delay = outgoing.resend_delay.saturating_add(backoff);
                } else {
                    continue;
                }
            } else {
                outgoing.resend_delay = self.retransmission.rto;
                self.transmitted_bytes = self.transmitted_bytes.wrapping_add(payload.len() as u64);
            }
            outgoing.sent_at = Some(now);
            outgoing.resend_at = now.wrapping_add(outgoing.resend_delay);
            outgoing.transmissions = outgoing.transmissions.saturating_add(1);
            self.dead_link |= outgoing.transmissions >= DEAD_LINK_TRANSMISSIONS;
            append(
                &mut packets,
                self.mtu,
                Segment {
                    command: Command::Push,
                    timestamp: now,
                    sequence: outgoing.sequence,
                    payload,
                    ..control
                },
            );
        }
        if self.congestion.enabled {
            if fast_recovery {
                self.congestion.recover_fast(
                    self.next_send.wrapping_sub(oldest),
                    self.retransmission.fast_resend,
                    mss,
                );
            }
            if timeout {
                self.congestion.recover_timeout(window, mss);
            }
            self.congestion.ensure_minimum(mss);
        }
        packets
    }
}

fn append(packets: &mut Vec<Vec<u8>>, mtu: usize, segment: Segment<'_>) {
    let size = HEADER_LEN + segment.payload.len();
    if packets
        .last()
        .is_none_or(|packet| packet.len() + size > mtu)
    {
        packets.push(Vec::with_capacity(mtu));
    }
    segment
        .encode(packets.last_mut().unwrap())
        .expect("segment bounded by u16 MTU");
}

fn before(left: u32, right: u32) -> bool {
    (left.wrapping_sub(right) as i32) < 0
}

fn invalid_packet() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid KCP datagram")
}
