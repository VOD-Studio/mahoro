//! A standard KCP byte stream driven by datagrams and a monotonic clock.

use std::collections::{HashMap, VecDeque};
use std::io;

use crate::wire::{Command, HEADER_LEN, Segment};

const INITIAL_RTO: u32 = 200;
const INITIAL_REMOTE_WINDOW: u16 = 32;

pub struct Session {
    conversation: u32,
    mtu: usize,
    send_window: usize,
    receive_window: usize,
    remote_window: u16,
    next_send: u32,
    next_receive: u32,
    queued: VecDeque<Vec<u8>>,
    in_flight: VecDeque<Outgoing>,
    reordered: HashMap<u32, Vec<u8>>,
    readable: VecDeque<Vec<u8>>,
    read_offset: usize,
    acks: Vec<(u32, u32)>,
    advertise_window: bool,
}

struct Outgoing {
    sequence: u32,
    data: Vec<u8>,
    resend_at: Option<u32>,
    resend_delay: u32,
}

impl Session {
    pub fn new(
        conversation: u32,
        mtu: u16,
        send_window: u16,
        receive_window: u16,
    ) -> io::Result<Self> {
        if mtu < 50 || send_window == 0 || receive_window == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid KCP settings",
            ));
        }
        Ok(Self {
            conversation,
            mtu: usize::from(mtu),
            send_window: usize::from(send_window),
            receive_window: usize::from(receive_window),
            remote_window: INITIAL_REMOTE_WINDOW,
            next_send: 0,
            next_receive: 0,
            queued: VecDeque::new(),
            in_flight: VecDeque::new(),
            reordered: HashMap::new(),
            readable: VecDeque::new(),
            read_offset: 0,
            acks: Vec::new(),
            advertise_window: false,
        })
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
        written
    }

    pub fn pending_segments(&self) -> usize {
        self.queued.len() + self.in_flight.len()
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

    /// Process an incoming datagram. Use `flush` to send any resulting acknowledgments.
    pub fn input(&mut self, mut packet: &[u8]) -> io::Result<()> {
        if packet.len() < HEADER_LEN {
            return Err(invalid_packet());
        }
        while packet.len() >= HEADER_LEN {
            let segment = Segment::decode(&mut packet).ok_or_else(invalid_packet)?;
            if segment.conversation != self.conversation {
                return Err(invalid_packet());
            }
            self.remote_window = segment.receiving_window;
            if !before(self.next_send, segment.unacknowledged) {
                self.in_flight
                    .retain(|sent| !before(sent.sequence, segment.unacknowledged));
            }
            match segment.command {
                Command::Push => self.input_data(segment),
                Command::Ack => self
                    .in_flight
                    .retain(|sent| sent.sequence != segment.sequence),
                Command::WindowAsk => self.advertise_window = true,
                Command::WindowTell => (),
            }
        }
        Ok(())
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
            self.readable.push_back(next);
            self.next_receive = self.next_receive.wrapping_add(1);
        }
    }

    /// Emit available sends, ACKs, window updates, and expired retransmissions.
    pub fn flush(&mut self, now: u32) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        let mut control = Segment {
            conversation: self.conversation,
            command: Command::Ack,
            fragment: 0,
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
        if std::mem::take(&mut self.advertise_window) {
            control.command = Command::WindowTell;
            append(&mut packets, self.mtu, control);
        }

        let window = self.send_window.min(usize::from(self.remote_window)) as u32;
        let oldest = self
            .in_flight
            .front()
            .map_or(self.next_send, |outgoing| outgoing.sequence);
        while before(self.next_send, oldest.wrapping_add(window)) {
            let Some(data) = self.queued.pop_front() else {
                break;
            };
            self.in_flight.push_back(Outgoing {
                sequence: self.next_send,
                data,
                resend_at: None,
                resend_delay: INITIAL_RTO,
            });
            self.next_send = self.next_send.wrapping_add(1);
        }
        for outgoing in &mut self.in_flight {
            if let Some(deadline) = outgoing.resend_at {
                if before(now, deadline) {
                    continue;
                }
                outgoing.resend_delay = (outgoing.resend_delay + INITIAL_RTO).min(60_000);
            }
            outgoing.resend_at = Some(now.wrapping_add(outgoing.resend_delay));
            append(
                &mut packets,
                self.mtu,
                Segment {
                    command: Command::Push,
                    timestamp: now,
                    sequence: outgoing.sequence,
                    payload: &outgoing.data,
                    ..control
                },
            );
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
