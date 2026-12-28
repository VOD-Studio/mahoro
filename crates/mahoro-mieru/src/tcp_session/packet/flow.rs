//! One packet session. Acknowledgements are cumulative, independent of the
//! application's read rate. Buffered and out-of-order frames both consume the
//! advertised receive window.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use super::super::{MAX_DATA, control_kind, invalid_session};
use super::congestion::{ACK_DELAY, Congestion, MAX_WINDOW, MIN_WINDOW};
use crate::tcp_metadata::{
    DataDirection, MAX_SESSION_PAYLOAD, SegmentKind, SessionControl, TcpMetadata,
};
use crate::traffic::TrafficPattern;
use crate::udp_header::{AckMetadata, DatagramMetadata, DecodedPacket};

const TX_LIMIT: u8 = 20;
const TX_QUEUE: usize = 1024;
const IDLE: Duration = Duration::from_secs(60);
const EARLY_RETRANSMIT: u8 = 3;

pub(super) struct Frame {
    pub(super) metadata: DatagramMetadata,
    payload: Vec<u8>,
    low_entropy: bool,
}

impl From<DecodedPacket<'_>> for Frame {
    fn from(packet: DecodedPacket<'_>) -> Self {
        Self {
            metadata: packet.header.metadata,
            payload: packet.payload,
            low_entropy: packet.encoding.is_some(),
        }
    }
}

impl Frame {
    pub(super) fn id(&self) -> u32 {
        match self.metadata {
            DatagramMetadata::Segment(segment) => segment.session_id,
            DatagramMetadata::Ack(ack) => ack.session_id,
        }
    }

    pub(super) fn opens(&self) -> bool {
        matches!(
            self.metadata,
            DatagramMetadata::Segment(TcpMetadata {
                sequence: 0,
                kind: SegmentKind::Session {
                    control: SessionControl::OpenRequest,
                    status: 0
                },
                ..
            })
        )
    }

    pub(super) fn unknown_reply(&self, minute: u32) -> Option<DatagramMetadata> {
        let (kind, sequence) = match self.metadata {
            DatagramMetadata::Segment(TcpMetadata {
                kind:
                    SegmentKind::Session {
                        control: SessionControl::CloseRequest,
                        ..
                    },
                ..
            }) => (SessionControl::CloseResponse, 0),
            DatagramMetadata::Segment(TcpMetadata {
                kind:
                    SegmentKind::Data {
                        acknowledged_before,
                        ..
                    },
                ..
            }) => (SessionControl::CloseRequest, acknowledged_before),
            DatagramMetadata::Ack(ack) => (SessionControl::CloseRequest, ack.acknowledged_before),
            _ => return None,
        };
        Some(control(self.id(), sequence, minute, kind, 0))
    }

    fn sequence(&self) -> u32 {
        match self.metadata {
            DatagramMetadata::Segment(segment) => segment.sequence,
            DatagramMetadata::Ack(ack) => ack.sequence,
        }
    }
}

struct Flight {
    frame: Frame,
    sent: Instant,
    deadline: Instant,
    transmissions: u8,
    repeats: u8,
}

pub(super) struct Flow {
    id: u32,
    direction: DataDirection,
    established: bool,
    // Reordered data may establish a client before the peer's OPEN arrives.
    received_open: bool,
    profile: Arc<TrafficPattern>,
    low_entropy: bool,
    next_send: u32,
    next_recv: u32,
    next_read: u32,
    offset: usize,
    received: BTreeMap<u32, Vec<u8>>,
    queue: VecDeque<Frame>,
    flight: VecDeque<Flight>,
    peer_window: usize,
    congestion: Congestion,
    retransmit: Option<Instant>,
    ack_due: Option<Instant>,
    heartbeat: Duration,
    last_tx: Instant,
    last_rx: Instant,
    remote_close: Option<(u32, Instant)>,
    pub(super) closed: Option<SessionControl>,
}

fn heartbeat() -> Duration {
    Duration::from_millis(rand::random_range(4000..=6000))
}

fn control(
    id: u32,
    sequence: u32,
    minute: u32,
    kind: SessionControl,
    length: u16,
) -> DatagramMetadata {
    DatagramMetadata::Segment(TcpMetadata {
        minute,
        session_id: id,
        sequence,
        payload_len: length,
        suffix_padding: 0,
        kind: control_kind(kind),
    })
}

impl Flow {
    pub(super) fn new(
        id: u32,
        profile: Arc<TrafficPattern>,
        request: Option<Vec<u8>>,
        now: Instant,
    ) -> Self {
        let client = request.is_some();
        let low_entropy = client && profile.mode != 0;
        let mut pending = None;
        let payload = match request {
            Some(request) if low_entropy || request.len() > usize::from(MAX_SESSION_PAYLOAD) => {
                pending = Some(request);
                Vec::new()
            }
            other => other.unwrap_or_default(),
        };
        let open = if client {
            SessionControl::OpenRequest
        } else {
            SessionControl::OpenResponse
        };
        let mut state = Self {
            id,
            direction: if client {
                DataDirection::ClientToServer
            } else {
                DataDirection::ServerToClient
            },
            established: !client,
            received_open: false,
            profile,
            low_entropy,
            next_send: 1,
            next_recv: 0,
            next_read: 0,
            offset: 0,
            received: BTreeMap::new(),
            queue: VecDeque::from([Frame {
                metadata: control(id, 0, 0, open, payload.len() as u16),
                payload,
                low_entropy: false,
            }]),
            flight: VecDeque::new(),
            peer_window: MIN_WINDOW,
            congestion: Congestion::default(),
            retransmit: None,
            ack_due: None,
            heartbeat: heartbeat(),
            last_tx: now,
            last_rx: now,
            remote_close: None,
            closed: None,
        };
        if let Some(pending) = pending {
            state.queue_data(&pending);
        }
        state
    }

    fn opening(&self) -> bool {
        !self.established
    }

    fn chunk_size(&self) -> usize {
        if self.low_entropy {
            self.profile.max_payload(true)
        } else {
            crate::traffic::MAX_PACKET_PAYLOAD
        }
    }

    pub(super) fn can_queue(&self) -> bool {
        self.queue.len() + MAX_DATA.div_ceil(self.chunk_size()) <= TX_QUEUE
    }

    pub(super) fn drained(&self) -> bool {
        self.queue.is_empty() && self.flight.is_empty()
    }

    pub(super) fn queue_data(&mut self, bytes: &[u8]) {
        let size = self.chunk_size();
        for pdu in bytes.chunks(MAX_DATA) {
            let count = pdu.len().div_ceil(size);
            for (i, part) in pdu.chunks(size).enumerate() {
                let kind = SegmentKind::Data {
                    direction: self.direction,
                    acknowledged_before: 0,
                    receive_window: 0,
                    fragment: (count - i - 1) as u8,
                    prefix_padding: 0,
                };
                self.queue.push_back(Frame {
                    metadata: DatagramMetadata::Segment(TcpMetadata {
                        minute: 0,
                        session_id: self.id,
                        sequence: self.next_send,
                        payload_len: part.len() as u16,
                        suffix_padding: 0,
                        kind,
                    }),
                    payload: part.to_vec(),
                    low_entropy: self.low_entropy,
                });
                self.next_send = self.next_send.wrapping_add(1);
            }
        }
    }

    fn acknowledge(&mut self, before: u32, size: u16, explicit: bool, now: Instant) {
        self.peer_window = usize::from(size);
        while self
            .flight
            .front()
            .is_some_and(|f| before.wrapping_sub(f.frame.sequence()) as i32 > 0)
        {
            if let Some(acked) = self.flight.pop_front() {
                self.congestion.acknowledge(acked.sent, now);
            }
        }
        if self.flight.is_empty() {
            self.retransmit = None;
        }
        if explicit
            && let Some(first) = self.flight.front_mut()
            && first.frame.sequence() == before
            && first.transmissions == 1
        {
            first.repeats = first.repeats.saturating_add(1);
            if first.repeats >= EARLY_RETRANSMIT {
                self.retransmit = Some(now);
            }
        }
    }

    pub(super) fn input(&mut self, frame: Frame, now: Instant) -> io::Result<()> {
        self.last_rx = now;
        match frame.metadata {
            DatagramMetadata::Ack(ack) => {
                if ack.direction != self.direction {
                    self.acknowledge(ack.acknowledged_before, ack.receive_window, true, now);
                }
                return Ok(());
            }
            DatagramMetadata::Segment(segment) => match segment.kind {
                SegmentKind::Session { control, status } => {
                    let valid_open = match control {
                        SessionControl::OpenResponse => {
                            self.direction == DataDirection::ClientToServer
                        }
                        SessionControl::OpenRequest => {
                            self.direction == DataDirection::ServerToClient
                        }
                        SessionControl::CloseRequest => {
                            if status == 0
                                && segment.sequence.wrapping_sub(self.next_recv) as i32 > 0
                            {
                                // Wait briefly for missing pre-close segments before finalizing.
                                let deadline = now + self.congestion.remote_close_grace();
                                self.remote_close
                                    .get_or_insert((segment.sequence, deadline));
                                self.ack_due.get_or_insert(now + ACK_DELAY);
                            } else {
                                self.remote_close = None;
                                self.closed = Some(SessionControl::CloseRequest);
                            }
                            return Ok(());
                        }
                        SessionControl::CloseResponse => {
                            self.remote_close = None;
                            self.closed = Some(SessionControl::CloseResponse);
                            return Ok(());
                        }
                    };
                    if !valid_open || segment.sequence != 0 || status != 0 {
                        return Err(invalid_session());
                    }
                    if self.received_open {
                        // A retransmitted OPEN must not occupy a wrapped data slot.
                        self.ack_due.get_or_insert(now + ACK_DELAY);
                        return Ok(());
                    }
                    self.received_open = true;
                    self.established = true;
                }
                SegmentKind::Data {
                    direction,
                    acknowledged_before,
                    receive_window,
                    ..
                } => {
                    if direction == self.direction || segment.sequence == 0 && !self.received_open {
                        return Err(invalid_session());
                    }
                    if self.direction == DataDirection::ClientToServer {
                        self.established = true;
                    }
                    self.acknowledge(acknowledged_before, receive_window, false, now);
                    if direction == DataDirection::ClientToServer && frame.low_entropy {
                        self.low_entropy = self.profile.mode != 0;
                    }
                }
            },
        }
        self.ack_due.get_or_insert(now + ACK_DELAY);
        let seq = frame.sequence();
        if seq.wrapping_sub(self.next_read) >= MAX_WINDOW as u32 {
            return Ok(());
        }
        self.received.entry(seq).or_insert(frame.payload);
        while self.received.contains_key(&self.next_recv) {
            self.next_recv = self.next_recv.wrapping_add(1);
        }
        if let Some((target_seq, _)) = self.remote_close
            && self.next_recv.wrapping_sub(target_seq) as i32 >= 0
        {
            self.remote_close = None;
            self.closed = Some(SessionControl::CloseRequest);
        }
        self.advance(0, now);
        Ok(())
    }

    pub(super) fn readable(&self) -> &[u8] {
        self.received
            .get(&self.next_read)
            .map_or(&[], |data| &data[self.offset..])
    }

    pub(super) fn advance(&mut self, written: usize, now: Instant) {
        self.offset += written;
        while let Some(bytes) = self.received.get(&self.next_read) {
            if self.offset != bytes.len() {
                break;
            }
            if self.received.len() == MAX_WINDOW {
                self.ack_due.get_or_insert(now + ACK_DELAY);
            }
            self.received.remove(&self.next_read);
            self.next_read = self.next_read.wrapping_add(1);
            self.offset = 0;
        }
    }

    pub(super) fn deadline(&self) -> Instant {
        let mut deadline = self.last_rx + IDLE;
        if let Some(retransmit) = self.retransmit {
            deadline = deadline.min(retransmit);
        }
        if let Some((_, grace)) = self.remote_close {
            deadline = deadline.min(grace);
        }
        if !self.opening() {
            deadline = deadline.min(self.last_tx + self.heartbeat);
            if let Some(ack) = self.ack_due {
                deadline = deadline.min(ack);
            }
        }
        deadline
    }

    pub(super) fn output(
        &mut self,
        now: Instant,
        minute: u32,
        mut emit: impl FnMut(DatagramMetadata, &[u8], bool) -> io::Result<()>,
    ) -> io::Result<()> {
        if now >= self.last_rx + IDLE {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if let Some((_, grace)) = self.remote_close
            && now >= grace
        {
            self.remote_close = None;
            self.closed = Some(SessionControl::CloseRequest);
            return Ok(());
        }
        let window = (MAX_WINDOW - self.received.len()) as u16;
        let before = self.next_recv;
        let mut send = |frame: &Frame| {
            let DatagramMetadata::Segment(mut segment) = frame.metadata else {
                return Err(invalid_session());
            };
            segment.minute = minute;
            if let SegmentKind::Data {
                acknowledged_before,
                receive_window,
                ..
            } = &mut segment.kind
            {
                *acknowledged_before = before;
                *receive_window = window;
            }
            emit(
                DatagramMetadata::Segment(segment),
                &frame.payload,
                frame.low_entropy,
            )
        };
        if self.retransmit.is_some_and(|deadline| now >= deadline) {
            self.retransmit = None;
            let mut loss = false;
            let mut timeout = false;
            for flight in &mut self.flight {
                let fast = flight.repeats >= EARLY_RETRANSMIT && flight.transmissions == 1;
                if fast || now >= flight.deadline {
                    if flight.transmissions == TX_LIMIT {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    loss |= fast;
                    timeout |= !fast;
                    flight.transmissions += 1;
                    flight.sent = now;
                    flight.repeats = 0;
                    flight.deadline = now + self.congestion.retransmit_after(flight.transmissions);
                    send(&flight.frame)?;
                    self.last_tx = now;
                }
                self.retransmit = Some(
                    self.retransmit
                        .map_or(flight.deadline, |old| old.min(flight.deadline)),
                );
            }
            if timeout || loss {
                self.congestion.reduce(now, timeout);
            }
        }
        while self.peer_window > 0 && self.flight.len() < self.congestion.window() {
            if self.opening() && !self.queue.front().is_some_and(Frame::opens) {
                break;
            }
            let Some(frame) = self.queue.pop_front() else {
                break;
            };
            send(&frame)?;
            self.last_tx = now;
            self.peer_window -= 1;
            let deadline = now + self.congestion.retransmit_after(1);
            self.retransmit = Some(self.retransmit.map_or(deadline, |old| old.min(deadline)));
            self.flight.push_back(Flight {
                frame,
                sent: now,
                deadline,
                transmissions: 1,
                repeats: 0,
            });
        }
        if !self.opening()
            && (self.ack_due.is_some_and(|at| now >= at) || now >= self.last_tx + self.heartbeat)
        {
            emit(
                DatagramMetadata::Ack(AckMetadata {
                    minute,
                    session_id: self.id,
                    sequence: self.next_send.saturating_sub(1),
                    direction: self.direction,
                    acknowledged_before: self.next_recv,
                    receive_window: window,
                    prefix_padding: 0,
                    suffix_padding: 0,
                }),
                &[],
                false,
            )?;
            self.heartbeat = heartbeat();
            self.last_tx = now;
            self.ack_due = None;
        }
        Ok(())
    }

    pub(super) fn close(&mut self, minute: u32, kind: SessionControl) -> DatagramMetadata {
        let metadata = control(self.id, self.next_send, minute, kind, 0);
        self.next_send = self.next_send.wrapping_add(1);
        metadata
    }
}

#[cfg(test)]
mod tests;
