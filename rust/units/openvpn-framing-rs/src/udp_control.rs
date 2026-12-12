//! OpenVPN control epochs on a connected UDP socket.

use std::collections::VecDeque;
use std::io::{self, Cursor, Read, Write};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use crate::client_control::{ClientControl, Event, MAX_CONTROL_PAYLOAD, PeerReset};
use crate::data_epoch::is_data_packet;

pub(crate) const RETRANSMIT_INTERVAL: Duration = Duration::from_secs(1);
const DATA_CAPACITY: usize = 256;

pub struct UdpControl {
    socket: UdpSocket,
    client: ClientControl,
    receive_buffer: Vec<u8>,
    read_payload: Cursor<Vec<u8>>,
    data_frames: VecDeque<Vec<u8>>,
    established: bool,
    deadline: Option<Instant>,
    retransmit_at: Option<Instant>,
}

impl UdpControl {
    /// Completes the initial reset on a connected blocking UDP socket.
    pub fn establish(
        socket: UdpSocket,
        mut client: ClientControl,
        deadline: Instant,
    ) -> io::Result<Self> {
        socket.peer_addr()?;
        let reset = client.send_reset()?;
        let mut stream = Self {
            socket,
            client,
            receive_buffer: vec![0; 65_536],
            read_payload: Cursor::new(Vec::new()),
            data_frames: VecDeque::new(),
            established: false,
            deadline: Some(deadline),
            retransmit_at: None,
        };
        stream.send_reliable(&reset)?;
        loop {
            stream.pump()?;
            if let Some(Event::ServerReset(_)) = stream.client.pop_event() {
                stream.established = true;
                return Ok(stream);
            }
        }
    }

    /// Sets the deadline shared by control and data operations on this socket.
    pub fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }

    pub fn write_data(&mut self, packet: &[u8]) -> io::Result<()> {
        if !is_data_packet(packet) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not an OpenVPN data packet",
            ));
        }
        self.check_deadline(Instant::now())?;
        self.send_due_retransmission(Instant::now())?;
        self.send(packet)
    }

    /// Receives an encrypted data packet and services pending control traffic.
    pub fn read_data(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(packet) = self.data_frames.pop_front() {
                return Ok(packet);
            }
            self.pump()?;
        }
    }

    /// Waits for a peer soft reset while servicing reliable sends and receiving data.
    pub fn wait_for_peer_reset(&mut self) -> io::Result<PeerReset> {
        loop {
            if let Some(reset) = self.client.pending_peer_reset() {
                return Ok(reset);
            }
            self.pump()?;
        }
    }

    /// Sends the new epoch's response after the caller drains the old TLS stream.
    pub fn respond_to_peer_reset(&mut self) -> io::Result<()> {
        self.check_deadline(Instant::now())?;
        if self.read_payload.position() < self.read_payload.get_ref().len() as u64
            || self.client.has_ready_payload()
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "OpenVPN previous control payload is still ready",
            ));
        }
        let packet = self.client.respond_to_peer_reset()?;
        self.retransmit_at = None;
        self.send_reliable(&packet)
    }

    fn pump(&mut self) -> io::Result<()> {
        if self.data_frames.len() > DATA_CAPACITY {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "OpenVPN UDP data queue is full",
            ));
        }
        loop {
            let now = Instant::now();
            self.check_deadline(now)?;
            self.send_due_retransmission(now)?;
            let wake = [self.deadline, self.retransmit_at]
                .into_iter()
                .flatten()
                .min();
            self.socket.set_read_timeout(wake.map(|at| {
                at.saturating_duration_since(now)
                    .max(Duration::from_millis(1))
            }))?;
            let count = match self.socket.recv(&mut self.receive_buffer) {
                Ok(count) if count != 0 => count,
                Ok(_) => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            let packet = &self.receive_buffer[..count];
            if is_data_packet(packet) {
                if self.established {
                    self.data_frames.push_back(packet.to_vec());
                }
                return Ok(());
            }
            match self.client.input(packet, Instant::now()) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::InvalidData => continue,
                Err(error) => return Err(error),
            }
            if self.client.pending_messages() == 0 {
                self.retransmit_at = None;
            }
            if let Some(ack) = self.client.take_ack()? {
                self.send(&ack)?;
            }
            return Ok(());
        }
    }

    fn check_deadline(&self, now: Instant) -> io::Result<()> {
        if self.deadline.is_some_and(|deadline| now >= deadline) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "OpenVPN UDP deadline",
            ));
        }
        Ok(())
    }

    fn send_reliable(&mut self, packet: &[u8]) -> io::Result<()> {
        self.retransmit_at
            .get_or_insert_with(|| Instant::now() + RETRANSMIT_INTERVAL);
        self.send(packet)
    }

    fn send_due_retransmission(&mut self, now: Instant) -> io::Result<()> {
        if self.retransmit_at.is_some_and(|at| now >= at) {
            let packets = self.client.retransmit()?;
            self.retransmit_at = (!packets.is_empty()).then_some(now + RETRANSMIT_INTERVAL);
            for packet in packets {
                self.send(&packet)?;
            }
        }
        Ok(())
    }

    fn send(&self, packet: &[u8]) -> io::Result<()> {
        if self.socket.send(packet)? != packet.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}

impl Read for UdpControl {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            let count = self.read_payload.read(output)?;
            if count != 0 {
                return Ok(count);
            }
            match self.client.pop_event() {
                Some(Event::Payload(bytes)) => self.read_payload = Cursor::new(bytes),
                Some(Event::ServerReset(_)) => continue,
                None => self.pump()?,
            }
        }
    }
}

impl Write for UdpControl {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        let now = Instant::now();
        self.check_deadline(now)?;
        self.send_due_retransmission(now)?;
        let count = input.len().min(MAX_CONTROL_PAYLOAD);
        let packet = self.client.send_control(input[..count].to_vec())?;
        self.send_reliable(&packet)?;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        let now = Instant::now();
        self.check_deadline(now)?;
        self.send_due_retransmission(now)
    }
}
