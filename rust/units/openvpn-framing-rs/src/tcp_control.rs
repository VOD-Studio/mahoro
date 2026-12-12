//! A blocking byte stream over OpenVPN control epochs on TCP.

use std::collections::VecDeque;
use std::io::{self, Cursor, Read, Write};
use std::time::Instant;

use crate::client_control::{ClientControl, Event, MAX_CONTROL_PAYLOAD, PeerReset};
use crate::data_epoch::is_data_packet;
use crate::{append_tcp_packet, decode_tcp_packet};

const DATA_CAPACITY: usize = 256;

pub struct TcpControl<S> {
    io: S,
    client: ClientControl,
    frames: Vec<u8>,
    consumed: usize,
    read_payload: Cursor<Vec<u8>>,
    data_frames: VecDeque<Vec<u8>>,
    established: bool,
    write_frame: Vec<u8>,
    write_failed: bool,
}

impl<S: Read + Write> TcpControl<S> {
    /// Completes the initial reset on an already connected blocking transport.
    pub fn establish(io: S, mut client: ClientControl) -> io::Result<Self> {
        let reset = client.send_reset()?;
        let mut stream = Self {
            io,
            client,
            frames: Vec::new(),
            consumed: 0,
            read_payload: Cursor::new(Vec::new()),
            data_frames: VecDeque::new(),
            established: false,
            write_frame: Vec::new(),
            write_failed: false,
        };
        stream.write_packet(&reset)?;
        stream.flush()?;
        while stream.pump()? {
            if let Some(Event::ServerReset(_)) = stream.client.pop_event() {
                stream.established = true;
                stream.send_ack()?;
                return Ok(stream);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "OpenVPN server closed before the initial reset",
        ))
    }

    /// Sends an already protected data packet on the same TCP connection as TLS control traffic.
    pub fn write_data(&mut self, packet: &[u8]) -> io::Result<()> {
        if !is_data_packet(packet) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not an OpenVPN data packet",
            ));
        }
        self.send_ack()?;
        self.write_packet(packet)?;
        self.flush()
    }

    /// Receives one protected data packet while preserving interleaved control data for TLS.
    pub fn read_data(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(packet) = self.data_frames.pop_front() {
                return Ok(Some(packet));
            }
            if !self.pump()? {
                return Ok(None);
            }
            self.send_ack()?;
        }
    }

    /// Waits for a peer soft reset while collecting interleaved traffic.
    pub fn wait_for_peer_reset(&mut self) -> io::Result<PeerReset> {
        loop {
            if let Some(reset) = self.client.pending_peer_reset() {
                return Ok(reset);
            }
            if !self.pump()? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.send_ack()?;
        }
    }

    /// Sends the new epoch's response after the caller drains the old TLS stream.
    pub fn respond_to_peer_reset(&mut self) -> io::Result<()> {
        if self.read_payload.position() < self.read_payload.get_ref().len() as u64
            || self.client.has_ready_payload()
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "OpenVPN previous control payload is still ready",
            ));
        }
        let packet = self.client.respond_to_peer_reset()?;
        self.write_packet(&packet)?;
        self.flush()
    }

    fn pump(&mut self) -> io::Result<bool> {
        loop {
            let remaining = &self.frames[self.consumed..];
            if let Some(packet) = decode_tcp_packet(remaining)? {
                let data = is_data_packet(packet.payload);
                if data && self.data_frames.len() == DATA_CAPACITY {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "OpenVPN TCP data queue is full",
                    ));
                }
                self.consumed = self.frames.len() - packet.remaining.len();
                if data {
                    if self.established {
                        self.data_frames.push_back(packet.payload.to_vec());
                    }
                    return Ok(true);
                }
                match self.client.input(packet.payload, Instant::now()) {
                    Ok(()) => return Ok(true),
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => continue,
                    Err(error) => return Err(error),
                }
            }
            if self.consumed != 0 {
                self.frames.drain(..self.consumed);
                self.consumed = 0;
            }
            let mut chunk = [0; 4096];
            match self.io.read(&mut chunk) {
                Ok(0) if self.frames.is_empty() => return Ok(false),
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated OpenVPN TCP frame",
                    ));
                }
                Ok(count) => self.frames.extend_from_slice(&chunk[..count]),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }

    fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        if self.write_failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.write_frame.clear();
        append_tcp_packet(&mut self.write_frame, packet)?;
        let result = self.io.write_all(&self.write_frame);
        self.write_failed = result.is_err();
        result
    }

    fn send_ack(&mut self) -> io::Result<()> {
        if let Some(ack) = self.client.take_ack()? {
            self.write_packet(&ack)?;
            self.flush()?;
        }
        Ok(())
    }
}

impl<S: Read + Write> Read for TcpControl<S> {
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
                None => {
                    if !self.pump()? {
                        return Ok(0);
                    }
                    self.send_ack()?;
                }
            }
        }
    }
}

impl<S: Read + Write> Write for TcpControl<S> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        if self.write_failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.send_ack()?;
        let count = input.len().min(MAX_CONTROL_PAYLOAD);
        let packet = self.client.send_control(input[..count].to_vec())?;
        self.write_packet(&packet)?;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.write_failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let result = self.io.flush();
        self.write_failed = result.is_err();
        result
    }
}
