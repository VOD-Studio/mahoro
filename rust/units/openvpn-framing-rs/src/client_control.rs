//! Datagram-driven client control state for OpenVPN key epochs.

use std::io;
use std::time::Instant;

use crate::data_epochs::next_key_id;
use crate::receive_window::ReceiveWindow;
use crate::replay::ReplayWindow;
use crate::tls_auth::TlsAuth;
use crate::tls_crypt::{OpenedControl, TlsCrypt};
use crate::tls_crypt_v2::TlsCryptV2;
use crate::transmit::Transmit;
use crate::{ControlOpcode, ControlPacket, SessionId};

pub const MAX_CONTROL_PAYLOAD: usize = 1100;

#[derive(Clone)]
pub enum Protection {
    Plain,
    Auth(TlsAuth),
    Crypt(TlsCrypt),
    CryptV2(TlsCryptV2),
}

impl Protection {
    fn open(&self, input: &[u8]) -> io::Result<Option<OpenedControl>> {
        let opened = match self {
            Self::Plain => return Ok(None),
            Self::Auth(protection) => protection.unprotect(input),
            Self::Crypt(protection) => protection.unprotect(input),
            Self::CryptV2(protection) => protection.unprotect(input),
        };
        opened.map(Some)
    }
}

struct PacketWriter {
    protection: Protection,
    packet_id: u32,
    timestamp: u32,
}

impl PacketWriter {
    fn encode(&mut self, packet: &ControlPacket<'_>) -> io::Result<Vec<u8>> {
        if matches!(self.protection, Protection::Plain) {
            let mut output = Vec::new();
            packet.append(&mut output)?;
            return Ok(output);
        }
        self.packet_id = self
            .packet_id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("OpenVPN control packet IDs exhausted"))?;
        let (id, time) = (self.packet_id, self.timestamp);
        match &self.protection {
            Protection::Plain => unreachable!(),
            Protection::Auth(protection) => protection.protect(packet, id, time),
            Protection::Crypt(protection) => protection.protect(packet, id, time),
            Protection::CryptV2(protection) => protection.protect(packet, id, time),
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum Event {
    ServerReset(SessionId),
    Payload(Vec<u8>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerReset {
    pub key_id: u8,
    pub received_at: Instant,
}

pub struct ClientControl {
    local: SessionId,
    remote: Option<SessionId>,
    started: bool,
    key_id: u8,
    peer_reset: Option<PeerReset>,
    writer: PacketWriter,
    transmit: Transmit,
    receive: ReceiveWindow<Event>,
    replay: ReplayWindow,
}

impl ClientControl {
    pub fn new(local: SessionId, protection: Protection, timestamp: u32) -> io::Result<Self> {
        if local == [0; 8] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "OpenVPN session ID must be nonzero",
            ));
        }
        Ok(Self {
            local,
            remote: None,
            started: false,
            key_id: 0,
            peer_reset: None,
            writer: PacketWriter {
                protection,
                packet_id: 0,
                timestamp,
            },
            transmit: Transmit::new(local, [0; 8]),
            receive: ReceiveWindow::new(0),
            replay: ReplayWindow::default(),
        })
    }

    pub fn send_reset(&mut self) -> io::Result<Vec<u8>> {
        if self.started {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "OpenVPN client reset already queued",
            ));
        }
        self.started = true;
        let opcode = if matches!(self.writer.protection, Protection::CryptV2(_)) {
            ControlOpcode::HardResetClientV3
        } else {
            ControlOpcode::HardResetClientV2
        };
        let packet = self.transmit.send(opcode, Vec::new())?;
        self.writer.encode(&packet)
    }

    pub fn send_control(&mut self, payload: Vec<u8>) -> io::Result<Vec<u8>> {
        if self.remote.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "OpenVPN server reset has not been received",
            ));
        }
        if payload.len() > MAX_CONTROL_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "OpenVPN TLS control payload exceeds 1100 bytes",
            ));
        }
        let packet = self.transmit.send(ControlOpcode::Control, payload)?;
        self.writer.encode(&packet)
    }

    pub fn take_ack(&mut self) -> io::Result<Option<Vec<u8>>> {
        let protected = !matches!(self.writer.protection, Protection::Plain);
        self.transmit
            .take_ack(protected)
            .map(|packet| self.writer.encode(&packet))
            .transpose()
    }

    pub(crate) fn local_session(&self) -> SessionId {
        self.local
    }

    pub fn pending_peer_reset(&self) -> Option<PeerReset> {
        self.peer_reset
    }

    pub(crate) fn has_ready_payload(&self) -> bool {
        self.receive.has_ready()
    }

    /// Adopts the saved soft reset after the caller drains the previous TLS stream.
    pub fn respond_to_peer_reset(&mut self) -> io::Result<Vec<u8>> {
        let reset = self.peer_reset.take().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "no OpenVPN peer soft reset is pending",
            )
        })?;
        self.key_id = reset.key_id;
        self.transmit.begin_epoch(reset.key_id);
        self.receive = ReceiveWindow::new(1);
        self.transmit.queue_acknowledgment(0);
        let packet = self.transmit.send(ControlOpcode::SoftReset, Vec::new())?;
        self.writer.encode(&packet)
    }

    pub fn retransmit(&mut self) -> io::Result<Vec<Vec<u8>>> {
        self.transmit
            .retransmit()
            .into_iter()
            .map(|packet| self.writer.encode(&packet))
            .collect()
    }

    /// Handles one control datagram. The caller can continue receiving after a bad frame.
    pub fn input(&mut self, input: &[u8], now: Instant) -> io::Result<()> {
        if let Some(opened) = self.writer.protection.open(input)? {
            self.accept(
                opened.packet()?,
                Some((opened.packet_id, opened.unix_time)),
                now,
            );
        } else {
            self.accept(ControlPacket::decode(input)?, None, now);
        }
        Ok(())
    }

    pub fn pop_event(&mut self) -> Option<Event> {
        self.receive.pop_ready().map(|(_, event)| event)
    }

    pub fn pending_messages(&self) -> usize {
        self.transmit.pending_messages()
    }

    fn accept(&mut self, packet: ControlPacket<'_>, protection: Option<(u32, u32)>, now: Instant) {
        if !self.started
            || packet.local_session == [0; 8]
            || (!packet.ack_ids.is_empty() && packet.ack_remote_session != self.local)
        {
            return;
        }
        let reset = matches!(
            packet.opcode,
            ControlOpcode::HardResetServerV1 | ControlOpcode::HardResetServerV2
        );
        if let Some(remote) = self.remote {
            if packet.local_session != remote {
                return;
            }
        } else if !reset || packet.message_id != 0 || packet.key_id != self.key_id {
            return;
        }
        if packet.opcode == ControlOpcode::SoftReset {
            if packet.key_id == next_key_id(self.key_id)
                && packet.message_id == 0
                && self.admit(protection, now)
            {
                self.peer_reset.get_or_insert(PeerReset {
                    key_id: packet.key_id,
                    received_at: now,
                });
                self.transmit.acknowledge_ids(&packet.ack_ids);
            }
            return;
        }
        if packet.key_id != self.key_id || (reset && self.key_id != 0) {
            return;
        }
        let event = match packet.opcode {
            ControlOpcode::HardResetServerV1 | ControlOpcode::HardResetServerV2 => {
                Event::ServerReset(packet.local_session)
            }
            ControlOpcode::Control => Event::Payload(packet.payload.to_vec()),
            ControlOpcode::Ack => {
                if self.admit(protection, now) {
                    self.transmit.acknowledge(&packet);
                }
                return;
            }
            _ => return,
        };
        if !self.admit(protection, now) {
            return;
        }
        if self.remote.is_none() {
            self.remote = Some(packet.local_session);
            self.transmit.set_remote_session(packet.local_session);
        }
        self.transmit.acknowledge(&packet);
        if self.receive.admit(packet.message_id, event) {
            self.transmit.queue_acknowledgment(packet.message_id);
        }
    }

    fn admit(&mut self, protection: Option<(u32, u32)>, now: Instant) -> bool {
        protection.is_none_or(|(id, time)| self.replay.admit(id, time, now))
    }
}
