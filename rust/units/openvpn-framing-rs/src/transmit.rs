//! Reliable messages awaiting acknowledgment in one control-channel epoch.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::io;

use crate::acknowledgments::Acknowledgments;
use crate::{ControlOpcode, ControlPacket, KEY_ID_MASK, SessionId};

pub struct Transmit {
    local: SessionId,
    remote: SessionId,
    key_id: u8,
    next_message: u32,
    pending: BTreeMap<u32, Message>,
    acknowledgments: Acknowledgments,
}

struct Message {
    opcode: ControlOpcode,
    payload: Vec<u8>,
}

impl Transmit {
    pub fn new(local: SessionId, remote: SessionId) -> Self {
        Self {
            local,
            remote,
            key_id: 0,
            next_message: 0,
            pending: BTreeMap::new(),
            acknowledgments: Acknowledgments::default(),
        }
    }

    pub fn begin_epoch(&mut self, key_id: u8) {
        self.key_id = key_id & KEY_ID_MASK;
        self.next_message = 0;
        self.pending.clear();
        self.acknowledgments.reset();
    }

    pub fn set_remote_session(&mut self, remote: SessionId) {
        self.remote = remote;
    }

    pub fn queue_acknowledgment(&mut self, message_id: u32) {
        self.acknowledgments.queue(message_id);
    }

    pub fn pending_messages(&self) -> usize {
        self.pending.len()
    }

    pub fn pending_acknowledgments(&self) -> usize {
        self.acknowledgments.pending()
    }

    /// Assign a reliable message ID. The pending message stays available if its write fails.
    pub fn send(
        &mut self,
        opcode: ControlOpcode,
        payload: Vec<u8>,
    ) -> io::Result<ControlPacket<'_>> {
        if opcode == ControlOpcode::Ack {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "OpenVPN ACKs have no reliable message ID",
            ));
        }
        let id = self.next_message;
        let Entry::Vacant(slot) = self.pending.entry(id) else {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "OpenVPN reliable message ID is still pending",
            ));
        };
        let message = slot.insert(Message { opcode, payload });
        self.next_message = id.wrapping_add(1);
        Ok(ControlPacket {
            opcode,
            key_id: self.key_id,
            local_session: self.local,
            ack_ids: self.acknowledgments.take_for_control(),
            ack_remote_session: self.remote,
            message_id: id,
            payload: &message.payload,
        })
    }

    pub fn take_ack(&mut self, protected: bool) -> Option<ControlPacket<'_>> {
        Some(ControlPacket {
            opcode: ControlOpcode::Ack,
            key_id: self.key_id,
            local_session: self.local,
            ack_ids: self.acknowledgments.take_for_ack(protected)?,
            ack_remote_session: self.remote,
            message_id: 0,
            payload: &[],
        })
    }

    /// Acknowledgments from a different session or epoch leave the send queue intact.
    /// The caller verifies control protection and admission before calling this method.
    pub fn acknowledge(&mut self, packet: &ControlPacket<'_>) {
        if self.remote == [0; 8]
            || packet.local_session != self.remote
            || packet.ack_remote_session != self.local
            || packet.key_id != self.key_id
        {
            return;
        }
        self.acknowledge_ids(&packet.ack_ids);
    }

    pub(crate) fn acknowledge_ids(&mut self, ids: &[u32]) {
        for id in ids {
            self.pending.remove(id);
        }
    }

    /// Retry the pending messages with one shared, current acknowledgment batch.
    pub fn retransmit(&mut self) -> Vec<ControlPacket<'_>> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        let ack_ids = self.acknowledgments.take_for_control();
        self.pending
            .iter()
            .map(|(&message_id, message)| ControlPacket {
                opcode: message.opcode,
                key_id: self.key_id,
                local_session: self.local,
                ack_ids: ack_ids.clone(),
                ack_remote_session: self.remote,
                message_id,
                payload: &message.payload,
            })
            .collect()
    }
}
