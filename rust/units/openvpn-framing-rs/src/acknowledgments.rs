//! Reliable control acknowledgments scheduled for one key epoch.

use std::collections::VecDeque;

use crate::MAX_ACK_IDS;

const PIGGYBACK_LIMIT: usize = 4;

#[derive(Default)]
pub struct Acknowledgments {
    pending: VecDeque<u32>,
    recent: Vec<u32>,
}

impl Acknowledgments {
    pub fn queue(&mut self, message_id: u32) {
        if !self.pending.contains(&message_id) {
            self.pending.push_back(message_id);
        }
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Starts a key epoch with an empty acknowledgment history.
    pub fn reset(&mut self) {
        self.pending.clear();
        self.recent.clear();
    }

    /// Reliable control packets include up to four acknowledgments.
    pub fn take_for_control(&mut self) -> Vec<u32> {
        self.take(PIGGYBACK_LIMIT)
    }

    /// Dedicated ACK packets have room for eight IDs on a protected channel.
    pub fn take_for_ack(&mut self, protected: bool) -> Option<Vec<u32>> {
        if self.pending.is_empty() {
            return None;
        }
        let limit = if protected {
            MAX_ACK_IDS
        } else {
            PIGGYBACK_LIMIT
        };
        Some(self.take(limit))
    }

    fn take(&mut self, limit: usize) -> Vec<u32> {
        let count = self.pending.len().min(limit);
        for id in self.pending.drain(..count).rev() {
            if let Some(index) = self.recent.iter().position(|candidate| *candidate == id) {
                self.recent.remove(index);
            } else if self.recent.len() == MAX_ACK_IDS {
                self.recent.pop();
            }
            self.recent.insert(0, id);
        }
        self.recent[..self.recent.len().min(limit)].to_vec()
    }
}
