//! Message ordering for a single authenticated control-channel epoch.

use std::collections::BTreeMap;

const RECEIVE_CAPACITY: u32 = 12;
const HALF_SEQUENCE_RANGE: u32 = 1 << 31;

pub struct ReceiveWindow<T> {
    next: u32,
    buffered: BTreeMap<u32, T>,
}

impl<T> ReceiveWindow<T> {
    pub fn new(first_message: u32) -> Self {
        Self {
            next: first_message,
            buffered: BTreeMap::new(),
        }
    }

    /// Admit a message from the current epoch after session and packet checks.
    /// Returns whether the sender should be acknowledged.
    pub fn admit(&mut self, message_id: u32, message: T) -> bool {
        let offset = message_id.wrapping_sub(self.next);
        if offset >= HALF_SEQUENCE_RANGE {
            return true;
        }
        if offset >= RECEIVE_CAPACITY {
            return false;
        }
        self.buffered.entry(message_id).or_insert(message);
        true
    }

    /// Removes the next contiguous message, leaving any gap in place.
    pub fn pop_ready(&mut self) -> Option<(u32, T)> {
        let id = self.next;
        let message = self.buffered.remove(&id)?;
        self.next = self.next.wrapping_add(1);
        Some((id, message))
    }

    pub(crate) fn has_ready(&self) -> bool {
        self.buffered.contains_key(&self.next)
    }
}
