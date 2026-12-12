//! Replay admission for authenticated OpenVPN control packets.

use std::time::{Duration, Instant};

const WINDOW: usize = 64;
const BACKTRACK: Duration = Duration::from_secs(15);

#[derive(Clone, Copy)]
enum Slot {
    Empty,
    Accepted(Instant),
    Expired,
}

pub struct ReplayWindow {
    timestamp: Option<u32>,
    highest: u32,
    slots: [Slot; WINDOW],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self {
            timestamp: None,
            highest: 0,
            slots: [Slot::Empty; WINDOW],
        }
    }
}

impl ReplayWindow {
    /// Checks an already authenticated packet ID and timestamp using the local receipt time.
    /// The window belongs to the control session and survives changes of the TLS key epoch.
    pub fn admit(&mut self, packet_id: u32, timestamp: u32, now: Instant) -> bool {
        if packet_id == 0 {
            return false;
        }
        match self.timestamp {
            Some(current) if timestamp < current => return false,
            Some(current) if timestamp == current => self.expire_old_slots(now),
            _ => {
                self.timestamp = Some(timestamp);
                self.highest = packet_id;
                self.slots = [Slot::Empty; WINDOW];
                self.slots[0] = Slot::Accepted(now);
                return true;
            }
        }
        if packet_id > self.highest {
            let shift = ((packet_id - self.highest) as usize).min(WINDOW);
            self.slots.copy_within(..WINDOW - shift, shift);
            self.slots[..shift].fill(Slot::Empty);
            self.highest = packet_id;
        }
        let offset = (self.highest - packet_id) as usize;
        if let Some(slot @ Slot::Empty) = self.slots.get_mut(offset) {
            *slot = Slot::Accepted(now);
            true
        } else {
            false
        }
    }

    fn expire_old_slots(&mut self, now: Instant) {
        for index in 0..WINDOW {
            match self.slots[index] {
                Slot::Expired => break,
                Slot::Accepted(at) if now.saturating_duration_since(at) > BACKTRACK => {
                    self.slots[index..].fill(Slot::Expired);
                    break;
                }
                _ => {}
            }
        }
    }
}
