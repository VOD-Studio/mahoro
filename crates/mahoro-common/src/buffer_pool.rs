//! Bounded, reusable buffers for transient network I/O.

use std::cell::RefCell;
use std::ops::{Deref, DerefMut};

const MIN_CLASS: usize = 64;
const MAX_CLASS: usize = 65_536;
const CLASSES: usize = (MAX_CLASS.ilog2() - MIN_CLASS.ilog2() + 1) as usize;

/// Socket receive buffer length for the pinned UDP packet readers.
pub const UDP_RECEIVE_BUFFER_SIZE: usize = if cfg!(feature = "low-memory") {
    8 * 1024
} else {
    16 * 1024
};

thread_local! {
    static BUFFERS: RefCell<[Option<Vec<u8>>; CLASSES]> =
        const { RefCell::new([const { None }; CLASSES]) };
}

/// A zeroed scratch buffer with a fixed visible length. Dropping it releases the backing
/// allocation to the current worker.
pub struct PooledBuffer {
    storage: Vec<u8>,
    len: usize,
}

impl PooledBuffer {
    pub fn new(len: usize) -> Self {
        let capacity = if (1..=MAX_CLASS).contains(&len) {
            len.max(MIN_CLASS).next_power_of_two()
        } else {
            len
        };
        let existing = buffer_class(capacity).and_then(|class| {
            BUFFERS
                .try_with(|slots| slots.borrow_mut()[class].take())
                .ok()
                .flatten()
        });
        let storage = match existing {
            Some(mut storage) => {
                storage[..len].fill(0);
                storage
            }
            None => vec![0; capacity],
        };
        Self { storage, len }
    }
}

fn buffer_class(capacity: usize) -> Option<usize> {
    (capacity.is_power_of_two() && (MIN_CLASS..=MAX_CLASS).contains(&capacity))
        .then(|| (capacity.ilog2() - MIN_CLASS.ilog2()) as usize)
}

impl Deref for PooledBuffer {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.storage[..self.len]
    }
}

impl DerefMut for PooledBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.storage[..self.len]
    }
}

impl Drop for PooledBuffer {
    fn drop(&mut self) {
        if let Some(class) = buffer_class(self.storage.len()) {
            let _ = BUFFERS.try_with(|slots| {
                let mut slots = slots.borrow_mut();
                if slots[class].is_none() {
                    slots[class] = Some(std::mem::take(&mut self.storage));
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacities_and_reuse_follow_network_frame_size_classes() {
        for (len, capacity) in [
            (0, 0),
            (1, 64),
            (63, 64),
            (64, 64),
            (65, 128),
            (1024, 1024),
            (1025, 2048),
            (65535, 65536),
            (65536, 65536),
            (65537, 65537),
        ] {
            let buffer = PooledBuffer::new(len);
            assert_eq!(buffer.len(), len);
            assert_eq!(buffer.storage.len(), capacity);
        }

        let mut first = PooledBuffer::new(255);
        first[0] = 42;
        let address = first.as_ptr();
        drop(first);
        let second = PooledBuffer::new(129);
        assert_eq!(second.as_ptr(), address);
        assert!(second.iter().all(|byte| *byte == 0));
    }
}
