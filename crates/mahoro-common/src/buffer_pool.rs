//! Bounded, reusable buffers for transient network I/O.

use std::cell::RefCell;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

const MIN_CLASS: usize = 64;
const MAX_CLASS: usize = 65_536;
const CLASSES: usize = (MAX_CLASS.ilog2() - MIN_CLASS.ilog2() + 1) as usize;

/// Socket receive buffer length for the pinned UDP packet readers.
pub const UDP_RECEIVE_BUFFER_SIZE: usize = if cfg!(feature = "low-memory") {
    8 * 1024
} else {
    16 * 1024
};

type Slots = [Option<Vec<u8>>; CLASSES];
type Shared = Mutex<Slots>;

struct Registry {
    workers: Vec<Weak<Shared>>,
    limits: [usize; CLASSES + 1],
}

static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
    workers: Vec::new(),
    limits: [0; CLASSES + 1],
});
const PRIVATE: usize = usize::MAX;
static LIMIT: AtomicUsize = AtomicUsize::new(PRIVATE);

/// A process pool can serve several embedded tunnels. The strictest live
/// lease wins; dropping an old tunnel cannot reset another tunnel's cap.
pub struct PoolBudget {
    classes: usize,
}

impl Default for PoolBudget {
    fn default() -> Self {
        let mut lease = Self { classes: PRIVATE };
        lease.change(CLASSES);
        lease
    }
}

impl PoolBudget {
    /// Lower the largest class retained by each worker and synchronously
    /// release idle buffers above it, returning their actual capacity in bytes.
    pub fn set_max_bytes(&mut self, bytes: usize) -> usize {
        self.change((0..CLASSES).take_while(|n| MIN_CLASS << n <= bytes).count())
    }

    pub fn max_bytes() -> usize {
        match LIMIT.load(Ordering::Acquire) {
            PRIVATE => MAX_CLASS,
            0 => 0,
            classes => MIN_CLASS << (classes - 1),
        }
    }

    fn change(&mut self, classes: usize) -> usize {
        let mut registry = REGISTRY.lock().expect("buffer pool registry");
        if self.classes != PRIVATE {
            registry.limits[self.classes] -= 1;
        }
        self.classes = classes;
        if classes != PRIVATE {
            registry.limits[classes] += 1;
        }
        let limit = registry
            .limits
            .iter()
            .position(|n| *n > 0)
            .unwrap_or(PRIVATE);
        if LIMIT.swap(limit, Ordering::AcqRel) <= limit || limit == CLASSES {
            return 0;
        }
        let mut released = 0;
        registry.workers.retain(|worker| {
            let Some(worker) = worker.upgrade() else {
                return false;
            };
            released += discard(&mut worker.lock().expect("worker buffers"), limit);
            true
        });
        released
    }
}

impl Drop for PoolBudget {
    fn drop(&mut self) {
        self.change(PRIVATE);
    }
}

fn discard(slots: &mut Slots, limit: usize) -> usize {
    slots[limit..]
        .iter_mut()
        .filter_map(Option::take)
        .map(|buf| buf.capacity())
        .sum()
}

struct Worker {
    local: Slots,
    shared: Option<Arc<Shared>>,
}

thread_local! {
    static BUFFERS: RefCell<Worker> = const {
        RefCell::new(Worker { local: [const { None }; CLASSES], shared: None })
    };
}

// The usual private path requires neither registration nor locking. Only
// workers used while a lease is active publish their idle slots for trimming.
impl Worker {
    fn access<T>(&mut self, class: usize, f: impl FnOnce(&mut Option<Vec<u8>>) -> T) -> Option<T> {
        if LIMIT.load(Ordering::Acquire) == PRIVATE {
            if let Some(worker) = self.shared.take() {
                self.local = std::mem::take(&mut *worker.lock().expect("worker buffers"));
            }
            return Some(f(&mut self.local[class]));
        }
        let worker = self.shared.get_or_insert_with(|| {
            let mut registry = REGISTRY.lock().expect("buffer pool registry");
            registry.workers.retain(|worker| worker.strong_count() != 0);
            discard(&mut self.local, LIMIT.load(Ordering::Acquire).min(CLASSES));
            let worker = Arc::new(Mutex::new(std::mem::take(&mut self.local)));
            registry.workers.push(Arc::downgrade(&worker));
            worker
        });
        let mut slots = worker.lock().expect("worker buffers");
        (class < LIMIT.load(Ordering::Acquire)).then(|| f(&mut slots[class]))
    }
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
                .try_with(|worker| worker.borrow_mut().access(class, Option::take))
                .ok()
                .flatten()
        });
        let storage = match existing {
            Some(Some(mut storage)) => {
                storage[..len].fill(0);
                storage
            }
            Some(None) => vec![0; capacity],
            // A class that cannot be retained needs no size-class padding.
            None => vec![0; len],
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
            let _ = BUFFERS.try_with(|worker| {
                worker.borrow_mut().access(class, |slot| {
                    if slot.is_none() {
                        *slot = Some(std::mem::take(&mut self.storage));
                    }
                })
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
