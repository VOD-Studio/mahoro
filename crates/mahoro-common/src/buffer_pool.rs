//! Bounded, reusable buffers for transient network I/O.

use std::cell::RefCell;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

const MIN_CLASS: usize = 64;
const MAX_CLASS: usize = 65_536;
const CLASSES: usize = (MAX_CLASS.ilog2() - MIN_CLASS.ilog2() + 1) as usize;
const SLOTS_PER_CLASS: usize = if cfg!(feature = "low-memory") { 2 } else { 4 };

/// Socket receive buffer length for the pinned UDP packet readers.
pub const UDP_RECEIVE_BUFFER_SIZE: usize = if cfg!(feature = "low-memory") {
    8 * 1024
} else {
    16 * 1024
};

/// A pooled backing vector together with `dirty_len`: every byte in
/// `storage[dirty_len..]` is guaranteed to be zero.
#[derive(Default)]
struct CachedBuf {
    storage: Vec<u8>,
    dirty_len: usize,
}

#[derive(Default)]
struct ClassBin {
    bufs: [Option<CachedBuf>; SLOTS_PER_CLASS],
    len: usize,
}

impl ClassBin {
    const fn new() -> Self {
        Self {
            bufs: [const { None }; SLOTS_PER_CLASS],
            len: 0,
        }
    }

    #[inline]
    fn pop(&mut self) -> Option<CachedBuf> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        self.bufs[self.len].take()
    }

    #[inline]
    fn push(&mut self, buf: CachedBuf) {
        if self.len < SLOTS_PER_CLASS {
            self.bufs[self.len] = Some(buf);
            self.len += 1;
        }
    }

    fn discard(&mut self) -> usize {
        let mut released = 0;
        while let Some(buf) = self.pop() {
            released += buf.storage.capacity();
        }
        released
    }
}

type Slots = [ClassBin; CLASSES];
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
    slots[limit..].iter_mut().map(ClassBin::discard).sum()
}

struct Worker {
    local: Slots,
    shared: Option<Arc<Shared>>,
}

thread_local! {
    static BUFFERS: RefCell<Worker> = const {
        RefCell::new(Worker {
            local: [const { ClassBin::new() }; CLASSES],
            shared: None,
        })
    };
}

// The usual private path requires neither registration nor locking. Only
// workers used while a lease is active publish their idle slots for trimming.
impl Worker {
    fn access<T>(&mut self, class: usize, f: impl FnOnce(&mut ClassBin) -> T) -> Option<T> {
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

/// A scratch buffer with a fixed visible length. Dropping it releases the backing
/// allocation to the current worker.
///
/// [`PooledBuffer::new`] guarantees all bytes in `0..len` are zero, tracking a
/// per-buffer dirty high-water mark so unmodified buffers avoid redundant zero-fills.
pub struct PooledBuffer {
    storage: Vec<u8>,
    len: usize,
    dirty_len: usize,
}

impl PooledBuffer {
    /// Returns a pooled buffer of length `len` whose visible bytes are all zero.
    pub fn new(len: usize) -> Self {
        let capacity = if (1..=MAX_CLASS).contains(&len) {
            len.max(MIN_CLASS).next_power_of_two()
        } else {
            len
        };
        let existing = buffer_class(capacity).and_then(|class| {
            BUFFERS
                .try_with(|worker| worker.borrow_mut().access(class, ClassBin::pop))
                .ok()
                .flatten()
        });
        let (storage, dirty_len) = match existing {
            Some(Some(mut cached)) => {
                let to_zero = cached.dirty_len.min(len);
                if to_zero > 0 {
                    cached.storage[..to_zero].fill(0);
                }
                let next_dirty = if cached.dirty_len <= len {
                    0
                } else {
                    cached.dirty_len
                };
                (cached.storage, next_dirty)
            }
            Some(None) => (vec![0; capacity], 0),
            // A class that cannot be retained needs no size-class padding.
            None => (vec![0; len], 0),
        };
        Self {
            storage,
            len,
            dirty_len,
        }
    }

    /// Returns a pooled buffer of length `len` without zero-filling reused bytes.
    ///
    /// Intended for I/O read paths that immediately overwrite the returned slice via
    /// `ReadBuf` or `read_exact`. Releasing this buffer still marks `0..len` as dirty
    /// so subsequent [`PooledBuffer::new`] callers always observe zeros.
    pub fn new_unzeroed(len: usize) -> Self {
        let capacity = if (1..=MAX_CLASS).contains(&len) {
            len.max(MIN_CLASS).next_power_of_two()
        } else {
            len
        };
        let existing = buffer_class(capacity).and_then(|class| {
            BUFFERS
                .try_with(|worker| worker.borrow_mut().access(class, ClassBin::pop))
                .ok()
                .flatten()
        });
        let (storage, dirty_len) = match existing {
            Some(Some(cached)) => (cached.storage, cached.dirty_len.max(len)),
            Some(None) => (vec![0; capacity], 0),
            None => (vec![0; len], 0),
        };
        Self {
            storage,
            len,
            dirty_len,
        }
    }
}

fn buffer_class(capacity: usize) -> Option<usize> {
    (capacity.is_power_of_two() && (MIN_CLASS..=MAX_CLASS).contains(&capacity))
        .then(|| (capacity.ilog2() - MIN_CLASS.ilog2()) as usize)
}

impl Deref for PooledBuffer {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.storage[..self.len]
    }
}

impl DerefMut for PooledBuffer {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        if self.dirty_len < self.len {
            self.dirty_len = self.len;
        }
        &mut self.storage[..self.len]
    }
}

impl Drop for PooledBuffer {
    fn drop(&mut self) {
        if let Some(class) = buffer_class(self.storage.len()) {
            let dirty_len = self.dirty_len;
            let _ = BUFFERS.try_with(|worker| {
                worker.borrow_mut().access(class, |bin| {
                    if bin.len < SLOTS_PER_CLASS {
                        bin.push(CachedBuf {
                            storage: std::mem::take(&mut self.storage),
                            dirty_len,
                        });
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
        first[200] = 99;
        let address = first.as_ptr();
        drop(first);

        // Shrink reuse clears 0..129 and preserves the remaining dirty high-water mark.
        let second = PooledBuffer::new(129);
        assert_eq!(second.as_ptr(), address);
        assert!(second.iter().all(|byte| *byte == 0));
        drop(second);

        // Growing back to 255 must still clear index 200.
        let third = PooledBuffer::new(255);
        assert_eq!(third.as_ptr(), address);
        assert!(third.iter().all(|byte| *byte == 0));
        drop(third);

        // Bidirectional pair (2 buffers of the same class) reuses both allocations.
        let a = PooledBuffer::new(65_532);
        let b = PooledBuffer::new(65_532);
        let ptrs = [a.as_ptr(), b.as_ptr()];
        drop(a);
        drop(b);
        let c = PooledBuffer::new_unzeroed(65_532);
        let d = PooledBuffer::new_unzeroed(65_532);
        assert!(ptrs.contains(&c.as_ptr()));
        assert!(ptrs.contains(&d.as_ptr()));
        assert_ne!(c.as_ptr(), d.as_ptr());
    }
}
