//! Source-affine admission to the tunnel's UDP session queues.

mod inbox;

pub use inbox::{PacketSource, SessionInbox, SessionSender};

use mahoro_common::atomic::AtomicU64;
use std::collections::VecDeque;
use std::hash::{BuildHasher, RandomState};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use tokio::runtime::Handle;
use tokio::sync::{Notify, mpsc};
use tokio::task::AbortHandle;

const DISPATCH_CAPACITY: usize = 64;

type Job = Box<dyn FnOnce() + Send>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UdpAssociationId(u64);

impl UdpAssociationId {
    /// Creates a key for a UDP association whose identity isn't its source socket.
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

impl Default for UdpAssociationId {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum UdpDispatchKey {
    Source(SocketAddr),
    Association(UdpAssociationId),
}

// A direct handoff still occupies the partition's one unbuffered slot
// until the session takes the packet. Do not keep that session alive.
trait SessionQueue: Send + Sync {
    fn pending(&self) -> bool;
}

impl<T: Send> SessionQueue for mpsc::Sender<T> {
    fn pending(&self) -> bool {
        self.capacity() != self.max_capacity() && !self.is_closed()
    }
}

/// An idle partition can deliver directly to an empty session queue. The
/// reservation and send must finish synchronously, before the builder returns.
pub struct UdpHandoff<'a>(&'a mut Option<Weak<dyn SessionQueue>>);

impl UdpHandoff<'_> {
    pub fn reserve<'a, T: Send + 'static>(
        self,
        sender: &'a Arc<mpsc::Sender<T>>,
    ) -> Option<mpsc::Permit<'a, T>> {
        if sender.pending() {
            return None;
        }
        let permit = sender.try_reserve().ok()?;
        let queue = Arc::downgrade(sender);
        *self.0 = Some(queue);
        Some(permit)
    }
}

#[derive(Default)]
struct DispatcherState {
    waiting: bool,
    handoff: Option<Job>,
    delivered: Option<Weak<dyn SessionQueue>>,
    buffered: VecDeque<Job>,
}

impl DispatcherState {
    fn push(&mut self, build: impl FnOnce(Option<UdpHandoff<'_>>) -> Option<Job>) -> bool {
        if !self.waiting {
            if self.buffered.len() < DISPATCH_CAPACITY
                && let Some(job) = build(None)
            {
                self.buffered.push_back(job);
            }
            return false;
        }

        let outstanding = self
            .delivered
            .take()
            .and_then(|queue| queue.upgrade())
            .is_some_and(|queue| queue.pending());
        if outstanding {
            // The first packet is still in the session. Wake the worker for
            // subsequent packets, charging them against the 64 FIFO slots.
            let Some(job) = build(None) else { return false };
            self.buffered.push_back(job);
        } else {
            let Some(job) = build(Some(UdpHandoff(&mut self.delivered))) else {
                return false;
            };
            self.handoff = Some(job);
        }
        self.waiting = false;
        true
    }

    fn next(&mut self) -> Option<Job> {
        let job = self.handoff.take().or_else(|| self.buffered.pop_front());
        self.waiting = job.is_none();
        job
    }
}

#[derive(Default)]
struct Partition {
    state: Mutex<DispatcherState>,
    ready: Notify,
}

impl Partition {
    fn enqueue(&self, build: impl FnOnce(Option<UdpHandoff<'_>>) -> Option<Job>) {
        let wake = self
            .state
            .lock()
            .expect("UDP dispatch partition")
            .push(build);
        if wake {
            self.ready.notify_one();
        }
    }

    async fn run(self: Arc<Self>) {
        loop {
            let job = self.state.lock().expect("UDP dispatch partition").next();
            if let Some(job) = job {
                job();
                tokio::task::coop::consume_budget().await;
            } else {
                self.ready.notified().await;
            }
        }
    }
}

struct Workers {
    partitions: Vec<Weak<Partition>>,
    tasks: Vec<AbortHandle>,
}

impl Workers {
    fn spawn() -> Self {
        let handle = Handle::current();
        let count = handle.metrics().num_workers().max(4);
        let mut partitions = Vec::with_capacity(count);
        let mut tasks = Vec::with_capacity(count);
        for _ in 0..count {
            let partition = Arc::new(Partition::default());
            partitions.push(Arc::downgrade(&partition));
            tasks.push(handle.spawn(partition.run()).abort_handle());
        }
        Self { partitions, tasks }
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Daemon-wide bounded UDP admission. The same key always uses the same partition.
#[derive(Default)]
pub struct UdpDispatcher {
    hasher: RandomState,
    workers: OnceLock<Workers>,
}

impl UdpDispatcher {
    /// Submits synchronous session admission without waiting for capacity.
    ///
    /// The builder runs only for admitted packets, so callers can defer taking
    /// ownership of a borrowed payload until the partition has room.
    /// Returns false if the partition could not accept this packet.
    pub fn dispatch<J: FnOnce() + Send + 'static>(
        &self,
        key: UdpDispatchKey,
        build: impl FnOnce() -> J,
    ) -> bool {
        self.dispatch_with_handoff(key, |_| Some(build()))
    }

    /// The builder may use an idle partition's handoff instead of queuing
    /// work. A busy partition must never be bypassed, even during a reload.
    /// Both a direct handoff and a queued job count as admission.
    pub fn dispatch_with_handoff<J: FnOnce() + Send + 'static>(
        &self,
        key: UdpDispatchKey,
        build: impl FnOnce(Option<UdpHandoff<'_>>) -> Option<J>,
    ) -> bool {
        let workers = self.workers.get_or_init(Workers::spawn);
        let index = self.hasher.hash_one(key) as usize % workers.partitions.len();
        let mut admitted = false;
        if let Some(partition) = workers.partitions[index].upgrade() {
            partition.enqueue(|offer| {
                admitted = true;
                build(offer).map(|job| Box::new(job) as Job)
            });
        }
        admitted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jobs(partition: &mut DispatcherState, count: usize) -> Vec<usize> {
        let output = Arc::new(Mutex::new(Vec::new()));
        for id in 0..count {
            partition.push(|_| {
                let output = output.clone();
                Some(Box::new(move || output.lock().unwrap().push(id)))
            });
        }
        while let Some(job) = partition.next() {
            job();
        }
        Arc::try_unwrap(output).unwrap().into_inner().unwrap()
    }

    #[test]
    fn busy_partition_buffers_64_and_drops_newest() {
        let mut partition = DispatcherState::default();
        assert_eq!(jobs(&mut partition, 100), (0..64).collect::<Vec<_>>());
    }

    #[test]
    fn waiting_partition_hands_off_first_then_drains_the_fifo() {
        let mut partition = DispatcherState::default();
        assert!(partition.next().is_none());
        assert_eq!(jobs(&mut partition, 100), (0..65).collect::<Vec<_>>());
    }

    #[test]
    fn full_partition_never_builds_discarded_job() {
        let mut partition = DispatcherState::default();
        for _ in 0..DISPATCH_CAPACITY {
            partition.push(|_| Some(Box::new(|| {})));
        }
        partition.push(|_| panic!("a dropped packet must not take ownership"));
    }

    #[test]
    fn direct_handoff_preserves_the_burst_limit_and_rearms_after_receive() {
        let mut partition = DispatcherState::default();
        let (sender, mut packets) = mpsc::channel(128);
        let sender = Arc::new(sender);
        assert!(partition.next().is_none());
        for id in 0..2 {
            assert!(!partition.push(|offer| {
                offer.unwrap().reserve(&sender).unwrap().send(id);
                None
            }));
            if id == 0 {
                assert_eq!(packets.try_recv().unwrap(), id);
            }
        }
        assert_eq!(jobs(&mut partition, 100), (0..64).collect::<Vec<_>>());
        assert_eq!(packets.try_recv().unwrap(), 1);
    }

    #[tokio::test]
    async fn dispatch_uses_separate_bounded_fifo_partitions() {
        let dispatcher = UdpDispatcher::default();
        let workers = dispatcher.workers.get_or_init(Workers::spawn);
        assert_eq!(workers.partitions.len(), 4);
        let a = UdpDispatchKey::Association(UdpAssociationId::new());
        let index = dispatcher.hasher.hash_one(a) as usize % workers.partitions.len();
        let b = std::iter::repeat_with(UdpAssociationId::new)
            .map(UdpDispatchKey::Association)
            .find(|key| {
                dispatcher.hasher.hash_one(key) as usize % workers.partitions.len() != index
            })
            .unwrap();
        let (output, mut received) = tokio::sync::mpsc::unbounded_channel();
        for id in 0..100 {
            let admitted = dispatcher.dispatch(a, || {
                let output = output.clone();
                move || output.send(id).unwrap()
            });
            assert_eq!(admitted, id < DISPATCH_CAPACITY);
        }
        dispatcher.dispatch(b, || {
            let output = output.clone();
            move || output.send(100).unwrap()
        });
        drop(output);
        let mut ids = Vec::new();
        while let Some(id) = received.recv().await {
            ids.push(id);
        }
        assert!(ids.contains(&100));
        ids.retain(|id| *id != 100);
        assert_eq!(ids, (0..64).collect::<Vec<_>>());
    }
}
