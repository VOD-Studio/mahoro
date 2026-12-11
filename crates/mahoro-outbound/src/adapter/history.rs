//! FIFO history used by both proxy-wide and URL-specific delay measurements.

use std::collections::VecDeque;
use std::sync::RwLock;

#[derive(Debug)]
pub(super) struct HistoryQueue<T> {
    limit: usize,
    items: RwLock<VecDeque<T>>,
}

impl<T> HistoryQueue<T> {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            items: RwLock::new(VecDeque::new()),
        }
    }

    /// Records the item and evicts the oldest sample in one write transaction.
    pub fn push(&self, item: impl FnOnce() -> T) {
        if let Ok(mut items) = self.items.write() {
            items.push_back(item());
            if items.len() > self.limit {
                items.pop_front();
            }
        }
    }

    pub fn last<V>(&self, map: impl FnOnce(&T) -> V) -> Option<V> {
        self.items.read().ok()?.back().map(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_appends_keep_a_bounded_fifo_snapshot() {
        let queue = HistoryQueue::new(10);
        let writes = std::sync::atomic::AtomicUsize::new(0);
        assert_eq!(queue.last(|&value| value), None);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..32 {
                        queue.push(|| writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
                    }
                });
            }
        });
        let previous = queue.snapshot();
        assert_eq!(previous, (246..256).collect::<Vec<_>>());
        assert_eq!(queue.last(|&value| value), Some(255));
        queue.push(|| 256);
        assert_eq!(queue.snapshot(), (247..257).collect::<Vec<_>>());
        assert_eq!(previous.last(), Some(&255));
    }
}

impl<T: Clone> HistoryQueue<T> {
    pub fn snapshot(&self) -> Vec<T> {
        self.items
            .read()
            .map(|items| items.iter().cloned().collect())
            .unwrap_or_default()
    }
}
