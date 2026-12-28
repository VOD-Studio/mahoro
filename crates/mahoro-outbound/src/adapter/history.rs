//! FIFO history used by both proxy-wide and URL-specific delay measurements.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, RwLock, Weak};

use lru::LruCache;

use super::{DelayHistory, MAX_DELAY_HISTORY, UrlHistory};

const URL_LIMIT: usize = if cfg!(feature = "low-memory") { 16 } else { 64 };
const URL_BYTES: usize = URL_LIMIT * 1024;

#[derive(Debug, Default)]
pub(super) struct UrlHistories {
    // The routing decision must outlive eviction of a controller history, but
    // not the group that needs it. Unmeasured nodes need no history cache.
    routes: Vec<(Weak<str>, Option<u16>)>,
    recent: Option<Box<RecentUrls>>,
}

#[derive(Debug)]
struct RecentUrls {
    entries: LruCache<String, VecDeque<DelayHistory>>,
    bytes: usize,
}

impl UrlHistories {
    pub(super) fn watch(&mut self, url: &Arc<str>) {
        self.routes.retain(|(key, _)| key.strong_count() != 0);
        let key = Arc::downgrade(url);
        if !self.routes.iter().any(|(other, _)| other.ptr_eq(&key)) {
            self.routes.push((key, self.last(url)));
        }
    }

    pub(super) fn last(&self, url: &str) -> Option<u16> {
        self.recent
            .as_ref()
            .and_then(|recent| recent.entries.peek(url)?.back())
            .map(|sample| sample.delay)
            .or_else(|| {
                self.routes.iter().find_map(|(key, delay)| {
                    (key.upgrade()?.as_ref() == url).then_some(*delay).flatten()
                })
            })
    }

    pub(super) fn push(&mut self, url: &str, sample: DelayHistory) {
        self.routes.retain_mut(|(key, last)| {
            let Some(key) = key.upgrade() else {
                return false;
            };
            if &*key == url {
                *last = Some(sample.delay);
            }
            true
        });
        if url.len() > URL_BYTES {
            return;
        }
        let recent = self.recent.get_or_insert_with(|| {
            Box::new(RecentUrls {
                // Don't reserve the entire per-node budget for a single URL.
                entries: LruCache::unbounded(),
                bytes: 0,
            })
        });
        if let Some(queue) = recent.entries.get_mut(url) {
            if queue.len() == MAX_DELAY_HISTORY {
                queue.pop_front();
            }
            queue.push_back(sample);
            return;
        }
        while recent.entries.len() >= URL_LIMIT || recent.bytes + url.len() > URL_BYTES {
            let (key, _) = recent.entries.pop_lru().expect("nonempty URL history");
            recent.bytes -= key.len();
        }
        recent.bytes += url.len();
        recent.entries.put(url.to_owned(), VecDeque::from([sample]));
    }

    pub(super) fn snapshot(&self) -> BTreeMap<String, UrlHistory> {
        let Some(recent) = &self.recent else {
            return BTreeMap::new();
        };
        recent
            .entries
            .iter()
            .map(|(key, queue)| {
                let alive = queue.back().is_none_or(|sample| sample.delay > 0);
                (
                    key.clone(),
                    UrlHistory {
                        alive,
                        history: queue.iter().cloned().collect(),
                    },
                )
            })
            .collect()
    }
}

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
        let mut items = self
            .items
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        items.push_back(item());
        if items.len() > self.limit {
            items.pop_front();
        }
    }

    pub fn last<V>(&self, map: impl FnOnce(&T) -> V) -> Option<V> {
        self.items
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .back()
            .map(map)
    }
}

impl<T: Clone> HistoryQueue<T> {
    pub fn snapshot(&self) -> Vec<T> {
        self.items
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_churn_keeps_the_latest_urls_and_their_last_ten_results() {
        let store = super::super::DelayStore::new();
        for i in 0..URL_LIMIT * 100 {
            store.record_probe(&format!("/{i}"), 7, 7);
            store.record_probe("/hot", 3, (i % 100) as u16);
        }
        let snapshot = store.url_history();
        assert_eq!(snapshot.len(), URL_LIMIT);
        assert!(!snapshot.contains_key("/0"));
        assert_eq!(
            store.last_delay_for_url(&format!("/{}", URL_LIMIT * 100 - 1)),
            Some(7)
        );
        let hot = &snapshot["/hot"].history;
        assert_eq!(
            hot.iter().map(|item| item.delay).collect::<Vec<_>>(),
            (90..100).collect::<Vec<_>>()
        );
        assert_eq!(store.last_delay(), 3);
    }

    #[test]
    fn large_keys_cannot_expand_or_flush_the_entire_history() {
        let store = super::super::DelayStore::new();
        let large = "a".repeat(URL_BYTES);
        store.record_probe("/old", 1, 1);
        store.record_probe(&large, 3, 0);
        store.record_probe(&"b".repeat(URL_BYTES + 1), 5, 5);
        let history = store.url_history();
        assert_eq!(history.len(), 1);
        assert!(!history[&large].alive);
        assert_eq!(store.last_delay(), 5);
        store.record_probe("/new", 7, 7);
        assert_eq!(store.last_delay_for_url(&large), None);
        assert_eq!(store.last_delay_for_url("/new"), Some(7));
    }

    #[test]
    fn routing_health_survives_history_eviction_until_the_last_group_is_dropped() {
        use crate::adapter::ProxyAdapter;
        use crate::group::{GroupMeta, UrlTestGroup};
        use crate::outbound::DirectAdapter;

        let node = Arc::new(DirectAdapter::new());
        let store = node.delay_store().unwrap();
        let url = "http://local/health";
        let make = || {
            UrlTestGroup::new(
                "auto".into(),
                vec![node.clone()],
                url.into(),
                0,
                std::time::Duration::ZERO,
                GroupMeta::default(),
            )
            .unwrap()
        };
        let first = make();
        store.record_probe(url, 1, 0);
        let churn = || {
            for i in 0..URL_LIMIT {
                store.record_probe(&format!("/{i}"), 8, 8);
            }
            assert!(!store.url_history().contains_key(url));
        };
        churn();
        let second = make();
        drop(first);
        assert!(!node.alive_for_url(url));
        store.record_probe(url, 9, 9);
        churn();
        assert_eq!(store.last_delay_for_url(url), Some(9));
        drop(second);
        assert_eq!(store.last_delay_for_url(url), None);
    }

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
