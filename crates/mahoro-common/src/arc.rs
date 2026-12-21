//! Adaptive Replacement Cache as used by mihomo's DNS resolver.

use std::hash::Hash;
use std::num::NonZeroUsize;

use lru::LruCache;

#[derive(Clone, Copy)]
enum History {
    Recent,
    Frequent,
}

/// Balances entries seen recently against entries accessed repeatedly.
#[derive(Debug)]
pub struct ArcCache<K: Eq + Hash, V> {
    capacity: usize,
    recent_target: usize,
    recent: LruCache<K, V>,
    frequent: LruCache<K, Option<V>>,
    recent_history: LruCache<K, ()>,
    frequent_history: LruCache<K, ()>,
}

impl<K: Eq + Hash, V> ArcCache<K, V> {
    #[must_use]
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self {
            capacity: capacity.get(),
            recent_target: 0,
            recent: LruCache::unbounded(),
            frequent: LruCache::unbounded(),
            recent_history: LruCache::unbounded(),
            frequent_history: LruCache::unbounded(),
        }
    }

    pub fn clear(&mut self) {
        self.recent_target = 0;
        self.recent.clear();
        self.frequent.clear();
        self.recent_history.clear();
        self.frequent_history.clear();
    }

    /// Drop stale values before evicting live entries. Ghost keys and unfilled
    /// history hits are optional; removing them also restores the ARC bounds
    /// when reducing capacity without constructing a second cache.
    pub fn trim(&mut self, capacity: NonZeroUsize, keep: impl Fn(&V) -> bool) -> usize {
        let before = self.recent.len() + self.frequent.len();
        self.recent.retain(|_, value| keep(value));
        self.frequent
            .retain(|_, value| value.as_ref().is_some_and(&keep));
        self.recent_history.clear();
        self.frequent_history.clear();
        self.capacity = capacity.get();
        self.recent_target = self.recent_target.min(self.capacity);
        while self.recent.len() + self.frequent.len() > self.capacity {
            if self.recent.len() > self.recent_target {
                self.recent.pop_lru();
            } else {
                self.frequent.pop_lru();
            }
        }
        before - self.recent.len() - self.frequent.len()
    }

    pub fn get(&mut self, key: &K) -> Option<&V> {
        if let Some((key, value)) = self.recent.pop_entry(key) {
            self.frequent.put(key, Some(value));
        } else if let Some(history) = self.history(key) {
            // A lookup in history adapts immediately, even before an upstream fill.
            let key = self.revive(key, history);
            self.frequent.put(key, None);
            return None;
        }
        self.frequent.get(key).and_then(Option::as_ref)
    }

    pub fn put(&mut self, key: K, value: V) {
        if self.recent.pop(&key).is_some() || self.frequent.contains(&key) {
            self.frequent.put(key, Some(value));
        } else if let Some(history) = self.history(&key) {
            let key = self.revive(&key, history);
            self.frequent.put(key, Some(value));
        } else {
            self.make_room();
            self.recent.put(key, value);
        }
    }

    fn history(&self, key: &K) -> Option<History> {
        if self.recent_history.contains(key) {
            Some(History::Recent)
        } else if self.frequent_history.contains(key) {
            Some(History::Frequent)
        } else {
            None
        }
    }

    fn revive(&mut self, key: &K, history: History) -> K {
        let recent = self.recent_history.len();
        let frequent = self.frequent_history.len();
        match history {
            History::Recent => {
                let delta = (frequent / recent).max(1);
                self.recent_target = self.recent_target.saturating_add(delta).min(self.capacity);
                self.replace(false);
                self.recent_history
                    .pop_entry(key)
                    .expect("recent history entry")
                    .0
            }
            History::Frequent => {
                let delta = (recent / frequent).max(1);
                self.recent_target = self.recent_target.saturating_sub(delta);
                self.replace(true);
                self.frequent_history
                    .pop_entry(key)
                    .expect("frequent history entry")
                    .0
            }
        }
    }

    fn make_room(&mut self) {
        let recent = self.recent.len() + self.recent_history.len();
        if recent == self.capacity {
            if self.recent.len() == self.capacity {
                self.recent.pop_lru();
            } else {
                self.recent_history.pop_lru();
                self.replace(false);
            }
        } else {
            let total = recent + self.frequent.len() + self.frequent_history.len();
            if total >= self.capacity {
                if total == self.capacity.saturating_mul(2) {
                    self.frequent_history.pop_lru();
                }
                self.replace(false);
            }
        }
    }

    fn replace(&mut self, from_frequent_history: bool) {
        let recent = self.recent.len();
        if recent > self.recent_target
            || (from_frequent_history && recent != 0 && recent == self.recent_target)
        {
            if let Some((key, _)) = self.recent.pop_lru() {
                self.recent_history.put(key, ());
            }
        } else if let Some((key, _)) = self.frequent.pop_lru() {
            self.frequent_history.put(key, ());
        }
    }
}
