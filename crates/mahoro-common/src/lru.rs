//! LRU cache with the reference's second-granularity expiry.

use std::hash::Hash;
use std::num::NonZeroUsize;

use lru::LruCache;
use time::Timestamp;

pub struct ExpiringLru<K, V> {
    entries: LruCache<K, Entry<V>>,
    age: i64,
    update_age_on_get: bool,
}

struct Entry<V> {
    value: V,
    expires: i64,
}

impl<K: Hash + Eq, V> ExpiringLru<K, V> {
    pub fn new(capacity: Option<NonZeroUsize>, age_seconds: i64, update_age_on_get: bool) -> Self {
        Self {
            entries: capacity.map_or_else(LruCache::unbounded, LruCache::new),
            age: age_seconds,
            update_age_on_get,
        }
    }

    /// Read without renewing a lease, changing recency or evicting entries.
    pub fn peek(&self, key: &K) -> Option<&V> {
        let entry = self.entries.peek(key)?;
        (entry.expires > Timestamp::now().as_seconds()).then_some(&entry.value)
    }

    pub fn get(&mut self, key: &K) -> Option<&V> {
        self.entry(key, Timestamp::now().as_seconds())
            .map(|entry| &entry.value)
    }

    pub fn insert(&mut self, key: K, value: V) {
        let now = Timestamp::now().as_seconds();
        self.insert_until(key, value, now.saturating_add(self.age), now);
    }

    pub fn get_or_insert_with(&mut self, key: K, new_value: impl FnOnce() -> V) -> &mut V {
        let now = Timestamp::now().as_seconds();
        self.remove_expired(&key, now);
        if !self.entries.contains(&key) {
            self.purge_oldest(now);
        }
        let expires = now.saturating_add(self.age);
        let entry = self.entries.get_or_insert_mut(key, || Entry {
            value: new_value(),
            expires,
        });
        if self.update_age_on_get {
            entry.expires = expires;
        }
        &mut entry.value
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        self.entries.pop(key).map(|entry| entry.value)
    }

    pub fn get_with_expiry(&mut self, key: &K) -> Option<(&V, i64)> {
        self.entry(key, Timestamp::now().as_seconds())
            .map(|entry| (&entry.value, entry.expires))
    }

    pub fn insert_with_expiry(&mut self, key: K, value: V, expires: i64) {
        self.insert_until(key, value, expires, Timestamp::now().as_seconds());
    }

    fn entry(&mut self, key: &K, now: i64) -> Option<&mut Entry<V>> {
        self.remove_expired(key, now);
        let entry = self.entries.get_mut(key)?;
        if self.update_age_on_get {
            entry.expires = now.saturating_add(self.age);
        }
        Some(entry)
    }

    fn insert_until(&mut self, key: K, value: V, expires: i64, now: i64) {
        self.entries.put(key, Entry { value, expires });
        self.purge_oldest(now);
    }

    fn remove_expired(&mut self, key: &K, now: i64) {
        if self
            .entries
            .peek(key)
            .is_some_and(|entry| entry.expires <= now)
        {
            self.entries.pop(key);
            self.purge_oldest(now);
        }
    }

    fn purge_oldest(&mut self, now: i64) {
        while self
            .entries
            .peek_lru()
            .is_some_and(|(_, entry)| entry.expires <= now)
        {
            self.entries.pop_lru();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_evicts_the_oldest_and_peek_does_not_rescue_expired_entries() {
        let mut cache = ExpiringLru::new(NonZeroUsize::new(2), 30, false);
        cache.insert(1, "first");
        cache.insert(2, "second");
        assert_eq!(cache.get(&1), Some(&"first"));
        cache.insert(3, "third");
        assert_eq!(cache.get(&1), Some(&"first"));
        assert_eq!(cache.get(&2), None);
        assert_eq!(cache.get(&3), Some(&"third"));

        let now = Timestamp::now().as_seconds();
        cache.insert_with_expiry(3, "expired", now);
        assert_eq!(cache.get_with_expiry(&3), None);
        assert_eq!(cache.remove(&1), Some("first"));
    }

    #[test]
    fn reading_refreshes_expiration_only_when_configured() {
        let expiry = Timestamp::now().as_seconds() + 10;
        let mut fixed = ExpiringLru::new(None, 30, false);
        fixed.insert_with_expiry("key", 10, expiry);
        assert_eq!(fixed.get_with_expiry(&"key"), Some((&10, expiry)));

        let mut sliding = ExpiringLru::new(None, 30, true);
        sliding.insert_with_expiry("key", 10, expiry);
        *sliding.get_or_insert_with("key", || panic!("existing value")) += 5;
        let (value, actual_expiry) = sliding.get_with_expiry(&"key").unwrap();
        assert_eq!(*value, 15);
        assert!(actual_expiry > expiry);
    }
}
