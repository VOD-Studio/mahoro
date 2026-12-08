//! Thread-safe UDP NAT session table mirroring `reference/mihomo/component/nat/`.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, RwLock};

use tokio::sync::Mutex;

/// Concurrent NAT mapping table keyed by source address (`K` → session handle `V`).
#[derive(Debug)]
pub struct NatTable<K, V> {
    mapping: RwLock<HashMap<K, V>>,
    locks: RwLock<HashMap<K, Arc<Mutex<()>>>>,
}

impl<K, V> Default for NatTable<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> NatTable<K, V> {
    /// Creates an empty [`NatTable`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            mapping: RwLock::new(HashMap::new()),
            locks: RwLock::new(HashMap::new()),
        }
    }
}

impl<K: Eq + Hash + Clone, V: Clone> NatTable<K, V> {
    /// Looks up the active NAT entry for `key`.
    #[must_use]
    pub fn get(&self, key: &K) -> Option<V> {
        self.mapping.read().ok()?.get(key).cloned()
    }

    /// Inserts or replaces the NAT entry for `key`.
    pub fn set(&self, key: K, value: V) {
        if let Ok(mut guard) = self.mapping.write() {
            guard.insert(key, value);
        }
    }

    /// Removes the NAT entry and its per-key creation lock.
    pub fn delete(&self, key: &K) {
        if let Ok(mut guard) = self.mapping.write() {
            guard.remove(key);
        }
        if let Ok(mut guard) = self.locks.write() {
            guard.remove(key);
        }
    }

    /// Returns a per-key async creation lock so concurrent UDP packets from the same
    /// source do not dial duplicate upstream sessions.
    #[must_use]
    pub fn get_or_create_lock(&self, key: &K) -> Arc<Mutex<()>> {
        if let Ok(guard) = self.locks.read()
            && let Some(lock) = guard.get(key)
        {
            return Arc::clone(lock);
        }
        if let Ok(mut guard) = self.locks.write() {
            return Arc::clone(
                guard
                    .entry(key.clone())
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            );
        }
        Arc::new(Mutex::new(()))
    }

    /// Returns the number of active NAT entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.mapping.read().map_or(0, |g| g.len())
    }

    /// Returns `true` when no NAT entries are active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::NatTable;

    #[test]
    fn nat_table_crud_and_lock() {
        let table: NatTable<String, u32> = NatTable::new();
        assert!(table.is_empty());
        let l1 = table.get_or_create_lock(&"127.0.0.1:5000".to_owned());
        let l2 = table.get_or_create_lock(&"127.0.0.1:5000".to_owned());
        assert!(std::sync::Arc::ptr_eq(&l1, &l2));

        table.set("127.0.0.1:5000".to_owned(), 42);
        assert_eq!(table.get(&"127.0.0.1:5000".to_owned()), Some(42));
        table.delete(&"127.0.0.1:5000".to_owned());
        assert!(table.is_empty());
    }
}
