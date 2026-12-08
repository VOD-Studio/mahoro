//! Inbound authentication credential store mirroring `component/auth/` and `listener/auth/`.

use std::collections::HashMap;
use std::sync::RwLock;

/// Thread-safe username/password credential store.
#[derive(Debug, Default)]
pub struct AuthStore {
    users: RwLock<HashMap<String, String>>,
}

impl AuthStore {
    /// Creates an empty [`AuthStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses Clash `authentication:` entries (`"user:pass"`) into an [`AuthStore`].
    #[must_use]
    pub fn from_entries<'a>(entries: impl IntoIterator<Item = &'a str>) -> Self {
        Self::from_credentials(entries.into_iter().filter_map(|entry| {
            entry
                .split_once(':')
                .map(|(user, pass)| (user.to_owned(), pass.to_owned()))
        }))
    }

    /// Builds a credential store from username/password pairs.
    #[must_use]
    pub fn from_credentials(entries: impl IntoIterator<Item = (String, String)>) -> Self {
        Self {
            users: RwLock::new(entries.into_iter().collect()),
        }
    }

    /// Returns `true` if no credentials are configured (authentication disabled).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.users.read().is_ok_and(|g| g.is_empty())
    }

    /// Verifies `user` and `pass` using constant-time byte comparison.
    #[must_use]
    pub fn verify(&self, user: &str, pass: &str) -> bool {
        let Ok(guard) = self.users.read() else {
            return false;
        };
        match guard.get(user) {
            Some(expected) => constant_time_eq(expected.as_bytes(), pass.as_bytes()),
            None => false,
        }
    }

    /// Replaces all stored credentials atomically.
    pub fn replace(&self, entries: HashMap<String, String>) {
        if let Ok(mut guard) = self.users.write() {
            *guard = entries;
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::AuthStore;

    #[test]
    fn auth_store_verifies_credentials() {
        let store = AuthStore::from_entries(["alice:s3cr3t", "bob:p:a:s:s"]);
        assert!(!store.is_empty());
        assert!(store.verify("alice", "s3cr3t"));
        assert!(store.verify("bob", "p:a:s:s"));
        assert!(!store.verify("alice", "wrong"));
        assert!(!store.verify("unknown", "s3cr3t"));
    }
}
