use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Listener-local replay history. A rejected duplicate keeps its original expiry.
pub(crate) struct ReplayFilter {
    seen: HashMap<Vec<u8>, Instant>,
    last_clean: Instant,
    lifetime: Duration,
}

impl ReplayFilter {
    pub(crate) fn new(lifetime: Duration) -> Self {
        Self {
            seen: HashMap::new(),
            last_clean: Instant::now(),
            lifetime,
        }
    }

    pub(crate) fn check(&mut self, key: &[u8], now: Instant) -> bool {
        if now.duration_since(self.last_clean) > self.lifetime {
            self.seen
                .retain(|_, added| now.duration_since(*added) <= self.lifetime);
            self.last_clean = now;
        }
        if self
            .seen
            .get(key)
            .is_some_and(|added| now.duration_since(*added) <= self.lifetime)
        {
            return false;
        }
        self.seen.insert(key.to_vec(), now);
        true
    }
}
