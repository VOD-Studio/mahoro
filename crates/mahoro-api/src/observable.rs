//! Log fan-out with the controller's bounded queue for each subscription.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use tokio::sync::mpsc;

pub(crate) struct Observable<T> {
    state: Arc<Mutex<Subscribers<T>>>,
    capacity: usize,
}

struct Subscribers<T> {
    next: u64,
    senders: HashMap<u64, mpsc::Sender<Arc<T>>>,
}

pub(crate) struct Subscription<T> {
    state: Weak<Mutex<Subscribers<T>>>,
    key: u64,
    receiver: mpsc::Receiver<Arc<T>>,
}

impl<T> Observable<T> {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(Subscribers {
                next: 0,
                senders: HashMap::new(),
            })),
            capacity,
        }
    }

    pub(crate) fn subscribe(&self) -> Subscription<T> {
        let (sender, receiver) = mpsc::channel(self.capacity);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let key = state.next;
        state.next = state.next.wrapping_add(1);
        state.senders.insert(key, sender);
        Subscription {
            state: Arc::downgrade(&self.state),
            key,
            receiver,
        }
    }

    pub(crate) fn publish(&self, event: T) {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.senders.is_empty() {
            let event = Arc::new(event);
            for sender in state.senders.values() {
                // The reference discards each new event once this subscriber's queue is full.
                let _ = sender.try_send(event.clone());
            }
        }
    }
}

impl<T> Subscription<T> {
    pub(crate) async fn recv(&mut self) -> Option<Arc<T>> {
        self.receiver.recv().await
    }
}

impl<T> Drop for Subscription<T> {
    fn drop(&mut self) {
        if let Some(state) = self.state.upgrade() {
            state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .senders
                .remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn slow_subscriptions_keep_their_queued_events_until_the_source_closes() {
        let source = Observable::new(2);
        let mut slow = source.subscribe();
        let mut fast = source.subscribe();

        for event in 0..4 {
            source.publish(event);
            assert_eq!(fast.recv().await.as_deref(), Some(&event));
        }
        assert_eq!(slow.recv().await.as_deref(), Some(&0));
        source.publish(4);
        drop(fast);
        assert_eq!(source.state.lock().unwrap().senders.len(), 1);
        drop(source);
        assert_eq!(slow.recv().await.as_deref(), Some(&1));
        assert_eq!(slow.recv().await.as_deref(), Some(&4));
        assert_eq!(slow.recv().await, None);
    }
}
