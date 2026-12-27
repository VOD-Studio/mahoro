//! A bounded many-producer, single-reader inbox for UDP associations. The
//! first datagram goes straight to the relay. Subsequent packets need storage
//! proportional to the backlog, not a Tokio block of 32 full packet structs.

use std::collections::VecDeque;
use std::sync::Arc;
use std::task::{Poll, Waker};

use parking_lot::Mutex;
use tokio::sync::mpsc::{self, error::TrySendError};

use super::{SessionQueue, UdpHandoff};
use crate::udp::UDP_QUEUE_CAPACITY;

/// Cancel-safe reads for both caller-supplied Tokio queues and listener inboxes.
pub trait PacketSource<T>: Send {
    fn recv(&mut self) -> impl Future<Output = Option<T>> + Send;
}

impl<T: Send> PacketSource<T> for mpsc::Receiver<T> {
    fn recv(&mut self) -> impl Future<Output = Option<T>> + Send {
        self.recv()
    }
}

struct State<T> {
    packets: VecDeque<T>,
    reader: Option<Waker>,
    closed: bool,
}

/// All producers share one sender, so its last drop signals end of ingress.
pub struct SessionSender<T>(Arc<Mutex<State<T>>>);
pub struct SessionInbox<T>(Arc<Mutex<State<T>>>);

impl<T> SessionInbox<T> {
    pub fn channel() -> (Arc<SessionSender<T>>, Self) {
        let state = Arc::new(Mutex::new(State {
            packets: VecDeque::new(),
            reader: None,
            closed: false,
        }));
        (Arc::new(SessionSender(state.clone())), Self(state))
    }

    /// Refuse new packets before the listener removes this session from its map.
    pub fn close(&mut self) {
        let mut state = self.0.lock();
        state.closed = true;
        let reader = state.reader.take();
        drop(state);
        drop(reader);
    }
}

impl<T> Drop for SessionInbox<T> {
    fn drop(&mut self) {
        self.close();
    }
}

impl<T: Send> PacketSource<T> for SessionInbox<T> {
    fn recv(&mut self) -> impl Future<Output = Option<T>> + Send {
        tokio::task::coop::cooperative(std::future::poll_fn(|cx| {
            let mut state = self.0.lock();
            if let Some(packet) = state.packets.pop_front() {
                return Poll::Ready(Some(packet));
            }
            if state.closed {
                return Poll::Ready(None);
            }
            // Register under the same lock as the empty check. A cancelled
            // sniff read consumes no packet; the relay replaces its waker.
            if state
                .reader
                .as_ref()
                .is_none_or(|w| !w.will_wake(cx.waker()))
            {
                let previous = state.reader.replace(cx.waker().clone());
                drop(state);
                drop(previous);
            }
            Poll::Pending
        }))
    }
}

impl<T> SessionSender<T> {
    pub fn is_closed(&self) -> bool {
        self.0.lock().closed
    }

    pub fn try_send(&self, packet: T) -> Result<(), TrySendError<T>> {
        let state = self.0.lock();
        if state.closed {
            return Err(TrySendError::Closed(packet));
        }
        if state.packets.len() == UDP_QUEUE_CAPACITY {
            return Err(TrySendError::Full(packet));
        }
        enqueue(state, packet);
        Ok(())
    }
}

fn enqueue<T>(mut state: parking_lot::MutexGuard<'_, State<T>>, packet: T) {
    state.packets.push_back(packet);
    let reader = state.reader.take();
    drop(state);
    if let Some(reader) = reader {
        reader.wake();
    }
}

impl<T> Drop for SessionSender<T> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.closed = true;
        let reader = state.reader.take();
        drop(state);
        if let Some(reader) = reader {
            reader.wake();
        }
    }
}

impl<T: Send> SessionQueue for SessionSender<T> {
    fn pending(&self) -> bool {
        let state = self.0.lock();
        !state.closed && !state.packets.is_empty()
    }
}

impl UdpHandoff<'_> {
    /// Reserve only an empty inbox. The caller already holds the dispatcher
    /// partition; publish the packet synchronously before releasing it.
    pub fn reserve_inbox<'a, T: Send + 'static>(
        self,
        sender: &'a Arc<SessionSender<T>>,
    ) -> Option<impl FnOnce(T) + 'a> {
        let state = sender.0.lock();
        if state.closed || !state.packets.is_empty() {
            return None;
        }
        let queue = Arc::downgrade(sender);
        *self.0 = Some(queue);
        Some(move |packet| enqueue(state, packet))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_read_preserves_handoff_and_full_queue_drains_in_order() {
        let (sender, mut inbox) = SessionInbox::channel();
        let mut delivered = None;
        {
            let mut read = std::pin::pin!(inbox.recv());
            assert!(futures_util::poll!(&mut read).is_pending());
        }
        UdpHandoff(&mut delivered).reserve_inbox(&sender).unwrap()(0);
        assert!(delivered.as_ref().unwrap().upgrade().unwrap().pending());
        assert!(UdpHandoff(&mut delivered).reserve_inbox(&sender).is_none());
        for packet in 1..UDP_QUEUE_CAPACITY {
            sender.try_send(packet).unwrap();
        }
        assert!(matches!(sender.try_send(999), Err(TrySendError::Full(999))));
        drop(sender);
        for packet in 0..UDP_QUEUE_CAPACITY {
            assert_eq!(inbox.recv().await, Some(packet));
        }
        assert_eq!(inbox.recv().await, None);
    }

    #[tokio::test]
    async fn dropping_either_end_unblocks_or_rejects_the_other() {
        let (sender, mut inbox) = SessionInbox::<u8>::channel();
        let end = async move {
            tokio::task::yield_now().await;
            drop(sender);
        };
        assert_eq!(tokio::join!(inbox.recv(), end).0, None);
        let (sender, inbox) = SessionInbox::channel();
        drop(inbox);
        assert!(matches!(sender.try_send(1), Err(TrySendError::Closed(1))));
    }
}
