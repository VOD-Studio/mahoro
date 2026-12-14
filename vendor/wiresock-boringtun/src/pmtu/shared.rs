// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! The process-wide DPLPMTUD accounting authority (R3 sections 6, 8 and 9).
//!
//! One [`Accounting`] holds every budget that R3 makes process-wide: the E
//! initiation and response admission buckets, the shared inner-feedback
//! bucket and the 8 MiB retained-inner pool, and the one initiation queue
//! ([`InitQueue`]) that orders who may ask for an initiation grant. Every owner in the process --
//! each FFI context and, on Linux, every Device -- spends from the same
//! [`Accounting::global`] instance, so creating another context or Device never
//! replenishes or doubles a process-wide allowance.
//!
//! # Clock domains
//!
//! Owners keep their own clocks for everything per-peer: an FFI context's
//! controller, codec deadlines, per-peer pacing and per-peer response bucket
//! run on the host's monotonic milliseconds, and a Device's on its process
//! epoch. Two hosts' clocks cannot be compared, so the shared buckets are
//! charged on one accounting clock, [`Accounting::now`] -- milliseconds since
//! this instance was made, read from the same monotonic source the Device
//! uses, which therefore shares the domain (the global Device process state
//! takes this instance's epoch). An FFI owner moves the shared admission
//! buckets into its host domain for the one call that uses them
//! ([`SharedAdmission::rebased`]) and back afterwards, so refills are always
//! accounting-clock elapsed time and retry instants come back in host time.
//! The shared feedback bucket is charged on the accounting clock directly
//! (an FFI owner's per-peer feedback bucket lives in the same domain).
//!
//! The accounting clock is used for rate accounting and the initiation
//! queue's order only: no deadline, evidence lease, confirmation or
//! controller decision ever reads it. A Device queues on its own time (the
//! accounting clock); an FFI context on [`Accounting::now`].
//!
//! Lock order: these are leaf locks. They are taken briefly, after any tunnel
//! lock, and no code calls into host code -- the logging callback included --
//! or takes a tunnel lock while holding one.

use std::collections::{HashMap, VecDeque};
use std::convert::TryFrom;
use std::hash::Hash;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use parking_lot::{Mutex, MutexGuard};

#[cfg(not(feature = "mock-instant"))]
use crate::sleepyinstant::Instant;
#[cfg(feature = "mock-instant")]
use mock_instant::thread_local::Instant;

use super::inner::SharedFeedbackLimiter;
use super::MonotonicMillis;
use crate::noise::pmtu_control::SharedAdmission;

/// The process-wide retained-inner pool (R3 section 9).
pub(crate) const RETAINED_POOL_BYTES: usize = 8 * 1024 * 1024;

/// How many of the oldest waiting initiators may ask for an admission grant
/// at once: the initiation burst, so a refill is never left unused for want
/// of an eligible owner, and no owner jumps more than this many others.
pub(crate) const INIT_WINDOW: usize = 10;
/// A waiting initiator not serviced for this long gives its turn away (to
/// the back of its lane): a stalled Device or a busy initiated slot cannot
/// hold the window.
pub(crate) const INIT_STALE_MS: u64 = 2_000;
/// A waiting entry whose owner has not asked for this long -- it fell back,
/// went idle or stopped -- is dropped when it reaches the window; asking
/// again queues it afresh.
pub(crate) const INIT_DROP_MS: u64 = 30_000;
/// How long an FFI context that is not yet among the first
/// [`INIT_WINDOW`] waiting initiators waits before it asks again: one
/// initiation token interval (10/s), the soonest the window can move for
/// want of a token. Well below [`INIT_STALE_MS`], so a host that follows the
/// advertised deadline never loses its context's place.
#[cfg_attr(not(feature = "ffi-bindings"), allow(dead_code))]
pub(crate) const INIT_TURN_RETRY_MS: u64 = 100;

/// One initiator in the process-wide initiation queue: a Device owner (by
/// its process owner id) or an FFI context (by its attachment token). The
/// two id spaces are separate, so the surface is part of the identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Initiator {
    #[cfg_attr(not(feature = "device"), allow(dead_code))]
    Device(u64),
    #[cfg_attr(not(feature = "ffi-bindings"), allow(dead_code))]
    Context(u64),
}

/// One waiting initiator.
#[derive(Clone, Copy, Debug)]
struct Waiting {
    urgent: bool,
    seen: u64,
    /// The grant time its last admission deferral named, if it was deferred.
    ready: Option<u64>,
}

/// The process-wide initiation order: owners with a serializable request,
/// first come first served, confirmation-due owners ahead of the rest. One
/// entry per owner. It is removed when the owner's request is serialized or
/// the owner goes, and kept while the controller replaces an unsent request
/// that expired waiting (its place is not lost to the gap); an entry whose
/// owner stopped asking is dropped at the window. Resources are O(owners).
#[derive(Debug)]
pub(crate) struct InitQueue<K> {
    urgent: VecDeque<K>,
    normal: VecDeque<K>,
    waiting: HashMap<K, Waiting>,
    /// Turns given away by stale entries, and entries dropped.
    pub(crate) rotated: u64,
    pub(crate) dropped: u64,
}

impl<K> Default for InitQueue<K> {
    fn default() -> Self {
        Self {
            urgent: VecDeque::new(),
            normal: VecDeque::new(),
            waiting: HashMap::new(),
            rotated: 0,
            dropped: 0,
        }
    }
}

impl<K: Copy + Eq + Hash> InitQueue<K> {
    fn lane(&mut self, urgent: bool) -> &mut VecDeque<K> {
        if urgent {
            &mut self.urgent
        } else {
            &mut self.normal
        }
    }

    fn unlink(&mut self, owner: K, urgent: bool) {
        let lane = self.lane(urgent);
        if let Some(i) = lane.iter().position(|&o| o == owner) {
            lane.remove(i);
        }
    }

    /// Whether `owner` may ask for an initiation grant at `now`: it joins
    /// (or refreshes its place in) the queue, waiting initiators ahead of it
    /// in the window that were not serviced for [`INIT_STALE_MS`] give their
    /// turn away, and it may ask when it is among the first [`INIT_WINDOW`].
    pub(crate) fn turn(&mut self, owner: K, urgent: bool, now: u64) -> bool {
        match self.waiting.get(&owner).copied() {
            Some(w) if w.urgent == urgent || !urgent => {
                self.waiting.insert(owner, Waiting { seen: now, ..w });
            }
            previous => {
                if let Some(w) = previous {
                    self.unlink(owner, w.urgent);
                }
                self.lane(urgent).push_back(owner);
                let ready = previous.and_then(|w| w.ready);
                self.waiting.insert(
                    owner,
                    Waiting {
                        urgent,
                        seen: now,
                        ready,
                    },
                );
            }
        }
        // An older entry whose deferral has come due goes first: younger ones
        // yield to it until it is serviced, so the grant order within the
        // window is the queue's, not the order Devices happen to run in.
        let mut yield_to_older = false;
        let mut live = 0;
        for urgent in [true, false] {
            let mut rotations = self.lane(urgent).len();
            let mut i = 0;
            while live < INIT_WINDOW && i < self.lane(urgent).len() {
                let o = self.lane(urgent)[i];
                let idle = match self.waiting.get(&o) {
                    Some(w) if o != owner => now.saturating_sub(w.seen),
                    _ => 0,
                };
                if idle >= INIT_DROP_MS {
                    self.dropped += 1;
                    self.waiting.remove(&o);
                    self.lane(urgent).remove(i);
                    continue;
                }
                if idle >= INIT_STALE_MS {
                    // A stale waiter gives its turn away for the rest of this
                    // pass: to the back of its lane once, and when it comes
                    // around again it is passed over -- it takes no window
                    // place and no precedence (its due retry does not hold
                    // younger callers back), so a single stale entry cannot
                    // block its lane or the next one until it is dropped.
                    if rotations > 0 {
                        rotations -= 1;
                        self.rotated += 1;
                        let lane = self.lane(urgent);
                        lane.remove(i);
                        lane.push_back(o);
                    } else {
                        i += 1;
                    }
                    continue;
                }
                if o == owner {
                    return !yield_to_older;
                }
                yield_to_older |= self
                    .waiting
                    .get(&o)
                    .and_then(|w| w.ready)
                    .is_some_and(|r| r <= now);
                live += 1;
                i += 1;
            }
        }
        false
    }

    /// `owner` asked and was deferred until `ready`, or refused (`None`).
    pub(crate) fn deferred(&mut self, owner: K, ready: Option<u64>) {
        if let Some(w) = self.waiting.get_mut(&owner) {
            w.ready = ready;
        }
    }

    /// `owner` no longer waits: serialized, ended or gone.
    pub(crate) fn leave(&mut self, owner: K) {
        if let Some(w) = self.waiting.remove(&owner) {
            self.unlink(owner, w.urgent);
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.waiting.len()
    }
}

/// See the module documentation.
pub(crate) struct Accounting {
    epoch: Instant,
    admission: Mutex<SharedAdmission>,
    feedback: Mutex<SharedFeedbackLimiter>,
    pool_used: Mutex<usize>,
    pool_limit: usize,
    /// Initiation arbitration across every Device owner and FFI context:
    /// first come first served (R3's fair round robin), whichever context
    /// the host or a Device worker happens to service first.
    init: Mutex<InitQueue<Initiator>>,
    /// A test's switch that lets every initiator ask, as before the queue
    /// covered FFI contexts: the fairness tests' negative control.
    #[cfg(test)]
    init_bypass: AtomicBool,
    /// Never-reused owner attachment tokens; 0 is never issued.
    #[cfg_attr(not(feature = "ffi-bindings"), allow(dead_code))]
    next_attachment: AtomicU64,
    /// A test's manual accounting clock (`u64::MAX`: off).
    #[cfg(test)]
    manual: AtomicU64,
}

impl Accounting {
    pub(crate) fn new() -> Self {
        Self::with_pool_limit(RETAINED_POOL_BYTES)
    }

    pub(crate) fn with_pool_limit(pool_limit: usize) -> Self {
        Self {
            epoch: Instant::now(),
            admission: Mutex::new(SharedAdmission::new()),
            feedback: Mutex::new(SharedFeedbackLimiter::new()),
            pool_used: Mutex::new(0),
            pool_limit,
            init: Mutex::new(InitQueue::default()),
            #[cfg(test)]
            init_bypass: AtomicBool::new(false),
            next_attachment: AtomicU64::new(1),
            #[cfg(test)]
            manual: AtomicU64::new(u64::MAX),
        }
    }

    /// The process's one instance, shared by every FFI context and Device.
    pub(crate) fn global() -> &'static Arc<Accounting> {
        static GLOBAL: OnceLock<Arc<Accounting>> = OnceLock::new();
        GLOBAL.get_or_init(|| Arc::new(Accounting::new()))
    }

    /// The monotonic source the accounting clock counts from.
    #[cfg(feature = "device")]
    pub(crate) fn epoch(&self) -> Instant {
        self.epoch
    }

    /// Milliseconds on the accounting clock; rate accounting only.
    #[cfg_attr(not(feature = "ffi-bindings"), allow(dead_code))]
    pub(crate) fn now(&self) -> MonotonicMillis {
        #[cfg(test)]
        {
            let manual = self.manual.load(Ordering::Relaxed);
            if manual != u64::MAX {
                return MonotonicMillis(manual);
            }
        }
        let ms = Instant::now().duration_since(self.epoch).as_millis();
        MonotonicMillis(u64::try_from(ms).unwrap_or(u64::MAX))
    }

    pub(crate) fn admission(&self) -> MutexGuard<'_, SharedAdmission> {
        self.admission.lock()
    }

    pub(crate) fn feedback(&self) -> MutexGuard<'_, SharedFeedbackLimiter> {
        self.feedback.lock()
    }

    /// Whether `who` may ask the shared admission for an initiation grant
    /// at `now` (accounting clock): it joins or refreshes its place in the
    /// process queue and may ask while among the first [`INIT_WINDOW`].
    pub(crate) fn init_turn(&self, who: Initiator, urgent: bool, now: u64) -> bool {
        #[cfg(test)]
        if self.init_bypass.load(Ordering::Relaxed) {
            return true;
        }
        self.init.lock().turn(who, urgent, now)
    }

    /// `who` asked and was deferred until `ready` (accounting clock), or
    /// refused (`None`).
    pub(crate) fn init_deferred(&self, who: Initiator, ready: Option<u64>) {
        self.init.lock().deferred(who, ready);
    }

    /// `who` no longer waits: serialized, ended or gone.
    pub(crate) fn init_leave(&self, who: Initiator) {
        self.init.lock().leave(who);
    }

    #[cfg(test)]
    #[cfg_attr(not(feature = "device"), allow(dead_code))]
    pub(crate) fn init_moves(&self) -> (u64, u64) {
        let q = self.init.lock();
        (q.rotated, q.dropped)
    }

    #[cfg(test)]
    pub(crate) fn init_waiting(&self) -> usize {
        self.init.lock().len()
    }

    /// Bypass the queue (negative control) or restore it.
    #[cfg(test)]
    pub(crate) fn set_init_bypass(&self, on: bool) {
        self.init_bypass.store(on, Ordering::Relaxed);
    }

    /// Reserve `bytes` of the retained pool before anything is copied.
    pub(crate) fn reserve(&self, bytes: usize) -> bool {
        let mut used = self.pool_used.lock();
        match used.checked_add(bytes) {
            Some(total) if total <= self.pool_limit => {
                *used = total;
                true
            }
            _ => false,
        }
    }

    /// Release a reservation, once.
    pub(crate) fn release(&self, bytes: usize) {
        let mut used = self.pool_used.lock();
        debug_assert!(*used >= bytes, "pool released more than reserved");
        *used = used.saturating_sub(bytes);
    }

    #[cfg(test)]
    pub(crate) fn pool_used(&self) -> usize {
        *self.pool_used.lock()
    }

    /// A never-reused attachment token; `None` once spent (fail closed).
    #[cfg_attr(not(feature = "ffi-bindings"), allow(dead_code))]
    pub(crate) fn next_attachment(&self) -> Option<u64> {
        self.next_attachment
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                if n == 0 {
                    None
                } else {
                    Some(n.checked_add(1).unwrap_or(0))
                }
            })
            .ok()
            .filter(|&n| n != 0)
    }
}

#[cfg(all(test, feature = "ffi-bindings"))]
impl Accounting {
    /// An instance whose accounting clock is driven by the test.
    pub(crate) fn with_manual_clock(start: u64) -> Self {
        let a = Self::new();
        a.manual.store(start, Ordering::Relaxed);
        a
    }

    pub(crate) fn set_manual(&self, ms: u64) {
        self.manual.store(ms, Ordering::Relaxed);
    }

    pub(crate) fn set_next_attachment(&self, next: u64) {
        self.next_attachment.store(next, Ordering::Relaxed);
    }

    /// Whether any accounting leaf lock is held now.
    pub(crate) fn any_locked(&self) -> bool {
        self.admission.is_locked()
            || self.feedback.is_locked()
            || self.pool_used.is_locked()
            || self.init.is_locked()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T6-F3: one process queue for Device owners and FFI contexts. The two
    /// id spaces never collide; the first [`INIT_WINDOW`] waiting
    /// initiators of either surface may ask and the next waits; leaving
    /// moves it up; the test bypass lets everyone ask and is undone.
    /// PR126 R7: one urgent owner asked, was deferred with a retry that has
    /// come due, and is then left unserviced while a normal owner keeps
    /// asking (the production queue, a deterministic clock). Until 2000 ms
    /// the urgent entry keeps its precedence; at 2000 ms it is stale and
    /// the normal owner may ask (and the shared budget has credit for it).
    /// An urgent owner that asks again is live and takes precedence again;
    /// the stale entry is dropped at 30000 ms; a window of live normal
    /// owners keeps its FIFO order with a stale entry in it.
    #[test]
    fn pr126_r7_stale_urgent_turn_released_at_two_seconds() {
        let (u, n) = (1u64, 2u64);
        let mut q = InitQueue::default();
        assert!(q.turn(u, true, 0), "the urgent owner asks first");
        q.deferred(u, Some(100));
        for t in [100, 150, 1_000, 1_999] {
            assert!(
                !q.turn(n, false, t),
                "{} ms: the due urgent retry goes first",
                t
            );
        }
        assert!(
            q.turn(n, false, 2_000),
            "2000 ms: the stale urgent turn is given away"
        );
        assert!(q.turn(n, false, 3_000));
        assert!(q.rotated >= 1);
        // Credit is there for it: the budget refilled long ago.
        let mut budget = crate::noise::pmtu_control::SharedAdmission::new();
        budget.exhaust_initiation(MonotonicMillis(0));
        assert_eq!(budget.initiation_check(MonotonicMillis(2_000), 160), Ok(()));
        // A live urgent caller (asking again) is first again.
        assert!(q.turn(u, true, 3_100));
        assert!(!q.turn(n, false, 3_100), "live urgent precedence is kept");
        // Unserviced again: given away 2000 ms after its last call, dropped
        // 30000 ms after it.
        assert!(!q.turn(n, false, 5_099));
        assert!(q.turn(n, false, 5_100));
        assert_eq!(q.dropped, 0);
        assert!(q.turn(n, false, 33_100));
        assert_eq!((q.dropped, q.len()), (1, 1), "dropped at 30000 ms");
        // FIFO within the window, a stale urgent entry in front of it.
        let mut q = InitQueue::default();
        assert!(q.turn(100, true, 0));
        q.deferred(100, Some(0));
        for o in 0..INIT_WINDOW as u64 {
            assert!(!q.turn(o, false, 10), "{}: behind the live urgent retry", o);
        }
        assert!(!q.turn(INIT_WINDOW as u64, false, 10), "outside the window");
        for o in 0..INIT_WINDOW as u64 {
            assert!(
                q.turn(o, false, 2_000),
                "{}: in the window once it is stale",
                o
            );
        }
        assert!(
            !q.turn(INIT_WINDOW as u64, false, 2_000),
            "the window still holds exactly INIT_WINDOW live owners"
        );
    }

    #[test]
    fn t6_f3_one_queue_orders_device_owners_and_contexts() {
        let a = Accounting::new();
        for i in 0..INIT_WINDOW as u64 {
            let who = if i % 2 == 0 {
                Initiator::Device(i)
            } else {
                Initiator::Context(i)
            };
            assert!(a.init_turn(who, false, 0), "{:?}", who);
        }
        // Same number, other surface: a different initiator, outside the window.
        assert!(!a.init_turn(Initiator::Context(0), false, 0));
        assert!(!a.init_turn(Initiator::Device(1), false, 0));
        assert_eq!(a.init_waiting(), INIT_WINDOW + 2);
        a.init_leave(Initiator::Device(0));
        assert!(a.init_turn(Initiator::Context(0), false, 1), "moved up");
        assert!(!a.init_turn(Initiator::Device(1), false, 1));
        a.set_init_bypass(true);
        assert!(a.init_turn(Initiator::Device(1), false, 1), "bypassed");
        a.set_init_bypass(false);
        assert!(!a.init_turn(Initiator::Device(1), false, 1), "restored");
        a.init_leave(Initiator::Device(42));
        assert_eq!(
            a.init_waiting(),
            INIT_WINDOW + 1,
            "leaving twice or never is harmless"
        );
    }
}
