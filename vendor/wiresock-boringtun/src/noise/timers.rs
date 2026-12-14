// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use super::budget::OutputBudget;
use super::errors::WireGuardError;
use super::op_report::event;
use crate::noise::{Tunn, TunnResult};
use rand_chacha::ChaCha8Rng;
use rand_core::{OsRng, RngCore, SeedableRng};
use std::ops::{Index, IndexMut};

use std::time::Duration;

#[cfg(feature = "mock-instant")]
use mock_instant::thread_local::Instant;

#[cfg(not(feature = "mock-instant"))]
use crate::sleepyinstant::Instant;

// Some constants, represent time in seconds
// https://www.wireguard.com/papers/wireguard.pdf#page=14
pub(crate) const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub(crate) const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
pub(crate) const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
pub(crate) const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const COOKIE_EXPIRATION_TIME: Duration = Duration::from_secs(120);
/// The handshake retransmission and new-handshake deadlines each get a
/// uniform `0..REKEY_TIMEOUT_JITTER_MAX_MS` milliseconds added, as in Linux
/// (`REKEY_TIMEOUT_JITTER_MAX_JIFFIES`, HZ / 3), wireguard-go and
/// amneziawg-go (`RekeyTimeoutJitterMaxMs`) -- on top of a configured
/// AmneziaWG range too, as amneziawg-go adds it -- so peers that lost a
/// handshake together do not retry in lockstep.
pub(crate) const REKEY_TIMEOUT_JITTER_MAX_MS: u32 = 334;

#[derive(Debug)]
pub enum TimerName {
    /// Current time, updated each call to `update_timers`
    TimeCurrent,
    /// Time when last handshake was completed
    TimeSessionEstablished,
    /// Time the last attempt for a new handshake began
    TimeLastHandshakeStarted,
    /// Time we last received and authenticated a packet
    TimeLastPacketReceived,
    /// Time we last send a packet
    TimeLastPacketSent,
    /// Time we last received and authenticated a DATA packet
    TimeLastDataPacketReceived,
    /// Time we last send a DATA packet
    TimeLastDataPacketSent,
    /// Time we last received a cookie
    TimeCookieReceived,
    /// Time we last sent persistent keepalive
    TimePersistentKeepalive,
    Top,
}

use self::TimerName::*;

/// The untuned absolute handshake bound: `REKEY_ATTEMPT_TIME`, plus the most
/// jitter its `REKEY_ATTEMPT_TIME / REKEY_TIMEOUT` intervals can add.
pub(crate) fn untuned_attempt_window() -> Duration {
    let intervals = (REKEY_ATTEMPT_TIME.as_secs() / REKEY_TIMEOUT.as_secs()) as u32;
    REKEY_ATTEMPT_TIME + Duration::from_millis(u64::from(REKEY_TIMEOUT_JITTER_MAX_MS)) * intervals
}

#[derive(Debug)]
pub struct Timers {
    /// Is the owner of the timer the initiator or the responder for the last handshake?
    is_initiator: bool,
    /// Start time of the tunnel
    time_started: Instant,
    timers: [Duration; TimerName::Top as usize],
    pub(super) session_timers: [Duration; super::N_SESSIONS],
    /// When data was first received with nothing sent back since: the
    /// passive keepalive is due `keepalive_current` after it (upstream
    /// `timersDataReceived` arms `sendKeepalive`; any authenticated send
    /// cancels it). Data alone arms it: a received keepalive must not be
    /// answered with another, or two idle peers ping each other forever.
    /// Upstream's `needAnotherKeepalive` re-arm is not kept: the one keepalive
    /// answers all data received before it.
    want_keepalive: Option<Duration>,
    /// When data was first sent with nothing heard back since: a new
    /// handshake is due `new_handshake_current` after it (upstream
    /// `timersDataSent` arms `newHandshake`; any authenticated receive cancels
    /// it). Measured from the send, not from the last receive, or the first
    /// packet after a long quiet spell would start a handshake at once.
    pub(super) want_handshake: Option<Duration>,
    /// The configured persistent-keepalive interval as normalized inclusive
    /// bounds in seconds ([`normalize_persistent_keepalive_range`]); `(0, 0)`
    /// is off. A fixed interval is `(n, n)`.
    persistent_keepalive: (u16, u16),
    /// The interval the armed persistent keepalive waits: one uniform draw
    /// from `persistent_keepalive`, made when authenticated traffic rearms it
    /// (upstream `timersAnyAuthenticatedPacketTraversal` re-picks the range
    /// there) and kept while ticks poll -- a draw per poll would postpone the
    /// deadline and bias it towards the low end. A fixed interval never
    /// touches the RNG.
    persistent_keepalive_current: Duration,
    /// Scripted persistent-keepalive draws and a count of draws, for the
    /// tests that pin which interval each rearm armed.
    #[cfg(test)]
    pub(super) persistent_keepalive_script: std::collections::VecDeque<u16>,
    #[cfg(test)]
    pub(super) persistent_keepalive_draws: u32,
    /// A persistent keepalive is owed at the next poll: set when the interval
    /// is configured at construction or enabled later, so the peer is reached
    /// at once rather than one interval later -- as Linux and wireguard-go do
    /// when a peer is brought up with, or given, a keepalive interval.
    persistent_keepalive_due: bool,
    /// The source of handshake jitter. Its own generator, not the
    /// handshake's: an untuned configuration never draws from that one for
    /// timers, and the Jc and padding draws that do use it stay where they
    /// were.
    pub(super) jitter_rng: ChaCha8Rng,
    /// Should this timer call reset rr function (if not a shared rr instance)
    pub(super) should_reset_rr: bool,
    /// Per-arming draws from the AmneziaWG tunable timer ranges; the classic
    /// constants when unset, and at construction. Each is re-drawn when its
    /// deadline is armed, so an armed deadline is one uniform draw from its
    /// range -- a fresh draw per 250ms poll would instead fire near the low
    /// end with high probability (first passage), which is not the
    /// distribution a range configures.
    ///
    /// Four of the six arm where amneziawg-go re-arms the matching timer. The
    /// last two are a deliberate divergence, noted at their own field: upstream
    /// re-draws those per *check*, which it can afford because it checks them
    /// on the send and receive paths rather than on a poll.
    ///
    /// Re-drawn per initiation send (upstream `timersHandshakeInitiated`):
    pub(super) retransmit_current: Duration,
    /// Retransmissions sent in the current handshake cycle, and the number
    /// this cycle may send before giving up -- upstream's `handshakeAttempts`
    /// and its per-cycle `maxHandshakeAttempts` snapshot. A count, not a
    /// window: see [`AwgTimers::max_retransmissions`], which also explains why
    /// the budget is one larger than the configured value.
    pub(super) handshake_attempts: u32,
    pub(super) max_retransmissions_current: u32,
    /// Re-drawn when the keepalive latch arms (upstream `timersDataReceived`):
    pub(super) keepalive_current: Duration,
    /// Re-drawn when the unanswered-data latch arms (upstream
    /// `timersDataSent`):
    pub(super) new_handshake_current: Duration,
    /// Re-drawn per established session (upstream draws per check; one draw
    /// per session lands in the same configured band without the first-passage
    /// bias of drawing against a 250ms poll):
    pub(super) rekey_after_current: Duration,
    pub(super) refresh_receive_current: Duration,
}

impl Timers {
    pub(super) fn new(persistent_keepalive: Option<u16>, reset_rr: bool) -> Timers {
        Timers {
            is_initiator: false,
            time_started: Instant::now(),
            timers: Default::default(),
            session_timers: Default::default(),
            want_keepalive: None,
            want_handshake: None,
            persistent_keepalive: (
                persistent_keepalive.unwrap_or(0),
                persistent_keepalive.unwrap_or(0),
            ),
            persistent_keepalive_current: Duration::from_secs(u64::from(
                persistent_keepalive.unwrap_or(0),
            )),
            #[cfg(test)]
            persistent_keepalive_script: Default::default(),
            #[cfg(test)]
            persistent_keepalive_draws: 0,
            persistent_keepalive_due: persistent_keepalive.unwrap_or(0) > 0,
            jitter_rng: ChaCha8Rng::seed_from_u64(OsRng.next_u64()),
            should_reset_rr: reset_rr,
            retransmit_current: REKEY_TIMEOUT,
            handshake_attempts: 0,
            // Saturating, like the accessor it mirrors: retuning the constants
            // so the division yields 0 would otherwise wrap this to
            // `u32::MAX` -- an unbounded retry budget -- in release, and panic
            // in debug.
            max_retransmissions_current: ((REKEY_ATTEMPT_TIME.as_secs() / REKEY_TIMEOUT.as_secs())
                as u32)
                .saturating_sub(1),
            keepalive_current: KEEPALIVE_TIMEOUT,
            new_handshake_current: KEEPALIVE_TIMEOUT.saturating_add(REKEY_TIMEOUT),
            rekey_after_current: REKEY_AFTER_TIME,
            refresh_receive_current: REJECT_AFTER_TIME
                .saturating_sub(KEEPALIVE_TIMEOUT)
                .saturating_sub(REKEY_TIMEOUT),
        }
    }

    fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    // We don't really clear the timers, but we set them to the current time to
    // so the reference time frame is the same
    pub(super) fn clear(&mut self) {
        // Never earlier than the last poll, as in `Tunn::monotonic_now`.
        let now = Instant::now()
            .duration_since(self.time_started)
            .max(self[TimeCurrent]);
        for t in &mut self.timers[..] {
            *t = now;
        }
        self.want_handshake = None;
        self.want_keepalive = None;
    }

    /// Rearm the persistent keepalive's interval: a fresh uniform draw from
    /// a configured range, from the timers' own generator so the handshake
    /// RNG's Jc and padding draws stay where they were; a fixed interval or
    /// off draws nothing.
    fn rearm_persistent_keepalive(&mut self) {
        let (lo, hi) = self.persistent_keepalive;
        if lo == hi {
            self.persistent_keepalive_current = Duration::from_secs(u64::from(lo));
            return;
        }
        #[cfg(test)]
        {
            self.persistent_keepalive_draws += 1;
            if let Some(scripted) = self.persistent_keepalive_script.pop_front() {
                assert!(
                    (lo..=hi).contains(&scripted),
                    "scripted draw outside the range"
                );
                self.persistent_keepalive_current = Duration::from_secs(u64::from(scripted));
                return;
            }
        }
        let secs = super::amnezia::random_usize_inclusive(
            usize::from(lo),
            usize::from(hi),
            &mut self.jitter_rng,
        );
        self.persistent_keepalive_current = Duration::from_secs(secs as u64);
    }

    /// Whether a persistent keepalive is owed, and the stamp its deadline
    /// runs from. For the tests that check a refusal gives them back.
    #[cfg(test)]
    pub(crate) fn persistent_keepalive_state(&self) -> (bool, Duration) {
        (self.persistent_keepalive_due, self[TimePersistentKeepalive])
    }

    fn persistent_keepalive_on(&self) -> bool {
        self.persistent_keepalive.1 > 0
    }

    /// One draw of handshake jitter; see [`REKEY_TIMEOUT_JITTER_MAX_MS`].
    pub(super) fn jitter(&mut self) -> Duration {
        let ms = self.jitter_rng.next_u32() % REKEY_TIMEOUT_JITTER_MAX_MS;
        Duration::from_millis(u64::from(ms))
    }
}

impl Index<TimerName> for Timers {
    type Output = Duration;
    fn index(&self, index: TimerName) -> &Duration {
        &self.timers[index as usize]
    }
}

impl IndexMut<TimerName> for Timers {
    fn index_mut(&mut self, index: TimerName) -> &mut Duration {
        &mut self.timers[index as usize]
    }
}

impl Tunn {
    pub(super) fn timer_tick(&mut self, timer_name: TimerName) {
        let time = self.timers[TimeCurrent];
        match timer_name {
            // Any authenticated packet, either way: hearing back cancels the
            // new-handshake deadline, sending anything cancels the passive
            // keepalive, and both are traffic the persistent keepalive need
            // not repeat (upstream `timersAnyAuthenticatedPacketReceived`,
            // `...Sent` and `...Traversal`).
            TimeLastPacketReceived => {
                self.timers.want_handshake = None;
                self.timers[TimePersistentKeepalive] = time;
                self.timers.rearm_persistent_keepalive();
            }
            TimeLastPacketSent => {
                self.timers.want_keepalive = None;
                self.timers[TimePersistentKeepalive] = time;
                self.timers.rearm_persistent_keepalive();
                // Any authenticated send reaches the peer as the owed
                // keepalive would -- an initiation started by hand or by a Jc
                // burst included -- so it is no longer owed.
                self.timers.persistent_keepalive_due = false;
            }
            // Data only. Draw only when the deadline arms, not per packet:
            // upstream mods these timers only when they are not already
            // pending, so each armed deadline is a single uniform draw from
            // the configured range. Unset ranges return the constant without
            // touching the handshake RNG.
            TimeLastDataPacketReceived if self.timers.want_keepalive.is_none() => {
                self.timers.keepalive_current =
                    self.amnezia.timers.keepalive(&mut self.handshake.rng);
                self.timers.want_keepalive = Some(time);
            }
            TimeLastDataPacketSent if self.timers.want_handshake.is_none() => {
                self.timers.new_handshake_current = self
                    .amnezia
                    .timers
                    .new_handshake_timeout(&mut self.handshake.rng)
                    + self.timers.jitter();
                self.timers.want_handshake = Some(time);
            }
            _ => {}
        }

        self.timers[timer_name] = time;
    }

    pub(super) fn timer_tick_session_established(
        &mut self,
        is_initiator: bool,
        session_idx: usize,
    ) {
        self.timer_tick(TimeSessionEstablished);
        self.timers.session_timers[session_idx % crate::noise::N_SESSIONS] =
            self.timers[TimeCurrent];
        self.timers.is_initiator = is_initiator;
        self.pending_amnezia_junk = None;
        // One rekey deadline per session: the age at which this key is
        // actively refreshed on send, and the last-minute refresh age on
        // receive. Unset ranges are the classic constants, RNG untouched.
        self.timers.rekey_after_current = self
            .amnezia
            .timers
            .key_refresh_sending(&mut self.handshake.rng);
        self.timers.refresh_receive_current = self
            .amnezia
            .timers
            .key_refresh_receiving(&mut self.handshake.rng);
    }

    /// Re-draw every cached tunable-timer deadline from the current config.
    ///
    /// Each `*_current` field is otherwise drawn only where amneziawg-go
    /// re-arms the corresponding timer, so a live `set=1` that changes a range
    /// would not reach an established session: [`Tunn::update_session_timers`]
    /// reads `keychain_expire()` fresh on every poll, but the other five would
    /// keep the draw made under the *previous* configuration until the next
    /// handshake. That mix is worse than either half -- a session that expires
    /// on the new `reject_after_time` while still rekeying on the old
    /// `rekey_after_time` never rekeys before it is dropped, and the tunnel
    /// stalls until traffic forces a fresh handshake.
    ///
    /// Drawn here rather than lazily at each check because the draw *is* the
    /// arming: see the [`Timers`] field docs for why a fresh draw per 250ms
    /// poll would not be the distribution a range configures.
    pub(super) fn redraw_tunable_timers(&mut self) {
        let t = self.amnezia.timers;
        let retransmit = t.retransmit_timeout(&mut self.handshake.rng);
        let keepalive = t.keepalive(&mut self.handshake.rng);
        let new_handshake = t.new_handshake_timeout(&mut self.handshake.rng) + self.timers.jitter();
        let rekey_after = t.key_refresh_sending(&mut self.handshake.rng);
        let refresh_receive = t.key_refresh_receiving(&mut self.handshake.rng);

        // The attempt *limit* is re-drawn; the attempts already spent in the
        // current cycle are not reset, or a peer could be kept retrying
        // forever by a periodic `awg syncconf`.
        let max_retransmissions = t.max_retransmissions(&mut self.handshake.rng);

        self.timers.retransmit_current = retransmit + self.timers.jitter();
        self.timers.max_retransmissions_current = max_retransmissions;
        self.timers.keepalive_current = keepalive;
        self.timers.new_handshake_current = new_handshake;
        self.timers.rekey_after_current = rekey_after;
        self.timers.refresh_receive_current = refresh_receive;
    }

    // We don't really clear the timers, but we set them to the current time to
    // so the reference time frame is the same
    pub(super) fn clear_all(&mut self) {
        for session in &mut self.sessions {
            *session = None;
        }
        self.meta.all_sessions_removed();

        self.packet_queue.clear();
        self.pending_amnezia_junk = None;

        self.timers.clear();
    }

    fn update_session_timers(&mut self, time_now: Duration) {
        // The tunable reject_after_time's high end, matching upstream's
        // `keychainExpireTime`: expiry honours the most permissive draw a
        // peer re-picking inside the same range could be running, so a key
        // the peer still uses is not dropped early. The classic constant when
        // unset.
        let reject_after_time = self.amnezia.timers.keychain_expire();
        let timers = &mut self.timers;

        for (i, t) in timers.session_timers.iter_mut().enumerate() {
            if time_now.saturating_sub(*t) > reject_after_time {
                if let Some(session) = self.sessions[i].take() {
                    // The message names the rule, the field names the number
                    // that actually fired: with `reject_after_time` tuned, the
                    // constant in the message is not what expired this
                    // session, and an operator correlating drops with their
                    // configuration needs the effective value.
                    tracing::debug!(
                        message = "SESSION_EXPIRED(REJECT_AFTER_TIME)",
                        session = session.receiving_index,
                        after_secs = reject_after_time.as_secs()
                    );
                    self.meta.session_removed(i);
                    self.meta.note(event::SESSIONS_AGED_OUT);
                }
                *t = time_now;
            }
        }
    }

    /// Age the receive and transmit sessions while the caller is holding a
    /// formatted handshake for delayed transmission. No other timer is armed
    /// or consumed and this cannot produce another outgoing packet.
    pub fn expire_sessions(&mut self) {
        let now = self.monotonic_now(Instant::now());
        self.timers[TimeCurrent] = now;
        self.update_session_timers(now);
    }

    /// The two absolute lifetime bounds, which nothing a refused output does
    /// can move: key material older than `keychain_expire() * 3`, and the
    /// untuned 90-second handshake window. On either, the cycle ends here --
    /// `set_expired` and `clear_all`, which drops a pending burst and every
    /// queued packet -- and `true` is returned.
    ///
    /// Checked before a pending burst is serviced as well as on the ordinary
    /// path; see `update_timers` for the one burst exempted.
    fn expire_past_absolute_bounds(&mut self, now: Duration) -> bool {
        // All ephemeral private keys and symmetric session keys are zeroed out after
        // (REJECT_AFTER_TIME * 3) ms if no new keys have been exchanged.
        // The tunable's high end stands in when configured, exactly as
        // upstream arms zeroKeyMaterial at keychainExpireTime() * 3.
        let zero_key_after = self.amnezia.timers.keychain_expire() * 3;
        if now - self.timers[TimeSessionEstablished] >= zero_key_after {
            tracing::error!(
                message = "CONNECTION_EXPIRED(REJECT_AFTER_TIME * 3)",
                after_secs = zero_key_after.as_secs()
            );
            self.handshake.set_expired();
            self.clear_all();
            self.meta.note(event::HANDSHAKE_EXPIRED);
            return true;
        }

        if self.handshake.timer().is_none() {
            return false;
        }

        // The classic absolute bound, kept for the untuned case only.
        //
        // Counting retransmissions is the right model once the
        // intervals are drawn, but it measures nothing when polls are
        // sparse: a caller that runs `update_timers` once, 100 seconds
        // after the initiation, used to expire the cycle here and now
        // sends a retry and carries on for the rest of its budget. The
        // device polls at 250ms so it never notices, but the FFI
        // callers drive this loop themselves, and an untuned tunnel
        // must behave exactly as it did before the tunables existed.
        //
        // Only when neither relevant range is set, which is what makes
        // it safe to check beside the retransmission deadline: the
        // race that motivated the count model needs a drawn interval
        // that can exceed the window, and with both unset the two are
        // the fixed 5 and 90 seconds. A tuned tunnel is bounded by the
        // count, and beyond that by `keychain_expire() * 3` above.
        //
        // Widened by the most jitter the cycle's retransmissions can add
        // (`untuned_attempt_window`), so the 90 seconds of fixed 5-second
        // intervals the count was derived from still fit, jittered: no
        // retransmission the count allows is cut off by the bound.
        if self.amnezia.timers.max_handshake_attempts == (0, 0)
            && self.amnezia.timers.rekey_timeout == (0, 0)
            && now.saturating_sub(self.timers[TimeLastHandshakeStarted]) >= untuned_attempt_window()
        {
            tracing::error!("CONNECTION_EXPIRED(REKEY_ATTEMPT_TIME)");
            self.handshake.set_expired();
            self.clear_all();
            self.meta.note(event::HANDSHAKE_EXPIRED);
            return true;
        }
        false
    }

    /// Time since the tunnel started, never earlier than the last poll's: a
    /// clock that steps back must not make the `now - earlier_tick`
    /// subtractions below underflow, which panics -- and aborts the process
    /// under the C and JNI entry points.
    fn monotonic_now(&self, time: Instant) -> Duration {
        time.duration_since(self.timers.time_started)
            .max(self.timers[TimeCurrent])
    }

    /// Revisit an outstanding initiation after queuing fresh outbound data.
    /// AmneziaWG starts a new retry budget even when the minimum interval
    /// suppresses this send. Retain the scheduled retransmit draw in that case.
    pub fn handshake_for_queued_data<'a>(&mut self, dst: &'a mut [u8]) -> TunnResult<'a> {
        let Some(started) = self.handshake.timer() else {
            return TunnResult::Done;
        };
        let minimum = match self.amnezia.timers.rekey_timeout {
            (0, 0) => REKEY_TIMEOUT,
            (low, _) => Duration::from_secs(u64::from(low)),
        };
        let output = if started.elapsed() >= minimum {
            self.format_handshake_initiation(dst, true)
        } else {
            TunnResult::Done
        };
        // A forced format counts as a retransmission internally. This send
        // starts a fresh sequence, so reset the counter after formatting.
        self.timers.handshake_attempts = 0;
        self.timers.max_retransmissions_current = self
            .amnezia
            .timers
            .max_retransmissions(&mut self.handshake.rng);
        output
    }

    pub fn update_timers<'a>(&mut self, dst: &'a mut [u8]) -> TunnResult<'a> {
        if self.legacy_refused() {
            return TunnResult::Err(WireGuardError::PmtuApiRequired);
        }
        self.update_timers_with_budget(dst, OutputBudget::UNBOUNDED)
    }

    /// [`Self::update_timers`] under `budget`, for `wireguard_tick_ex`.
    ///
    /// A demand this tick selects and then cannot produce because the
    /// datagram is over the budget gives back exactly what selecting it
    /// spent, at once, as a `dst` capacity refusal does: the handshake latch
    /// -- unless a burst prepared by this call now owns that initiation -- or
    /// what the keepalive demand took (the passive-keepalive latch, the
    /// persistent-keepalive stamp and the owed persistent keepalive, as they
    /// stood on entry). Nothing else is rolled back: what the tick did before
    /// (ageing, expiry, a burst it prepared) stands, and a later handshake
    /// still clears the latch as it would have. A burst pending on entry is
    /// served before any demand is selected, so its refusal selects and gives
    /// back nothing. The other errors keep their existing handling.
    pub(crate) fn update_timers_with_budget<'a>(
        &mut self,
        dst: &'a mut [u8],
        budget: OutputBudget,
    ) -> TunnResult<'a> {
        let mut handshake_initiation_required = false;
        let mut consumed_handshake_latch = None;
        let mut keepalive_required = false;
        // What selecting a keepalive spends, put back if it then does not fit
        // `dst` or the budget: as with the handshake latch below, a capacity
        // refusal must not cost the demand -- a persistent keepalive owed at
        // activation would otherwise wait a whole interval.
        let keepalive_rollback = (
            self.timers.persistent_keepalive_due,
            self.timers[TimePersistentKeepalive],
            self.timers.want_keepalive,
            self.timers.persistent_keepalive_current,
        );

        let time = Instant::now();

        if self.timers.should_reset_rr {
            self.rate_limiter.reset_count();
        }

        // All the times are counted from tunnel initiation, for efficiency our timers are rounded
        // to a second, as there is no real benefit to having highly accurate timers.
        let now = self.monotonic_now(time);
        self.timers[TimeCurrent] = now;

        self.update_session_timers(now);

        // A burst that restarts an Expired cycle and has committed nothing yet
        // runs first: the timers still hold the previous cycle's expiry
        // instant, so the bounds below would measure that finished cycle and
        // destroy the new one. The cycle holds no accepted packet, session or
        // handshake state for them to end -- only the protocol output this
        // burst prepared, which stays pending across capacity refusals (see
        // `PendingAmneziaJunk::reset_expired_timers`).
        if self.burst_owes_expired_reset() {
            return self.advance_amnezia_junk(dst, budget);
        }

        // Any other burst belongs to a cycle whose lifetime has begun. The
        // absolute bounds come first, or a burst whose next datagram never
        // fits would intercept every tick and keep its queued packets forever.
        if self.pending_amnezia_junk.is_some() {
            if self.expire_past_absolute_bounds(now) {
                return TunnResult::Err(WireGuardError::ConnectionExpired);
            }
            return self.advance_amnezia_junk(dst, budget);
        }

        if self.handshake.is_expired() {
            // A persistent keepalive turned on since the cycle expired is
            // still owed. Sending it restarts the cycle, the way a write
            // does: with no session it is queued behind a fresh initiation
            // (`format_handshake_initiation` on an Expired handshake). An
            // interval that was already on owes nothing and stays expired.
            if !self.timers.persistent_keepalive_on() || !self.timers.persistent_keepalive_due {
                return TunnResult::Err(WireGuardError::ConnectionExpired);
            }
            tracing::debug!("KEEPALIVE(PERSISTENT_KEEPALIVE)");
            self.timers.persistent_keepalive_due = false;
            self.timer_tick(TimePersistentKeepalive);
            return self.send_keepalive(dst, keepalive_rollback, budget);
        }

        // Load timers only once:
        let session_established = self.timers[TimeSessionEstablished];
        let data_packet_received = self.timers[TimeLastDataPacketReceived];
        let data_packet_sent = self.timers[TimeLastDataPacketSent];
        let persistent_keepalive_on = self.timers.persistent_keepalive_on();

        {
            // Clear cookie after COOKIE_EXPIRATION_TIME
            if self.handshake.has_cookie()
                && now - self.timers[TimeCookieReceived] >= COOKIE_EXPIRATION_TIME
            {
                self.handshake.clear_cookie();
            }

            if self.expire_past_absolute_bounds(now) {
                return TunnResult::Err(WireGuardError::ConnectionExpired);
            }

            if let Some(time_init_sent) = self.handshake.timer() {
                // Handshake Initiation Retransmission.
                //
                // We avoid using `time` here, because it can be earlier than
                // `time_init_sent`. Once `checked_duration_since` is stable we
                // can use that. A handshake initiation is retried after
                // REKEY_TIMEOUT (or a draw from the configured rekey_timeout
                // range, made at the previous send) if a response has not been
                // received.
                if time_init_sent.elapsed() >= self.timers.retransmit_current {
                    // Giving up is counted, not timed, and the count is checked
                    // here rather than beside the wall clock: a separate
                    // give-up deadline races the retransmission one, and with a
                    // `rekey_timeout` range wide enough that a draw exceeds it,
                    // the race is lost before the first retry is ever sent.
                    // Upstream reaches its own limit the same way -- inside the
                    // retransmit handler, never in parallel with it.
                    //
                    // After the cycle's attempt count is used up the retries
                    // cease and every packet queued up to be sent is cleared.
                    // If a packet is explicitly queued up to be sent, then this
                    // timer is reset.
                    if self.timers.handshake_attempts >= self.timers.max_retransmissions_current {
                        // Its own message: `REKEY_ATTEMPT_TIME` belongs to the
                        // absolute bound above, which is the only thing that
                        // fires on an untuned tunnel. Naming it here would
                        // report a 90-second window for a cycle that ended on
                        // a count, at whatever time the draws happened to
                        // reach.
                        tracing::error!(
                            message = "CONNECTION_EXPIRED(MAX_HANDSHAKE_ATTEMPTS)",
                            retransmissions = self.timers.handshake_attempts,
                            budget = self.timers.max_retransmissions_current
                        );
                        self.handshake.set_expired();
                        self.clear_all();
                        self.meta.note(event::HANDSHAKE_EXPIRED);
                        return TunnResult::Err(WireGuardError::ConnectionExpired);
                    }

                    tracing::warn!("HANDSHAKE(REKEY_TIMEOUT)");
                    handshake_initiation_required = true;
                }
            } else {
                if self.timers.is_initiator() {
                    // After sending a packet, if the sender was the original initiator
                    // of the handshake and if the current session key is REKEY_AFTER_TIME
                    // ms old (one draw per session when the range is configured), we
                    // initiate a new handshake. If the sender was the original
                    // responder of the handshake, it does not re-initiate a new handshake
                    // after REKEY_AFTER_TIME ms like the original initiator does.
                    if session_established < data_packet_sent
                        && now - session_established >= self.timers.rekey_after_current
                    {
                        tracing::debug!("HANDSHAKE(REKEY_AFTER_TIME (on send))");
                        handshake_initiation_required = true;
                    }

                    // After receiving a packet, if the receiver was the original initiator
                    // of the handshake and if the current session key is REJECT_AFTER_TIME
                    // - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT ms old (drawn per session,
                    // saturating, when configured), we initiate a new handshake.
                    if session_established < data_packet_received
                        && now - session_established >= self.timers.refresh_receive_current
                    {
                        tracing::warn!(
                            "HANDSHAKE(REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - \
                        REKEY_TIMEOUT \
                        (on receive))"
                        );
                        handshake_initiation_required = true;
                    }
                }

                // If we have sent data to a given peer but have not received a
                // packet from that peer for (KEEPALIVE + REKEY_TIMEOUT) ms since
                // (keepalive high end plus a rekey_timeout draw and jitter,
                // made when the deadline armed), we initiate a new handshake.
                if let Some(armed) = self.timers.want_handshake {
                    if now.saturating_sub(armed) >= self.timers.new_handshake_current {
                        tracing::warn!("HANDSHAKE(KEEPALIVE + REKEY_TIMEOUT)");
                        handshake_initiation_required = true;
                        consumed_handshake_latch = self.timers.want_handshake.take();
                    }
                }

                if !handshake_initiation_required {
                    // If data has been received from a given peer, but we have not sent anything back
                    // to the given peer in KEEPALIVE ms since (drawn when the deadline armed,
                    // when configured), we send an empty packet.
                    if let Some(armed) = self.timers.want_keepalive {
                        if now.saturating_sub(armed) >= self.timers.keepalive_current {
                            tracing::debug!("KEEPALIVE(KEEPALIVE_TIMEOUT)");
                            self.timers.want_keepalive = None;
                            keepalive_required = true;
                        }
                    }

                    // Persistent KEEPALIVE: one interval after the last
                    // authenticated packet either way, or at once when owed.
                    // The interval was drawn when that packet rearmed it.
                    if persistent_keepalive_on
                        && (self.timers.persistent_keepalive_due
                            || now.saturating_sub(self.timers[TimePersistentKeepalive])
                                >= self.timers.persistent_keepalive_current)
                    {
                        tracing::debug!("KEEPALIVE(PERSISTENT_KEEPALIVE)");
                        self.timers.persistent_keepalive_due = false;
                        self.timer_tick(TimePersistentKeepalive);
                        keepalive_required = true;
                    }
                }
            }
        }

        if handshake_initiation_required {
            let result = self.format_handshake_initiation_with_budget(dst, true, budget);
            // The edge-triggered latch was spent selecting this demand. A
            // capacity refusal -- `dst` or budget -- now happens before any
            // handshake state exists to retransmit, so re-arm it -- unless a
            // burst was prepared, which carries the demand itself.
            if let Some(armed) = consumed_handshake_latch {
                if self.pending_amnezia_junk.is_none()
                    && matches!(
                        result,
                        TunnResult::Err(
                            WireGuardError::DestinationBufferTooSmall
                                | WireGuardError::OutputBudgetExceeded
                        )
                    )
                {
                    self.timers.want_handshake = Some(armed);
                }
            }
            if matches!(result, TunnResult::Err(_)) {
                self.meta.note(event::TICK_DEMAND_REFUSED);
            }
            return result;
        }

        if keepalive_required {
            return self.send_keepalive(dst, keepalive_rollback, budget);
        }

        TunnResult::Done
    }

    /// Send the keepalive a tick selected. If `dst` or `budget` cannot hold
    /// it, put back what selecting it spent, `rollback` as `update_timers`
    /// captured it. Over the budget the keepalive was not produced, nor --
    /// without a session -- its empty packet queued; a burst the no-session
    /// path prepared owns only the initiation.
    fn send_keepalive<'a>(
        &mut self,
        dst: &'a mut [u8],
        rollback: (bool, Duration, Option<Duration>, Duration),
        budget: OutputBudget,
    ) -> TunnResult<'a> {
        let result = self.encapsulate_with_budget(&[], dst, budget);
        if matches!(
            result,
            TunnResult::Err(
                WireGuardError::DestinationBufferTooSmall | WireGuardError::OutputBudgetExceeded
            )
        ) {
            let (due, persistent, passive, interval) = rollback;
            self.timers.persistent_keepalive_due = due;
            self.timers[TimePersistentKeepalive] = persistent;
            self.timers.want_keepalive = passive;
            self.timers.persistent_keepalive_current = interval;
        }
        if matches!(result, TunnResult::Err(_)) {
            self.meta.note(event::TICK_DEMAND_REFUSED);
        }
        result
    }

    /// The tick's edge-triggered demands and the persistent-keepalive stamp:
    /// `(want_handshake armed, want_keepalive armed, TimePersistentKeepalive)`.
    /// For the FFI tests that check what a refused tick spent and gave back,
    /// and the E control tests that check control arms neither demand.
    #[cfg(test)]
    pub(crate) fn timer_demands(&self) -> (bool, bool, Duration) {
        (
            self.timers.want_handshake.is_some(),
            self.timers.want_keepalive.is_some(),
            self.timers[TimePersistentKeepalive],
        )
    }

    /// Everything a selected keepalive or handshake demand spends, exactly:
    /// both armed instants, the persistent-keepalive stamp and whether a
    /// persistent keepalive is owed. For the FFI tests that check a refusal
    /// gives back what it took, not merely a demand of the same kind.
    #[cfg(all(test, feature = "ffi-bindings", feature = "mock-instant"))]
    pub(crate) fn timer_demand_state(
        &self,
    ) -> (Option<Duration>, Option<Duration>, Duration, bool) {
        (
            self.timers.want_handshake,
            self.timers.want_keepalive,
            self.timers[TimePersistentKeepalive],
            self.timers.persistent_keepalive_due,
        )
    }

    pub fn time_since_last_handshake(&self) -> Option<Duration> {
        let current_session = self.current;
        if self.sessions[current_session % super::N_SESSIONS].is_some() {
            let duration_since_tun_start = Instant::now().duration_since(self.timers.time_started);
            let duration_since_session_established = self.timers[TimeSessionEstablished];

            Some(duration_since_tun_start.saturating_sub(duration_since_session_established))
        } else {
            None
        }
    }

    /// Whether a handshake cycle is under way in Noise: an initiation sent
    /// and awaiting its response, or a burst prepared before its initiation.
    /// For the DPLPMTUD owner, which hands an Activate demand over to it.
    #[cfg(feature = "ffi-bindings")]
    pub(crate) fn pmtu_handshake_underway(&self) -> bool {
        self.handshake.timer().is_some() || self.pending_amnezia_junk.is_some()
    }

    /// How long until [`Self::update_timers_with_budget`] has something to do
    /// on its own, as it would decide it then: the next datagram of a pending
    /// burst, a handshake retransmission or the end of the cycle, a rekey, a
    /// passive or persistent keepalive, a session's or the key material's
    /// expiry, a cookie's expiry. `ZERO` when that is due now; `None` when
    /// nothing is armed (an idle, expired cycle). Read-only, on Noise's own
    /// clock, so the caller converts it into its clock at the same instant.
    ///
    /// For the DPLPMTUD owner: the legacy tick is refused while it is
    /// attached, so it advertises this as its own next service deadline.
    #[cfg(feature = "ffi-bindings")]
    pub(crate) fn pmtu_timer_wakeup(&self) -> Option<Duration> {
        let now = self.monotonic_now(Instant::now());
        let until = |at: Duration| at.saturating_sub(now);
        let mut next: Option<Duration> = None;
        let mut arm = |d: Duration| next = Some(next.map_or(d, |n: Duration| n.min(d)));

        // `update_session_timers`: a session goes one tick past the bound.
        let reject_after_time = self.amnezia.timers.keychain_expire();
        for (i, t) in self.timers.session_timers.iter().enumerate() {
            if self.sessions[i].is_some() {
                arm(until(*t + reject_after_time + Duration::from_millis(1)));
            }
        }

        let burst_due = |p: &super::PendingAmneziaJunk| {
            let delay = p
                .imitation_datagrams
                .front()
                .map(|(d, _)| *d)
                .unwrap_or_else(|| self.amnezia.pre_handshake_junk.delay());
            p.last_packet_at
                .map_or(Duration::ZERO, |last| delay.saturating_sub(last.elapsed()))
        };
        // The absolute bounds, as `expire_past_absolute_bounds` checks them.
        let absolute = |arm: &mut dyn FnMut(Duration)| {
            arm(until(
                self.timers[TimeSessionEstablished] + self.amnezia.timers.keychain_expire() * 3,
            ));
            if self.handshake.timer().is_some()
                && self.amnezia.timers.max_handshake_attempts == (0, 0)
                && self.amnezia.timers.rekey_timeout == (0, 0)
            {
                arm(until(
                    self.timers[TimeLastHandshakeStarted] + untuned_attempt_window(),
                ));
            }
        };

        if let Some(pending) = &self.pending_amnezia_junk {
            // A burst intercepts every tick until its initiation leaves.
            if !self.burst_owes_expired_reset() {
                absolute(&mut arm);
            }
            arm(burst_due(pending));
            return next;
        }
        if self.handshake.is_expired() {
            if self.timers.persistent_keepalive_on() && self.timers.persistent_keepalive_due {
                arm(Duration::ZERO);
            }
            return next;
        }
        if self.handshake.has_cookie() {
            arm(until(
                self.timers[TimeCookieReceived] + COOKIE_EXPIRATION_TIME,
            ));
        }
        absolute(&mut arm);
        if let Some(time_init_sent) = self.handshake.timer() {
            // A retransmission, or -- its count spent -- the end of the cycle.
            arm(self
                .timers
                .retransmit_current
                .saturating_sub(time_init_sent.elapsed()));
            return next;
        }
        let session_established = self.timers[TimeSessionEstablished];
        if self.timers.is_initiator() {
            if session_established < self.timers[TimeLastDataPacketSent] {
                arm(until(session_established + self.timers.rekey_after_current));
            }
            if session_established < self.timers[TimeLastDataPacketReceived] {
                arm(until(
                    session_established + self.timers.refresh_receive_current,
                ));
            }
        }
        if let Some(armed) = self.timers.want_handshake {
            arm(until(armed + self.timers.new_handshake_current));
        }
        if let Some(armed) = self.timers.want_keepalive {
            arm(until(armed + self.timers.keepalive_current));
        }
        if self.timers.persistent_keepalive_on() {
            arm(match self.timers.persistent_keepalive_due {
                true => Duration::ZERO,
                false => until(
                    self.timers[TimePersistentKeepalive] + self.timers.persistent_keepalive_current,
                ),
            });
        }
        next
    }

    /// The persistent-keepalive interval in seconds, `None` when off. For a
    /// range, its normalized low bound -- the configuration, never the last
    /// draw; [`Self::persistent_keepalive_range`] reports both bounds.
    pub fn persistent_keepalive(&self) -> Option<u16> {
        self.persistent_keepalive_range().map(|(lo, _)| lo)
    }

    /// The configured persistent-keepalive bounds in seconds, normalized as
    /// [`normalize_persistent_keepalive_range`] does; `(n, n)` for a fixed
    /// interval and `None` when off. Never the last random draw.
    pub fn persistent_keepalive_range(&self) -> Option<(u16, u16)> {
        if self.timers.persistent_keepalive_on() {
            Some(self.timers.persistent_keepalive)
        } else {
            None
        }
    }

    /// The interval the armed persistent keepalive waits. For the tests that
    /// pin which draw each rearm made.
    #[cfg(test)]
    pub(crate) fn persistent_keepalive_interval(&self) -> Duration {
        self.timers.persistent_keepalive_current
    }
}

/// Normalize a persistent-keepalive interval given as inclusive bounds in
/// seconds -- a bare `n` is `(n, n)` -- or `None` for an inverted range.
///
/// WireSock's compatibility policy, not a claim about amneziawg-go's edge
/// behaviour: both bounds saturate at 65535 seconds (18 hours, past any NAT
/// mapping, and what the interval is stored as), and a range whose original
/// bounds differ draws at least 1 second, so `0-30` never reads as off.
/// `(0, 0)` is off. The order is checked before saturating, so `80000-70000`
/// is refused rather than becoming a fixed 65535.
///
/// | input         | normalized       |
/// |---------------|------------------|
/// | `25`, `25-25` | `(25, 25)`       |
/// | `25-35`       | `(25, 35)`       |
/// | `0`, `0-0`    | `(0, 0)`, off    |
/// | `0-30`        | `(1, 30)`        |
/// | `70000-80000` | `(65535, 65535)` |
pub fn normalize_persistent_keepalive_range(low: u32, high: u32) -> Option<(u16, u16)> {
    if low > high {
        return None;
    }
    let cap = |v: u32| v.min(u32::from(u16::MAX)) as u16;
    let (lo, hi) = (cap(low), cap(high));
    if low == high {
        return Some((lo, lo));
    }
    Some((lo.max(1), hi))
}

impl Timers {
    /// Replace the persistent-keepalive interval. `None` (or zero) disables it,
    /// matching how [`Timers::new`] interprets the same argument.
    ///
    /// Turning it on owes a keepalive at once, as Linux and wireguard-go send
    /// one when an interval is set where there was none; changing an interval
    /// that was already on does not.
    pub(super) fn set_persistent_keepalive(&mut self, keepalive: Option<u16>) {
        let interval = keepalive.unwrap_or(0);
        self.set_persistent_keepalive_range((interval, interval));
    }

    /// Replace the persistent-keepalive bounds, already normalized; `(0, 0)`
    /// disables it. Owes a keepalive at once when turning it on, as
    /// [`Self::set_persistent_keepalive`]. A changed configuration takes
    /// effect for the armed deadline at once -- a fixed interval as itself, a
    /// range by a fresh draw -- and an identical one changes nothing, so a
    /// periodic reload neither redraws nor postpones the deadline.
    pub(super) fn set_persistent_keepalive_range(&mut self, range: (u16, u16)) {
        if range == self.persistent_keepalive {
            return;
        }
        let was_on = self.persistent_keepalive_on();
        self.persistent_keepalive = range;
        if !self.persistent_keepalive_on() {
            self.persistent_keepalive_due = false;
        } else if !was_on {
            self.persistent_keepalive_due = true;
        }
        self.rearm_persistent_keepalive();
    }
}
