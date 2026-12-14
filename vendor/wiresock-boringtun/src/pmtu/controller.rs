use super::hints::{
    HintCounters, HintFlow, HintGrade, HintOutcome, HintReport, HintState, MatchedHint, SentClass,
    SentDatagram,
};
use super::*;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};

const STARTUP_TIMEOUT_MS: u64 = 16_000;

#[derive(Clone, Copy, Debug)]
enum Evidence {
    Ack(VerifiedAck),
    Capability(CapabilityConfirmed),
    Echo(VerifiedEchoReply),
    Responder(VerifiedResponderReply),
}
impl Evidence {
    fn receipt(self) -> Receipt {
        match self {
            Self::Ack(a) => a.receipt,
            Self::Capability(c) => c.receipt,
            Self::Echo(e) => e.parts().0,
            Self::Responder(r) => r.parts().0,
        }
    }

    fn tier(self) -> Tier {
        match self {
            Self::Capability(_) | Self::Ack(_) => Tier::E,
            Self::Echo(_) => Tier::I,
            Self::Responder(_) => Tier::R,
        }
    }

    fn secondary(self) -> Option<(UdpPayloadBytes, SecondaryPurpose, TargetId)> {
        let (_, mapped, purpose, target) = match self {
            Self::Echo(reply) => reply.parts(),
            Self::Responder(reply) => reply.parts(),
            _ => return None,
        };
        Some((mapped, purpose, target))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Purpose {
    Capability,
    SecondaryReadiness,
    Base,
    Candidate,
    Confirmation,
    Reconfirm,
}
#[derive(Clone, Copy, Debug)]
struct Pending {
    request: ProbeRequest,
    requested_at: u64,
    timeout: u64,
    purpose: Purpose,
    serialized: bool,
    accepted_at: Option<u64>,
    network_deadline: Option<u64>,
    blocked: bool,
    early: Option<Evidence>,
}
#[derive(Clone, Copy, Debug)]
struct Candidate {
    size: UdpPayloadBytes,
    failures: u8,
}
/// Larger delivery evidence against which a smaller completed failure cycle is a size
/// contradiction. It keeps the evidence lease expiry of the ACK that observed it: a smaller
/// ACK never renews it, a same-path rekey leaves it unchanged, and path/profile changes or
/// disable discard it. An equal or larger fresh ACK, or any fresh ACK once it has expired,
/// replaces it. A cycle contradicts it only if its third accepted loss completes strictly
/// before that expiry, and counting consumes it: one observation supports at most one count,
/// so a second count needs larger evidence delivered after the first. Accepted failure history
/// is kept independently of this support, and retained historical sizes still limit recovery.
#[derive(Clone, Copy, Debug)]
struct Comparator {
    size: UdpPayloadBytes,
    expiry: u64,
}
#[derive(Clone, Copy, Debug)]
struct Lease {
    hint_pull_used: bool,
    success: u64,
    due: u64,
    expiry: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SearchBound {
    raw: UdpPayloadBytes,
    grid: UdpPayloadBytes,
    expiry: u64,
}

#[derive(Clone, Copy, Debug)]
struct Demand {
    deadline: Option<u64>,
    timeout: u64,
}
#[derive(Clone, Copy)]
enum Change {
    Path(u64),
    Profile(u64),
    Secondary(Reason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RetiredSecondaryEpoch {
    pub binding: Binding,
    pub target: TargetId,
    pub expires: MonotonicMillis,
}

fn secondary_tier(tier: Tier) -> bool {
    matches!(tier, Tier::I | Tier::R)
}

/// One peer direction. Adapters provide truthful metadata and fresh restart entropy.
/// No clocks, I/O, payload ownership or unbounded event history live here.
pub struct Controller {
    available_secondary: &'static [Tier],
    secondary_generation: u64,
    secondary: SecondaryOutcome,
    evidence_wrong_tier: u64,
    rr_upper: Option<UdpPayloadBytes>,
    // E-only owners never allocate correlation state.
    hints: Option<Box<HintState>>,
    search_bound: Option<SearchBound>,
    l_hint_cap: Option<UdpPayloadBytes>,
    hint_contradicted: u64,
    secondary_epoch_deadline: Option<u64>,
    retired_secondary_epoch: Option<RetiredSecondaryEpoch>,
    config: Config,
    epoch_nonce: [u8; 16],
    binding: Binding,
    last_session: u64,
    rng: ChaCha20Rng,
    now: Option<u64>,
    sequence: u64,
    handle: u64,
    pending: Option<Pending>,
    last_initiation: Option<u64>,
    state: State,
    tier: Tier,
    capability: CapabilityOutcome,
    reason: Reason,
    operational: Option<UdpPayloadBytes>,
    recovery_cap: UdpPayloadBytes,
    confirmed: Option<UdpPayloadBytes>,
    historical: Option<UdpPayloadBytes>,
    retained_bound: Option<UdpPayloadBytes>,
    hard_max: UdpPayloadBytes,
    peer_max: Option<UdpPayloadBytes>,
    local_bound: Option<UdpPayloadBytes>,
    receiver_nonce: [u8; 16],
    // Capability/maintenance retry count is independent of size-specific base history.
    failures: u8,
    base_failure: Option<Candidate>,
    failed_base: Option<UdpPayloadBytes>,
    network_timeouts: u64,
    srtt: Option<u64>,
    lease: Option<Lease>,
    candidate: Option<Candidate>,
    upper: Option<UdpPayloadBytes>,
    raise: Option<u64>,
    active: bool,
    demand: Option<Demand>,
    readiness: Option<u64>,
    idle: Option<u64>,
    failed_cycle: bool,
    retry: Option<u64>,
    outage: u8,
    comparator: Option<Comparator>,
    contradictions: u8,
    suspended: Option<u64>,
}
impl Config {
    fn secondary_ready(self) -> Option<UdpPayloadBytes> {
        let s4 = self.capability_request.get().checked_sub(160)?;
        self.secondary?.sizes(s4).map(|(_, ready)| ready)
    }

    fn validate_secondary(self, available: &[Tier]) -> Result<(), ConfigError> {
        let Some(secondary) = self.secondary else {
            return Ok(());
        };
        if self.policy == Policy::Required
            || self.tier != Tier::E
            || !available.contains(&secondary.tier)
            || !self
                .secondary_ready()
                .is_some_and(|size| size <= self.floor && size <= self.bootstrap)
        {
            return Err(ConfigError::UnsupportedAdapter);
        }
        if secondary.target == 0
            || match (secondary.tier, secondary.credential) {
                (Tier::I, None) => false,
                (Tier::R, Some(credential)) => credential == 0,
                _ => true,
            }
        {
            return Err(ConfigError::InvalidIdentity);
        }
        Ok(())
    }

    fn validate(self) -> Result<UdpPayloadBytes, ConfigError> {
        if self.peer == 0 {
            return Err(ConfigError::InvalidIdentity);
        }
        if matches!(self.tier, Tier::R | Tier::I) {
            return Err(ConfigError::UnsupportedAdapter);
        }
        if self.profile_id != 1 || self.outer_cap.0 > 1500 || self.tier == Tier::None {
            return Err(ConfigError::InvalidProfile);
        }
        let (base, floor) = match self.family {
            Family::Ipv4
                if (20..=60).contains(&self.actual_ip_headers)
                    && self.actual_ip_headers % 4 == 0 =>
            {
                (1200, 548)
            }
            Family::Ipv6 if self.actual_ip_headers >= 40 => {
                let base = IpPacketBytes(1280)
                    .udp_payload(self.actual_ip_headers)?
                    .get();
                (base, base)
            }
            _ => return Err(ConfigError::InvalidProfile),
        };
        // The profile bounds the configured sizes: a smaller same-path
        // recovery base may be carried in, but nothing raises the profile's
        // base, the floor never descends below the profile's, and the base
        // never falls below the floor.
        if self.initial.get() > base || self.floor.get() < floor || self.floor > self.initial {
            return Err(ConfigError::InvalidProfile);
        }
        // A CAP_REQ is one of the mandatory datagrams: it can never be larger
        // than their maximum, which the activation fit checks bound.
        if self.capability_request > self.mandatory_control {
            return Err(ConfigError::InvalidSize);
        }
        if self.policy != Policy::Disabled
            && !(self.inner_handling.feedback
                && self.inner_handling.ipv4_fragments
                && self.inner_handling.ipv6_unsupported)
        {
            return Err(ConfigError::InnerHandlingRequired);
        }
        Ok(self
            .configured_max
            .min(self.local_max)
            .min(self.serializer_max)
            .min(self.outer_cap.udp_payload(self.actual_ip_headers)?))
    }
}
#[cfg(test)]
pub(super) struct TestTiers(pub(super) &'static [Tier]);

#[cfg(test)]
pub(super) const TEST_ONLY_TIERS: TestTiers = TestTiers(&[Tier::I, Tier::R]);

impl Controller {
    pub fn new(config: Config, epoch_nonce: [u8; 16]) -> Result<Self, ConfigError> {
        Self::construct(config, epoch_nonce, &[])
    }

    #[cfg(test)]
    pub(super) fn new_for_tier_tests(
        config: Config,
        epoch_nonce: [u8; 16],
        allowed: TestTiers,
    ) -> Result<Self, ConfigError> {
        assert!(config
            .secondary
            .map_or(true, |secondary| allowed.0.contains(&secondary.tier)));
        Self::construct(config, epoch_nonce, allowed.0)
    }

    fn construct(
        config: Config,
        epoch_nonce: [u8; 16],
        available_secondary: &'static [Tier],
    ) -> Result<Self, ConfigError> {
        config.validate_secondary(available_secondary)?;
        if epoch_nonce == [0; 16] {
            return Err(ConfigError::InvalidIdentity);
        }
        let hard_max = config.validate()?;
        let provisional = config.initial.min(hard_max);
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(&epoch_nonce);
        seed[16..].copy_from_slice(b"PMTU jitter v001");
        let mut c = Self {
            available_secondary,
            secondary_generation: u64::from(config.secondary.is_some()),
            secondary: SecondaryOutcome::None,
            evidence_wrong_tier: 0,
            rr_upper: None,
            hints: None,
            search_bound: None,
            l_hint_cap: None,
            hint_contradicted: 0,
            secondary_epoch_deadline: None,
            retired_secondary_epoch: None,
            config,
            epoch_nonce,
            binding: Binding {
                peer: config.peer,
                path: 1,
                session: 0,
                profile: 1,
                evidence: 1,
            },
            last_session: 0,
            rng: ChaCha20Rng::from_seed(seed),
            now: None,
            sequence: 0,
            handle: 0,
            pending: None,
            last_initiation: None,
            state: State::Capability,
            tier: Tier::E,
            capability: CapabilityOutcome::Pending,
            reason: Reason::Config,
            operational: Some(provisional),
            recovery_cap: provisional,
            confirmed: None,
            historical: None,
            retained_bound: None,
            hard_max,
            peer_max: None,
            local_bound: None,
            receiver_nonce: [0; 16],
            failures: 0,
            base_failure: None,
            failed_base: None,
            network_timeouts: 0,
            srtt: None,
            lease: None,
            candidate: None,
            upper: None,
            raise: None,
            active: true,
            demand: Some(Demand {
                deadline: None,
                timeout: 16000,
            }),
            readiness: None,
            idle: None,
            failed_cycle: false,
            retry: None,
            outage: 0,
            comparator: None,
            contradictions: 0,
            suspended: None,
        };
        c.apply_policy();
        Ok(c)
    }
    fn apply_policy(&mut self) {
        if self.config.policy == Policy::Disabled {
            self.state = State::Disabled;
            self.tier = Tier::None;
            self.operational = None;
            self.active = false;
            self.demand = None;
            self.readiness = None;
            self.idle = None;
        } else if self.unsupportable() {
            self.state = State::Error;
            self.operational = None;
            self.reason = Reason::BootstrapProfileTooLarge;
        } else if !self.config.qualification.is_qualified() {
            self.select_fallback(Reason::TransportNotQualified);
        } else if self.config.tier == Tier::L {
            self.select_fallback(Reason::Config);
        }
    }
    fn unsupportable(&self) -> bool {
        self.recovery_cap < self.config.floor
            || self.config.mandatory_control > self.recovery_cap
            || self.config.mandatory_control > self.config.bootstrap
            || self.config.bootstrap > self.hard_max
    }
    /// All timestamps are supplied by the caller. Invalid updates and time regression consume nothing.
    pub fn on_event(&mut self, now: MonotonicMillis, event: Event) -> Actions {
        let mut a = Actions::default();
        if self.now.is_some_and(|last| now.0 < last) {
            a.error = Some(EventError::TimeRegression);
            return a;
        }
        if let Err(error) = self.validate_event(event) {
            a.error = Some(error);
            return a;
        }
        let before = self.status();
        self.now = Some(now.0);
        // A known invalidation wins over a timeout or evidence delivered at this timestamp.
        let invalidation = match event {
            Event::Disable => {
                self.cancel(Reason::Disabled, &mut a);
                self.config.policy = Policy::Disabled;
                self.clear_hint_observation();
                self.secondary = SecondaryOutcome::None;
                self.secondary_epoch_deadline = None;
                self.retired_secondary_epoch = None;
                self.confirmed = None;
                self.lease = None;
                self.comparator = None;
                self.demand = None;
                self.readiness = None;
                self.idle = None;
                self.active = false;
                self.reason = Reason::Disabled;
                self.apply_policy();
                true
            }
            Event::PathChanged {
                path,
                config,
                epoch_nonce,
            } => {
                self.change(config, epoch_nonce, Change::Path(path), &mut a);
                true
            }
            Event::ProfileChanged {
                profile,
                config,
                epoch_nonce,
            } => {
                self.change(config, epoch_nonce, Change::Profile(profile), &mut a);
                true
            }
            Event::SecondaryChanged {
                config,
                epoch_nonce,
            } => {
                let reason = self.secondary_update_reason(config);
                self.change(config, epoch_nonce, Change::Secondary(reason), &mut a);
                if self.config.policy == Policy::Disabled {
                    return a;
                }
                true
            }
            Event::SessionChanged {
                session,
                epoch_nonce,
            } => {
                self.session_changed(session, epoch_nonce, &mut a);
                true
            }
            Event::LocalBound { binding, maximum } if binding == self.binding => {
                self.local_bound(maximum, &mut a);
                true
            }
            _ => false,
        };
        self.expire(now.0, &mut a);
        if !invalidation && self.config.policy != Policy::Disabled {
            match event {
                Event::Serialized {
                    binding,
                    handle,
                    actual,
                } => {
                    if let Some(p) = self.pending.as_mut() {
                        if p.request.binding == binding
                            && p.request.handle == handle
                            && !p.serialized
                            && p.request.target == actual
                        {
                            p.serialized = true;
                        }
                    }
                }
                Event::Sent {
                    binding,
                    handle,
                    bytes,
                    accepted_at,
                } => self.sent(binding, handle, bytes, accepted_at.0, now.0, &mut a),
                Event::LocalFailure {
                    binding,
                    handle,
                    failure,
                } => {
                    if self.pending.is_some_and(|p| {
                        p.request.binding == binding
                            && p.request.handle == handle
                            && p.accepted_at.is_none()
                    }) {
                        match failure {
                            LocalFailure::WouldBlock => {
                                if let Some(p) = self.pending.as_mut() {
                                    p.blocked = true;
                                }
                            }
                            LocalFailure::Refused => {
                                self.cancel(Reason::ConfirmationDeferred, &mut a);
                                self.reason = Reason::ConfirmationDeferred;
                            }
                            LocalFailure::OutcomeUnknown => {
                                self.cancel(Reason::SendOutcomeUnknown, &mut a);
                                self.reason = Reason::SendOutcomeUnknown;
                            }
                        }
                    }
                }
                Event::Writable { binding, handle } => {
                    if let Some(p) = self.pending.as_mut() {
                        if p.request.binding == binding && p.request.handle == handle {
                            p.blocked = false;
                        }
                    }
                }
                Event::Capability(c) => self.evidence(Evidence::Capability(c), now.0, &mut a),
                Event::Ack(ack) => self.evidence(Evidence::Ack(ack), now.0, &mut a),
                Event::EchoReply(reply) => self.evidence(Evidence::Echo(reply), now.0, &mut a),
                Event::ResponderReply(reply) => {
                    self.evidence(Evidence::Responder(reply), now.0, &mut a)
                }
                Event::Hint(hint) => self.apply_hint(now.0, hint, &mut a),
                Event::RealTraffic { accepted } => {
                    if accepted {
                        self.readiness = None;
                        self.active = true;
                        if let Some(deadline) = now.0.checked_add(30000) {
                            self.idle = Some(deadline);
                        } else {
                            self.fail(EventError::TimeOverflow, &mut a);
                        }
                    }
                    if !self.failed_cycle
                        && self.demand.is_none()
                        && self.readiness.is_none()
                        && self.confirmed.is_none()
                        && !matches!(self.state, State::Error | State::LocalFallback)
                    {
                        self.demand = Some(Demand {
                            deadline: None,
                            timeout: 16000,
                        });
                        self.active = true;
                    }
                }
                Event::Activate { epoch_nonce } if self.demand.is_none() => {
                    self.restart(epoch_nonce, &mut a);
                }
                _ => {}
            }
        }
        self.start_demand(now.0, &mut a);
        self.schedule(now.0, &mut a);
        self.finish_event(before, a)
    }

    fn finish_event(&self, before: Status, mut a: Actions) -> Actions {
        debug_assert!(self.operational.map_or(true, |op| self.recovery_cap <= op));
        let after = self.status();
        if before.operational != after.operational {
            a.budget = Some(BudgetChange {
                operational: after.operational,
            });
        }
        if before != after {
            a.status = Some(after);
        }
        a
    }
    /// Admit a value-only report under the controller clock. Future adapter callers
    /// perform attachment and entry checks before supplying these facts.
    #[allow(dead_code)]
    pub(crate) fn ingest_hint(
        &mut self,
        now: MonotonicMillis,
        flow: HintFlow,
        report: HintReport<'_>,
    ) -> (Option<HintOutcome>, Actions) {
        let mut a = Actions::default();
        if self.now.is_some_and(|last| now.0 < last) {
            a.error = Some(EventError::TimeRegression);
            return (None, a);
        }
        let before = self.status();
        self.now = Some(now.0);
        self.expire(now.0, &mut a);
        self.start_demand(now.0, &mut a);
        if a.error.is_some() {
            return (None, self.finish_event(before, a));
        }
        let flow = self.hint_flow(flow);
        let hints = self.hints.get_or_insert_with(Box::default);
        let outcome = hints.ingest(now, flow, report);
        if let HintOutcome::Validated(hint) = outcome {
            self.apply_hint(now.0, hint, &mut a);
            self.schedule(now.0, &mut a);
        }
        (Some(outcome), self.finish_event(before, a))
    }

    pub(crate) fn clear_hint_observation(&mut self) {
        if let Some(hints) = self.hints.as_mut() {
            hints.clear_observation();
        }
    }

    fn hint_flow(&self, flow: HintFlow) -> HintFlow {
        HintFlow {
            active: flow.active && self.config.policy != Policy::Disabled,
            path: self.binding.path,
            family: self.config.family,
            ip_headers: self.config.actual_ip_headers,
            operational: self.operational,
            floor: self.config.floor,
            ..flow
        }
    }

    /// Only a reported full transport-data Sent contributes correlation bytes.
    #[allow(dead_code)]
    pub(crate) fn record_hint_sent(&mut self, sent: SentDatagram<'_>, flow: HintFlow) -> bool {
        let flow = self.hint_flow(flow);
        if !flow.active || !flow.hints_enabled {
            return false;
        }
        self.hints
            .get_or_insert_with(Box::default)
            .record_sent(sent, flow)
    }

    /// The classifier owns the counters, including successfully classified reports
    /// whose controller transition subsequently fails.
    pub fn hint_counters(&self) -> HintCounters {
        self.hints
            .as_deref()
            .map_or_else(HintCounters::default, HintState::counters)
    }

    fn apply_hint(&mut self, now: u64, hint: ValidatedHint, a: &mut Actions) {
        let raw = hint.value();
        if raw < self.config.floor || matches!(self.state, State::Error | State::Disabled) {
            return;
        }
        match (self.state, hint.grade()) {
            (State::LocalFallback, HintGrade::Matched(_)) => self.cap_local_fallback(raw),
            (State::LocalFallback, HintGrade::FlowOnly(_)) => {}
            (_, HintGrade::FlowOnly(_)) => self.pull_confirmation(now, raw, a),
            (_, HintGrade::Matched(entry)) => self.apply_matched_hint(now, raw, entry, a),
        }
    }

    fn pull_confirmation(&mut self, now: u64, raw: UdpPayloadBytes, a: &mut Actions) {
        let below_confirmed = self.confirmed.is_some_and(|size| raw < size);
        let confirmation_pending = self
            .pending
            .is_some_and(|p| matches!(p.purpose, Purpose::Confirmation | Purpose::Reconfirm));
        if below_confirmed && !confirmation_pending {
            if let Some(lease) = self
                .lease
                .as_mut()
                .filter(|l| now < l.due && now < l.expiry && !l.hint_pull_used)
            {
                lease.due = now;
                lease.hint_pull_used = true;
                self.defer_upward_candidate(now, a);
            }
        }
    }

    fn cap_local_fallback(&mut self, raw: UdpPayloadBytes) {
        let cap = Self::hint_grid(raw).max(self.config.floor);
        let cap = self.l_hint_cap.map_or(cap, |prior| prior.min(cap));
        self.l_hint_cap = Some(cap);
        if let Some(op) = self.operational.filter(|&op| op > cap) {
            let limited = op.min(cap);
            self.recovery_cap = self.recovery_cap.min(limited);
            self.operational = Some(limited);
            self.reason = Reason::OsHint;
            if limited < self.config.mandatory_control {
                self.select_fallback(Reason::OsHint);
            }
        }
    }

    fn hint_grid(raw: UdpPayloadBytes) -> UdpPayloadBytes {
        UdpPayloadBytes::new(raw.get() & !7).expect("validated at or above the family floor")
    }

    fn prospective_hint_bound(
        &self,
        now: u64,
        raw: UdpPayloadBytes,
    ) -> Result<SearchBound, EventError> {
        if let Some(bound) = self.search_bound.filter(|old| old.raw <= raw) {
            return Ok(bound);
        }
        let expiry = now.checked_add(600000).ok_or(EventError::TimeOverflow)?;
        Ok(SearchBound {
            raw,
            grid: Self::hint_grid(raw),
            expiry,
        })
    }

    fn apply_matched_hint(
        &mut self,
        now: u64,
        raw: UdpPayloadBytes,
        entry: MatchedHint,
        a: &mut Actions,
    ) {
        let Ok(bound) = self.prospective_hint_bound(now, raw) else {
            self.fail(EventError::TimeOverflow, a);
            return;
        };
        if let Some(confirmed) = self
            .confirmed
            .filter(|_| matches!(self.state, State::Search | State::Complete))
        {
            if raw < confirmed {
                self.search_bound = Some(bound);
                self.recover(Reason::OsHint, a);
                self.state = State::Base;
            } else {
                self.apply_search_hint(now, confirmed, bound, a);
            }
            return;
        }
        self.search_bound = Some(bound);
        if matches!(self.state, State::Base | State::Recovery)
            && self.can_try_floor()
            && self.pending.is_some_and(|p| {
                p.purpose == Purpose::Base
                    && p.accepted_at == Some(entry.sent_at.0)
                    && p.request.handle == entry.handle
                    && p.request.binding == entry.binding
                    && p.request.target == entry.size
                    && raw < entry.size
                    && entry.class == SentClass::Initiated
            })
        {
            self.cancel(Reason::OsHint, a);
            self.enter_floor(entry.size);
            self.reason = Reason::OsHint;
        }
    }

    fn apply_search_hint(
        &mut self,
        now: u64,
        confirmed: UdpPayloadBytes,
        bound: SearchBound,
        a: &mut Actions,
    ) {
        let retire = self.pending.is_some_and(|pending| {
            pending.purpose == Purpose::Candidate && pending.request.target > bound.grid
        });
        let complete = self.hint_completes_search(now, confirmed, bound.grid, retire);
        let raise = if complete {
            let mut rng = self.rng.clone();
            let Some(deadline) = Self::raise_deadline(now, &mut rng) else {
                self.fail(EventError::TimeOverflow, a);
                return;
            };
            Some((deadline, rng))
        } else {
            None
        };
        self.search_bound = Some(bound);
        if retire {
            self.cancel(Reason::OsHint, a);
        }
        if self
            .candidate
            .is_some_and(|candidate| candidate.size > bound.grid)
        {
            self.candidate = None;
        }
        if let Some((deadline, rng)) = raise {
            self.rng = rng;
            self.complete_search(deadline);
        }
    }

    fn hint_completes_search(
        &self,
        now: u64,
        confirmed: UdpPayloadBytes,
        grid: UdpPayloadBytes,
        retire_pending: bool,
    ) -> bool {
        grid.get().saturating_sub(confirmed.get()) < 8
            && self.raise.is_none()
            && !self.suspended.is_some_and(|until| now < until)
            && self.lease.is_some_and(|l| now < l.due && now < l.expiry)
            && (retire_pending || self.pending.is_none())
            && !self
                .candidate
                .is_some_and(|c| c.failures == 3 && c.size <= grid)
    }

    fn can_try_floor(&self) -> bool {
        self.config.family == Family::Ipv4
            && self.recovery_cap > self.config.floor
            && self.config.floor >= self.config.mandatory_control
    }

    fn enter_floor(&mut self, failed: UdpPayloadBytes) {
        // The failure is history only until matching lower evidence arrives.
        self.failed_base = Some(self.failed_base.map_or(failed, |old| old.min(failed)));
        self.base_failure = None;
        self.recovery_cap = self.config.floor;
        self.operational = Some(self.config.floor);
        self.failures = 0;
        self.state = State::Recovery;
    }

    fn raise_deadline(now: u64, rng: &mut ChaCha20Rng) -> Option<u64> {
        now.checked_add(600000 + Self::draw_uniform(rng, 60000))
    }

    fn complete_search(&mut self, deadline: u64) {
        self.state = State::Complete;
        self.contradictions = 0;
        self.raise = Some(deadline);
    }

    /// A validated local bound is a configuration observation, never delivery evidence or a
    /// failed attempt. It tightens caps and cancels unfit work immediately, but does not
    /// confirm, raise a cap, charge a loss, move the outage retry or rewrite a terminal cause;
    /// only a bound that makes the profile itself unusable becomes a new fatal outcome.
    fn local_bound(&mut self, maximum: UdpPayloadBytes, a: &mut Actions) {
        let old_max = self.hard_max;
        self.local_bound = Some(maximum);
        self.config.local_max = self.config.local_max.min(maximum);
        self.recompute_max();
        if self
            .pending
            .is_some_and(|p| p.request.target > self.hard_max)
        {
            self.cancel(Reason::LocalBound, a);
        }
        if secondary_tier(self.tier)
            && self
                .config
                .secondary_ready()
                .is_some_and(|ready| self.hard_max < ready)
        {
            self.secondary = SecondaryOutcome::Unreachable;
            self.select_fallback(Reason::SecondaryUnsupportedProfile);
            return;
        }
        match self.state {
            State::Disabled => return,
            State::Error | State::LocalFallback | State::Readiness => {
                self.operational = self.operational.map(|v| v.min(self.hard_max));
            }
            _ if self.hard_max < old_max => {
                let handoff = self.readiness.is_some();
                let failures = self.failures;
                self.recover(Reason::LocalBound, a);
                if handoff && self.idle.is_none() {
                    self.active = false;
                }
                if self.tier == Tier::E && self.capability != CapabilityOutcome::Confirmed {
                    // The next work is still CAP_REQ with its accepted-attempt history.
                    self.state = State::Capability;
                    self.failures = failures;
                }
            }
            _ => {}
        }
        if self.unsupportable() {
            if self.state == State::Readiness {
                // A readiness datagram can still fit even though the eventual
                // Base cannot. Retire its identity before making discovery unavailable.
                self.cancel(Reason::LocalBound, a);
                self.secondary = SecondaryOutcome::Unreachable;
                self.demand = None;
                self.active = false;
                self.failed_cycle = true;
            }
            self.state = State::Error;
            self.tier = Tier::None;
            self.operational = None;
            self.reason = Reason::BootstrapProfileTooLarge;
        }
    }
    fn validate_event(&self, event: Event) -> Result<(), EventError> {
        let restart = match event {
            Event::PathChanged {
                path,
                config,
                epoch_nonce,
            } => {
                config.validate().map_err(EventError::InvalidConfig)?;
                config
                    .validate_secondary(self.available_secondary)
                    .map_err(EventError::InvalidConfig)?;
                if path <= self.binding.path || config.peer != self.config.peer {
                    return Err(EventError::InvalidBinding);
                }
                Some(epoch_nonce)
            }
            Event::ProfileChanged {
                profile,
                config,
                epoch_nonce,
            } => {
                config.validate().map_err(EventError::InvalidConfig)?;
                config
                    .validate_secondary(self.available_secondary)
                    .map_err(EventError::InvalidConfig)?;
                if profile <= self.binding.profile
                    || config.family != self.config.family
                    || config.actual_ip_headers != self.config.actual_ip_headers
                    || config.peer != self.config.peer
                {
                    return Err(EventError::InvalidBinding);
                }
                Some(epoch_nonce)
            }
            Event::SecondaryChanged {
                config,
                epoch_nonce,
            } => {
                config
                    .validate_secondary(self.available_secondary)
                    .map_err(EventError::InvalidConfig)?;
                if (Config {
                    secondary: self.config.secondary,
                    ..config
                }) != self.config
                    || (config.secondary.is_none() && self.config.secondary.is_none())
                {
                    return Err(EventError::InvalidConfig(ConfigError::InvalidProfile));
                }
                if let (Some(old), Some(new)) = (self.config.secondary, config.secondary) {
                    if old.tier == Tier::R
                        && new.tier == Tier::R
                        && old.target != new.target
                        && old.credential == new.credential
                    {
                        return Err(EventError::InvalidConfig(ConfigError::InvalidIdentity));
                    }
                }
                if self.secondary_generation == u64::MAX || self.binding.evidence == u64::MAX {
                    return Err(EventError::Exhausted);
                }
                Some(epoch_nonce)
            }
            Event::SessionChanged {
                session,
                epoch_nonce,
            } => {
                if session.is_some_and(|n| n == 0 || n <= self.last_session) {
                    return Err(EventError::InvalidBinding);
                }
                if self.last_session != 0 {
                    Some(epoch_nonce)
                } else {
                    None
                }
            }
            Event::Activate { epoch_nonce } if self.demand.is_none() => Some(epoch_nonce),
            _ => None,
        };
        if restart.is_some_and(|n| n == [0; 16] || n == self.epoch_nonce) {
            return Err(EventError::InvalidBinding);
        }
        Ok(())
    }
    fn recompute_max(&mut self) {
        self.hard_max = self.config.validate().expect("validated configuration");
        if let Some(peer) = self.peer_max {
            self.hard_max = self.hard_max.min(peer);
        }
        self.recovery_cap = self.recovery_cap.min(self.hard_max);
    }
    fn change(&mut self, config: Config, nonce: [u8; 16], change: Change, a: &mut Actions) {
        let reason = match change {
            Change::Path(_) => Reason::PathChanged,
            Change::Profile(_) => Reason::ProfileChanged,
            Change::Secondary(reason) => reason,
        };
        self.cancel(reason, a);
        self.retained_bound = self.operational;
        self.confirmed = None;
        if !self.bump_epoch(nonce, a) {
            return;
        }
        self.clear_secondary_search();
        if let Change::Secondary(_) = change {
            self.secondary_generation += 1; // Reserved by validate_event before admission.
        }
        // A path change invalidates delivery evidence but keeps the previous
        // epoch claimable while a secondary remains configured.
        if config.secondary.is_none() {
            self.retired_secondary_epoch = None;
        }
        self.config = config;
        self.secondary = SecondaryOutcome::None;
        self.peer_max = None;
        self.local_bound = None;
        self.hard_max = config.validate().unwrap();
        if let Change::Path(path) = change {
            self.binding.path = path;
            if let Some(hints) = self.hints.as_mut() {
                hints.path_changed(path);
            }
            self.search_bound = None;
            self.l_hint_cap = None;
            self.rr_upper = None;
            self.recovery_cap = config.initial.min(self.hard_max);
            self.historical = None;
            self.retained_bound = None;
            self.lease = None;
            self.candidate = None;
            self.base_failure = None;
            self.failed_base = None;
            self.upper = None;
            self.raise = None;
            self.srtt = None;
            self.suspended = None;
        } else {
            self.recovery_cap = self.recovery_cap.min(config.initial).min(self.hard_max);
            if let Some(size) = self.historical {
                self.recovery_cap = self.recovery_cap.min(size);
            }
        }
        // Old path/profile evidence and an untriggered count cannot combine with later
        // failures; a same-path profile change keeps an already activated cooldown.
        self.comparator = None;
        self.contradictions = 0;
        if let Change::Profile(profile) = change {
            self.binding.profile = profile;
        }
        self.demand = Some(self.demand.unwrap_or(Demand {
            deadline: None,
            timeout: 16000,
        }));
        self.readiness = None;
        if self.failed_cycle && self.base_failure.is_some_and(|c| c.failures == 3) {
            self.base_failure = None;
        }
        self.failed_cycle = false;
        self.operational = Some(self.recovery_cap);
        self.capability = CapabilityOutcome::Pending;
        self.receiver_nonce = [0; 16];
        self.state = State::Capability;
        self.tier = Tier::E;
        self.failures = 0;
        self.reason = reason;
        self.active = true;
        self.apply_policy();
    }
    fn secondary_update_reason(&self, config: Config) -> Reason {
        match (self.config.secondary, config.secondary) {
            (_, None) => Reason::Config,
            (Some(old), Some(new))
                if new.tier == Tier::R
                    && (SecondaryConfig {
                        credential: old.credential,
                        ..new
                    }) == old =>
            {
                Reason::CredentialChanged
            }
            (_, Some(_)) => Reason::TargetChanged,
        }
    }

    fn secondary_target(&self) -> Option<TargetId> {
        self.config.secondary.map(|c| TargetId {
            id: c.target,
            generation: self.secondary_generation,
        })
    }

    #[allow(dead_code)] // The secondary adapters will own the wire discriminators.
    pub(super) fn retained_secondary_epoch(&self) -> Option<RetiredSecondaryEpoch> {
        self.retired_secondary_epoch
            .filter(|epoch| self.now.is_some_and(|now| now < epoch.expires.0))
    }

    fn clear_secondary_search(&mut self) {
        if secondary_tier(self.tier) {
            // Request/response losses and their comparator cannot become forward evidence.
            self.candidate = None;
            self.base_failure = None;
            self.failed_base = None;
            self.comparator = None;
            self.contradictions = 0;
        }
    }

    fn session_changed(&mut self, session: Option<u64>, nonce: [u8; 16], a: &mut Actions) {
        self.cancel(Reason::SessionChanged, a);
        self.clear_secondary_search();
        // An unused handoff ended its original demand. Rekey starts one fresh bounded
        // demand; subsequent rekeys during that demand retain its absolute deadline.
        if self.failed_cycle || self.readiness.is_some() || secondary_tier(self.tier) {
            if self.failed_cycle && self.base_failure.is_some_and(|c| c.failures == 3) {
                self.base_failure = None;
            }
            self.demand = Some(self.demand.unwrap_or(Demand {
                deadline: None,
                timeout: 16000,
            }));
            self.failed_cycle = false;
            self.active = true;
            self.state = State::Capability;
            self.operational = Some(self.recovery_cap);
        }
        self.readiness = None;
        if self.last_session != 0 {
            self.recover(Reason::SessionChanged, a);
            if !self.bump_epoch(nonce, a) {
                return;
            }
        }
        self.secondary = SecondaryOutcome::None;
        self.binding.session = session.unwrap_or(0);
        self.last_session = self.last_session.max(self.binding.session);
        self.confirmed = None;
        self.capability = CapabilityOutcome::Pending;
        self.receiver_nonce = [0; 16];
        self.failures = 0;
        if self.state != State::Error
            && self.state != State::Disabled
            && self.state != State::LocalFallback
        {
            self.state = State::Capability;
            self.tier = Tier::E;
        }
        self.apply_policy();
    }
    fn bump_epoch(&mut self, nonce: [u8; 16], a: &mut Actions) -> bool {
        if let Some(g) = self.binding.evidence.checked_add(1) {
            self.retired_secondary_epoch = self
                .secondary_epoch_deadline
                .take()
                .zip(self.secondary_target())
                .and_then(|(deadline, target)| {
                    let now = self.now?;
                    // If the fixed cap exceeds monotonic time's range, the actual
                    // network deadline is the representable earlier endpoint.
                    let expires = deadline.min(now.saturating_add(STARTUP_TIMEOUT_MS));
                    (now < expires).then_some(RetiredSecondaryEpoch {
                        binding: self.binding,
                        target,
                        expires: MonotonicMillis(expires),
                    })
                });
            self.binding.evidence = g;
            self.epoch_nonce = nonce;
            true
        } else {
            self.fail(EventError::Exhausted, a);
            false
        }
    }
    fn timeout(&self) -> Option<u64> {
        self.srtt.map_or(Some(STARTUP_TIMEOUT_MS), |r| {
            r.checked_mul(3).map(|v| v.max(STARTUP_TIMEOUT_MS))
        })
    }
    fn pace(&self) -> u64 {
        self.srtt.unwrap_or(0).max(1000)
    }
    fn cancel(&mut self, reason: Reason, a: &mut Actions) {
        if let Some(p) = self.pending.take() {
            a.cancellation = Some(Cancellation {
                handle: p.request.handle,
                reason,
            });
        }
    }
    fn fail(&mut self, error: EventError, a: &mut Actions) {
        self.cancel(Reason::NoReturnEvidence, a);
        self.operational = None;
        self.confirmed = None;
        self.lease = None;
        self.demand = None;
        self.readiness = None;
        self.idle = None;
        self.state = State::Error;
        self.active = false;
        self.failed_cycle = true;
        a.error = Some(error);
    }
    /// Selects the finite L or unavailable outcome for `reason` without failure accounting.
    /// Policy-only selection (configured L, unqualified transport) is not a failed discovery
    /// cycle: it neither starts nor advances nor postpones the outage retry.
    fn select_fallback(&mut self, reason: Reason) {
        self.reason = reason;
        self.confirmed = None;
        self.lease = None;
        let bound = self.config.fallback.or(self.local_bound);
        let available = bound.map(|bound| {
            let available = self.recovery_cap.min(bound).min(self.hard_max);
            self.l_hint_cap.map_or(available, |cap| available.min(cap))
        });
        if self.config.policy == Policy::Preferred
            && available.is_some_and(|bound| {
                bound >= self.config.floor && bound >= self.config.mandatory_control
            })
        {
            self.recovery_cap = available.unwrap();
            self.operational = Some(self.recovery_cap);
            self.state = State::LocalFallback;
            self.tier = Tier::L;
        } else {
            self.operational = None;
            self.state = State::Error;
            self.tier = Tier::None;
        }
        self.active = false;
        self.demand = None;
        self.readiness = None;
        self.failed_cycle = true;
    }
    fn terminal_discovery(&mut self, reason: Reason, a: &mut Actions) {
        let Some(secondary) = self.config.secondary.filter(|_| {
            self.tier == Tier::E
                && self.config.policy == Policy::Preferred
                && matches!(
                    reason,
                    Reason::CapabilityUnconfirmed
                        | Reason::UnsupportedVersion
                        | Reason::ActivationExpired
                )
        }) else {
            if secondary_tier(self.tier) {
                self.secondary = SecondaryOutcome::Unreachable;
            }
            self.fallback(reason);
            return;
        };
        if self
            .config
            .secondary_ready()
            .is_some_and(|ready| self.hard_max < ready)
        {
            self.secondary = SecondaryOutcome::Unreachable;
            self.select_fallback(Reason::SecondaryUnsupportedProfile);
            return;
        }
        self.reason = reason;
        if !self.bump_epoch(self.epoch_nonce, a) {
            return;
        }
        self.cancel(reason, a);
        self.confirmed = None;
        self.lease = None;
        self.readiness = None;
        self.candidate = None;
        self.comparator = None;
        self.base_failure = None;
        self.failed_base = None;
        self.raise = None;
        self.peer_max = None;
        self.recompute_max();
        self.operational = self.operational.map(|op| op.min(self.hard_max));
        self.tier = secondary.tier;
        self.state = State::Readiness;
        self.secondary = SecondaryOutcome::Pending;
        self.failed_cycle = false;
        self.active = true;
        self.failures = 0;
        self.demand = Some(Demand {
            deadline: None,
            timeout: 16000,
        });
    }

    /// A terminal unsuccessful discovery cycle: its outcome, then exactly one outage step.
    fn fallback(&mut self, reason: Reason) {
        self.select_fallback(reason);
        if let Some(now) = self.now {
            let delays = [16000, 32000, 64000, 128000, 256000, 600000];
            self.retry = now.checked_add(delays[usize::from(self.outage)]);
            if self.retry.is_none() {
                self.operational = None;
                self.state = State::Error;
                self.tier = Tier::None;
            }
            self.outage = (self.outage + 1).min(5);
        }
    }
    fn restart(&mut self, nonce: [u8; 16], a: &mut Actions) {
        if self.failed_cycle && self.base_failure.is_some_and(|c| c.failures == 3) {
            // An explicitly authorized retry starts a new failed-floor attempt cycle.
            self.base_failure = None;
        }
        self.recover(Reason::Config, a);
        if !self.bump_epoch(nonce, a) {
            return;
        }
        self.clear_secondary_search();
        self.capability = CapabilityOutcome::Pending;
        self.receiver_nonce = [0; 16];
        self.secondary = SecondaryOutcome::None;
        self.state = State::Capability;
        self.tier = Tier::E;
        self.failed_cycle = false;
        self.active = true;
        self.demand = Some(Demand {
            deadline: None,
            timeout: 16000,
        });
        self.apply_policy();
    }
    fn start_demand(&mut self, now: u64, a: &mut Actions) {
        if self.binding.session == 0
            || matches!(
                self.state,
                State::Error | State::Disabled | State::LocalFallback
            )
        {
            return;
        }
        if self.demand.is_some_and(|d| d.deadline.is_none()) {
            let Some(timeout) = self.timeout() else {
                self.fail(EventError::TimeOverflow, a);
                return;
            };
            // Captured once, at the first instant a usable session and the outage backoff both
            // permit a send. Waiting out the backoff is not local scheduling delay; any later
            // deferral, including a late poll, still consumes this fixed budget.
            let anchor = self.retry.map_or(now, |retry| retry.max(now));
            let Some(deadline) = timeout.checked_mul(9).and_then(|v| anchor.checked_add(v)) else {
                self.fail(EventError::TimeOverflow, a);
                return;
            };
            self.demand = Some(Demand {
                deadline: Some(deadline),
                timeout,
            });
        }
    }
    fn recover(&mut self, reason: Reason, a: &mut Actions) {
        self.cancel(reason, a);
        if let Some(old) = self.operational {
            self.retained_bound = Some(
                self.retained_bound
                    .map_or(old, |retained| retained.min(old)),
            );
            self.recovery_cap = self.recovery_cap.min(old);
        }
        self.recovery_cap = self
            .recovery_cap
            .min(self.config.initial)
            .min(self.hard_max);
        if let Some(old) = self.historical {
            self.recovery_cap = self.recovery_cap.min(old);
        }
        self.confirmed = None;
        self.readiness = None;
        self.operational = Some(self.recovery_cap);
        self.state = State::Recovery;
        self.reason = reason;
        self.failures = 0;
    }
    fn defer_upward_candidate(&mut self, now: u64, a: &mut Actions) {
        let (Some(lease), Some(p)) = (self.lease, self.pending) else {
            return;
        };
        if now >= lease.due
            && p.purpose == Purpose::Candidate
            && (p.accepted_at.is_none() || p.network_deadline.is_some_and(|d| d > lease.expiry))
        {
            self.cancel(Reason::ConfirmationDeferred, a);
        }
    }
    fn expire(&mut self, now: u64, a: &mut Actions) {
        if self.search_bound.is_some_and(|bound| now >= bound.expiry) {
            self.search_bound = None;
        }
        if self.state == State::Disabled || self.state == State::Error {
            return;
        }
        let lease_expired = self.lease.is_some_and(|lease| now >= lease.expiry);
        if lease_expired {
            let handoff = self.readiness.is_some();
            let pressure = self.pending.map_or(true, |p| p.accepted_at.is_none());
            self.recover(
                if pressure {
                    Reason::ConfirmationDeferred
                } else {
                    Reason::EvidenceExpired
                },
                a,
            );
            self.lease = None;
            if handoff
                && self.demand.is_none()
                && self.idle.map_or(true, |deadline| now >= deadline)
            {
                self.active = false;
                self.idle = None;
            }
        }
        if self
            .demand
            .and_then(|d| d.deadline)
            .is_some_and(|d| now >= d)
        {
            self.cancel(Reason::ActivationExpired, a);
            self.terminal_discovery(Reason::ActivationExpired, a);
            return;
        }
        if self.readiness.is_some_and(|d| now >= d) {
            self.readiness = None;
            // The handoff is only a grace period (R3 section 6): when it ends,
            // the ordinary idle rule applies. Accepted real activity whose idle
            // deadline is still ahead keeps the peer active with its evidence;
            // without it, or at or past that deadline, the peer recovers.
            if self.active && self.idle.is_some_and(|d| now < d) {
                self.reason = Reason::ReadinessHandoffExpired;
            } else {
                self.recover(Reason::ReadinessHandoffExpired, a);
                self.active = false;
                self.lease = None;
                return;
            }
        }
        if self.demand.is_none() && self.readiness.is_none() && self.idle.is_some_and(|d| now >= d)
        {
            // Idle only expires application activity of a finite local fallback; its state,
            // cause, cap and accounting are not an E recovery.
            if !lease_expired && self.state != State::LocalFallback {
                self.recover(Reason::Idle, a);
            }
            self.active = false;
            self.idle = None;
            self.lease = None;
            return;
        }
        self.defer_upward_candidate(now, a);
        if let Some(p) = self.pending {
            if now >= p.network_deadline.unwrap_or(p.request.local_deadline.0) {
                self.cancel(
                    if p.accepted_at.is_some() {
                        Reason::NoReturnEvidence
                    } else {
                        Reason::ConfirmationDeferred
                    },
                    a,
                );
                if let (Some(_), Some(completed)) = (p.accepted_at, p.network_deadline) {
                    self.network_loss(p.purpose, p.request.target, completed, a);
                } else {
                    self.reason = Reason::ConfirmationDeferred;
                }
            }
        }
        if self.suspended.is_some_and(|d| now >= d) {
            self.suspended = None;
        }
        if self.raise.is_some_and(|d| now >= d) {
            self.raise = None;
            self.upper = None;
            self.rr_upper = None;
            self.failed_base = None;
            self.candidate = None;
            if self.confirmed.is_some() {
                self.state = State::Search;
            }
        }
    }
    fn network_loss(
        &mut self,
        purpose: Purpose,
        size: UdpPayloadBytes,
        completed: u64,
        a: &mut Actions,
    ) {
        let Some(count) = self.network_timeouts.checked_add(1) else {
            self.fail(EventError::Exhausted, a);
            return;
        };
        self.network_timeouts = count;
        if purpose == Purpose::Candidate {
            if let Some(c) = self.candidate.as_mut() {
                c.failures = (c.failures + 1).min(3);
                if c.failures == 3 && self.take_contradiction(size, completed) {
                    self.note_contradiction(a);
                }
            }
            return;
        }
        let failures = if purpose == Purpose::Base {
            let previous = self.base_failure.filter(|c| c.size == size);
            let failures = previous.map_or(1, |c| (c.failures + 1).min(3));
            self.base_failure = Some(Candidate { size, failures });
            failures
        } else {
            self.failures = (self.failures + 1).min(3);
            self.failures
        };
        if failures < 3 {
            return;
        }
        if !matches!(purpose, Purpose::Capability | Purpose::SecondaryReadiness)
            && self.take_contradiction(size, completed)
            && !self.note_contradiction(a)
        {
            return;
        }
        match purpose {
            Purpose::Capability => {
                self.capability = CapabilityOutcome::Unconfirmed;
                self.terminal_discovery(Reason::CapabilityUnconfirmed, a);
            }
            Purpose::SecondaryReadiness => {
                self.terminal_discovery(Reason::SecondaryUnreachable, a);
            }
            Purpose::Base => {
                if self.can_try_floor() {
                    self.enter_floor(size);
                } else {
                    self.terminal_discovery(
                        if self.reason == Reason::ContradictorySizes {
                            Reason::ContradictorySizes
                        } else {
                            Reason::NoReturnEvidence
                        },
                        a,
                    );
                    self.operational = None;
                    self.state = State::Error;
                    self.tier = Tier::None;
                }
            }
            Purpose::Confirmation | Purpose::Reconfirm => {
                self.recover(Reason::NoReturnEvidence, a);
                self.lease = None;
            }
            Purpose::Candidate => {}
        }
    }
    /// Whether a smaller cycle whose third accepted loss completed at `completed` contradicts
    /// still-valid larger delivery evidence; counting consumes that evidence (see `Comparator`).
    fn take_contradiction(&mut self, size: UdpPayloadBytes, completed: u64) -> bool {
        let supported = self
            .comparator
            .is_some_and(|c| size < c.size && completed < c.expiry);
        if supported {
            self.comparator = None;
        }
        supported
    }
    /// Counts one completed contradictory cycle; the second in a search suspends upward search.
    fn note_contradiction(&mut self, a: &mut Actions) -> bool {
        self.contradictions = (self.contradictions + 1).min(2);
        if self.contradictions == 2 {
            let Some(until) = self.now.unwrap().checked_add(600000) else {
                self.fail(EventError::TimeOverflow, a);
                return false;
            };
            self.suspended = Some(until);
            self.recover(Reason::ContradictorySizes, a);
        }
        true
    }
    fn sent(
        &mut self,
        binding: Binding,
        handle: SendHandle,
        bytes: u32,
        accepted: u64,
        now: u64,
        a: &mut Actions,
    ) {
        let Some(mut p) = self.pending else { return };
        if p.request.binding != binding
            || p.request.handle != handle
            || !p.serialized
            || p.accepted_at.is_some()
        {
            return;
        }
        if bytes != p.request.target.get() {
            self.cancel(Reason::SendOutcomeUnknown, a);
            self.reason = Reason::SendOutcomeUnknown;
            return;
        }
        if accepted < p.requested_at || accepted > now {
            a.error = Some(EventError::InvalidCompletion);
            return;
        }
        let Some(deadline) = accepted.checked_add(p.timeout) else {
            self.fail(EventError::TimeOverflow, a);
            return;
        };
        if now >= deadline {
            return;
        }
        p.accepted_at = Some(accepted);
        p.network_deadline = Some(deadline);
        p.blocked = false;
        if secondary_tier(self.tier) {
            self.last_initiation = Some(accepted);
            self.secondary_epoch_deadline = Some(
                self.secondary_epoch_deadline
                    .map_or(deadline, |latest| latest.max(deadline)),
            );
        }
        let early = p.early.take();
        self.pending = Some(p);
        if let Some(early) = early {
            self.evidence(early, now, a);
        }
    }
    fn evidence(&mut self, e: Evidence, now: u64, a: &mut Actions) {
        if !matches!(self.tier, Tier::E | Tier::I | Tier::R) {
            return;
        }
        if self.tier != e.tier() {
            self.evidence_wrong_tier = self.evidence_wrong_tier.saturating_add(1);
            return;
        }
        let Some(mut p) = self.pending else { return };
        let r = e.receipt();
        if r.id != p.request.id
            || r.binding != p.request.binding
            || r.handle != p.request.handle
            || r.arrived_at.0 > now
            || r.arrived_at.0 < p.requested_at
        {
            return;
        }
        match e {
            Evidence::Ack(ack)
                if p.request.kind != RequestKind::Probe
                    || ack.observed != p.request.target
                    || ack.receiver_nonce != self.receiver_nonce =>
            {
                return
            }
            Evidence::Capability(c)
                if p.request.kind != RequestKind::Capability
                    || c.receiver_nonce == [0; 16]
                    || c.selected_version > 1 =>
            {
                return
            }
            _ => {}
        }
        if let Some((mapped, purpose, target)) = e.secondary() {
            let expected = if p.purpose == Purpose::SecondaryReadiness {
                SecondaryPurpose::Readiness
            } else {
                SecondaryPurpose::Probe
            };
            if purpose != expected
                || Some(target) != self.secondary_target()
                || mapped != p.request.target
            {
                return;
            }
        }
        let Some(accepted) = p.accepted_at else {
            if p.serialized && p.early.is_none() {
                p.early = Some(e);
                self.pending = Some(p);
            }
            return;
        };
        if r.arrived_at.0 < accepted || r.arrived_at.0 >= p.network_deadline.unwrap() {
            return;
        }
        self.pending = None;
        let sample = (r.arrived_at.0 - accepted).max(1);
        let srtt = self.srtt.map_or(Some(sample), |old| {
            old.checked_mul(7)
                .and_then(|v| v.checked_add(sample))
                .map(|v| (v / 8).max(1))
        });
        let Some(srtt) = srtt else {
            self.fail(EventError::TimeOverflow, a);
            return;
        };
        self.srtt = Some(srtt);
        self.failures = 0;
        match e {
            Evidence::Capability(c) => {
                if c.selected_version == 0 {
                    self.capability = CapabilityOutcome::UnsupportedVersion;
                    self.terminal_discovery(Reason::UnsupportedVersion, a);
                    return;
                }
                self.receiver_nonce = c.receiver_nonce;
                self.peer_max = Some(c.receive_max);
                self.recompute_max();
                self.operational = self.operational.map(|v| v.min(self.hard_max));
                self.capability = CapabilityOutcome::Confirmed;
                self.state = State::Base;
                self.apply_policy();
            }
            _ if p.purpose == Purpose::SecondaryReadiness => {
                self.secondary = SecondaryOutcome::Ready;
                self.state = State::Base;
            }
            receipt => {
                let mapped = match receipt {
                    Evidence::Ack(ack) => ack.observed,
                    secondary => secondary.secondary().expect("secondary probe receipt").0,
                };
                if self.base_failure.is_some_and(|c| c.size <= mapped) {
                    self.base_failure = None;
                }
                if let Some(failed) = self.failed_base.take() {
                    if mapped < failed {
                        let ceiling = UdpPayloadBytes::new(failed.get() - 1)
                            .expect("a larger failed size has a nonzero predecessor");
                        self.record_delivery_ceiling(ceiling);
                    }
                }
                if self.search_bound.is_some_and(|bound| mapped > bound.raw) {
                    self.search_bound = None;
                    self.hint_contradicted = self.hint_contradicted.saturating_add(1);
                }
                self.confirmed = Some(mapped);
                self.historical = self.confirmed;
                self.retained_bound = None;
                self.operational = self.confirmed;
                self.recovery_cap = mapped;
                self.reason = Reason::None;
                self.state = if self.raise.is_some() {
                    State::Complete
                } else {
                    State::Search
                };
                if !self.renew_lease(r.arrived_at.0, a) {
                    return;
                }
                let expiry = self.lease.expect("renewed lease").expiry;
                if !self
                    .comparator
                    .is_some_and(|c| now < c.expiry && mapped < c.size)
                {
                    self.comparator = Some(Comparator {
                        size: mapped,
                        expiry,
                    });
                }
                if p.purpose == Purpose::Base {
                    if let Some(demand) = self.demand.take() {
                        let Some(deadline) = now.checked_add(demand.timeout) else {
                            self.fail(EventError::TimeOverflow, a);
                            return;
                        };
                        self.readiness = Some(deadline);
                        self.outage = 0;
                        self.retry = None;
                        self.failed_cycle = false;
                    }
                }
                if p.purpose == Purpose::Candidate {
                    self.candidate = None;
                }
                // A fresh exact lower ACK requested after the third loss also reconfirms that
                // completed candidate when maintenance was due first; partial histories stay.
                if matches!(p.purpose, Purpose::Reconfirm | Purpose::Confirmation) {
                    if let Some(c) = self.candidate.filter(|c| c.failures == 3) {
                        // Inclusive search ceiling: the failed size itself is excluded.
                        if let Ok(ceiling) = UdpPayloadBytes::new(c.size.get().saturating_sub(1)) {
                            self.record_delivery_ceiling(ceiling);
                            if secondary_tier(self.tier) {
                                self.reason = Reason::RequestResponseFailure;
                            }
                        }
                        self.candidate = None;
                    }
                }
                if self
                    .search_bound
                    .is_some_and(|b| self.hint_completes_search(now, mapped, b.grid, false))
                {
                    self.finish_search(now, a);
                }
            }
        }
    }

    fn record_delivery_ceiling(&mut self, ceiling: UdpPayloadBytes) {
        let bound = if secondary_tier(self.tier) {
            &mut self.rr_upper
        } else {
            &mut self.upper
        };
        *bound = Some(bound.map_or(ceiling, |old| old.min(ceiling)));
    }

    // Rejection sampling avoids modulo bias; only injected entropy seeds this PRNG.
    fn uniform(&mut self, maximum: u64) -> u64 {
        Self::draw_uniform(&mut self.rng, maximum)
    }

    fn draw_uniform(rng: &mut ChaCha20Rng, maximum: u64) -> u64 {
        let range = maximum + 1;
        let zone = u64::MAX - u64::MAX % range;
        loop {
            let value = rng.next_u64();
            if value < zone {
                return value % range;
            }
        }
    }
    fn renew_lease(&mut self, now: u64, a: &mut Actions) -> bool {
        let jitter = self.uniform(3000);
        let deadlines = self
            .timeout()
            .and_then(|t| t.checked_mul(3))
            .and_then(|lifetime| {
                now.checked_add(30000)?
                    .checked_add(jitter)
                    .and_then(|due| Some((due, due.checked_add(lifetime)?)))
            });
        if let Some((due, expiry)) = deadlines {
            self.lease = Some(Lease {
                hint_pull_used: false,
                success: now,
                due,
                expiry,
            });
            true
        } else {
            self.fail(EventError::TimeOverflow, a);
            false
        }
    }
    fn choose(&mut self, now: u64, a: &mut Actions) -> Option<(Purpose, UdpPayloadBytes)> {
        if self.state == State::Readiness {
            return self
                .config
                .secondary_ready()
                .map(|ready| (Purpose::SecondaryReadiness, ready));
        }
        if self.tier == Tier::E && self.capability != CapabilityOutcome::Confirmed {
            return Some((Purpose::Capability, self.config.capability_request));
        }
        let Some(lower) = self.confirmed else {
            if self
                .base_failure
                .is_some_and(|c| Some(c.size) != self.operational)
            {
                // A smaller recovery/configured cap has invalidated the former target.
                self.base_failure = None;
            }
            return self.operational.map(|v| (Purpose::Base, v));
        };
        let delivery_ceiling = if secondary_tier(self.tier) {
            self.rr_upper
        } else {
            self.upper
        };
        let upper = delivery_ceiling.unwrap_or(self.hard_max).min(self.hard_max);
        let upper = self
            .search_bound
            .map_or(upper, |bound| upper.min(bound.grid));
        if self.candidate.is_some_and(|c| c.size > upper) {
            // A tighter temporary or hard bound invalidates only the excluded target.
            self.candidate = None;
        }
        if self.lease.is_some_and(|l| now >= l.due) {
            return Some((Purpose::Confirmation, lower));
        }
        if self.candidate.is_some_and(|c| c.failures == 3) {
            return Some((Purpose::Reconfirm, lower));
        }
        if self.raise.is_some() || self.suspended.is_some_and(|d| now < d) {
            return None;
        }
        if let Some(c) = self.candidate {
            return Some((Purpose::Candidate, c.size));
        }
        if upper.get().saturating_sub(lower.get()) < 8 {
            self.finish_search(now, a);
            return None;
        }
        let target = if delivery_ceiling.is_none() {
            upper
        } else {
            let gap = upper
                .get()
                .checked_sub(lower.get())
                .expect("ordered search bounds");
            let midpoint = lower
                .get()
                .checked_add(gap / 2)
                .expect("bounded payload size");
            let rounded = (midpoint / 8).checked_mul(8).expect("bounded grid");
            let next_grid = (lower.get() / 8)
                .checked_add(1)
                .and_then(|u| u.checked_mul(8))
                .expect("bounded grid");
            UdpPayloadBytes::new(rounded.max(next_grid)).expect("nonzero bounded candidate")
        };
        if target <= lower {
            self.finish_search(now, a);
            return None;
        }
        self.candidate = Some(Candidate {
            size: target,
            failures: 0,
        });
        Some((Purpose::Candidate, target))
    }
    fn finish_search(&mut self, now: u64, a: &mut Actions) {
        self.contradictions = 0;
        if let Some(deadline) = Self::raise_deadline(now, &mut self.rng) {
            self.complete_search(deadline);
        } else {
            self.fail(EventError::TimeOverflow, a);
        }
    }

    fn schedule(&mut self, now: u64, a: &mut Actions) {
        if self.demand.is_none()
            && self.readiness.is_none()
            && self.idle.map_or(true, |deadline| now >= deadline)
        {
            self.active = false;
        }
        if self.config.policy == Policy::Disabled
            || self.pending.is_some()
            || self.binding.session == 0
            || !self.active
            || self.failed_cycle
            || self.readiness.is_some()
            || self.retry.is_some_and(|d| now < d)
            || matches!(
                self.state,
                State::Error | State::Disabled | State::LocalFallback
            )
        {
            return;
        }
        if let Some(last) = self.last_initiation {
            match last.checked_add(self.pace()) {
                Some(next) if now < next => return,
                None => {
                    self.fail(EventError::TimeOverflow, a);
                    return;
                }
                _ => {}
            }
        }
        let Some((purpose, target)) = self.choose(now, a) else {
            return;
        };
        let Some(timeout) = self.timeout() else {
            self.fail(EventError::TimeOverflow, a);
            return;
        };
        let (Some(sequence), Some(handle)) =
            (self.sequence.checked_add(1), self.handle.checked_add(1))
        else {
            self.fail(EventError::Exhausted, a);
            return;
        };
        let Some(deadline) = now.checked_add(timeout) else {
            self.fail(EventError::TimeOverflow, a);
            return;
        };
        self.sequence = sequence;
        self.handle = handle;
        let kind = match purpose {
            Purpose::Capability => RequestKind::Capability,
            Purpose::SecondaryReadiness => RequestKind::SecondaryReadiness,
            _ if secondary_tier(self.tier) => RequestKind::SecondaryProbe,
            _ => RequestKind::Probe,
        };
        let request = ProbeRequest {
            kind,
            id: ProbeId {
                epoch_nonce: self.epoch_nonce,
                sequence,
            },
            binding: self.binding,
            handle: SendHandle(handle),
            target,
            receiver_nonce: self.receiver_nonce,
            local_deadline: MonotonicMillis(deadline),
        };
        self.pending = Some(Pending {
            request,
            requested_at: now,
            timeout,
            purpose,
            serialized: false,
            accepted_at: None,
            network_deadline: None,
            blocked: false,
            early: None,
        });
        self.last_initiation = Some(now);
        a.probe = Some(request);
    }
    /// Earliest strictly future deadline. In Error/LocalFallback only a pending outage retry is
    /// reported: reaching it is a wake-up opportunity, not a restart, so discovery still waits
    /// for an explicit permitted demand and an expired retry is not reported again.
    pub fn next_deadline(&self) -> Option<MonotonicMillis> {
        let now = self.now.unwrap_or(0);
        match self.state {
            State::Disabled => return None,
            State::Error | State::LocalFallback => {
                return self.retry.filter(|d| *d > now).map(MonotonicMillis);
            }
            _ => {}
        }
        let pending = self
            .pending
            .map(|p| p.network_deadline.unwrap_or(p.request.local_deadline.0));
        let pace = if self.pending.is_none() && self.binding.session != 0 && self.active {
            self.last_initiation
                .and_then(|v| v.checked_add(self.pace()))
        } else {
            None
        };
        [
            pending,
            pace,
            self.lease.map(|l| l.due),
            self.lease.map(|l| l.expiry),
            self.raise,
            self.demand.and_then(|d| d.deadline),
            self.readiness,
            self.idle,
            self.retry,
            self.suspended,
            self.search_bound.map(|bound| bound.expiry),
        ]
        .iter()
        .flatten()
        .copied()
        .filter(|d| *d > now)
        .min()
        .map(MonotonicMillis)
    }
    fn hard_provenance(&self) -> u16 {
        let mut sources = 0;
        for (bound, source) in [
            (self.config.configured_max, Provenance::CONFIGURED),
            (
                self.config
                    .outer_cap
                    .udp_payload(self.config.actual_ip_headers)
                    .expect("validated outer cap"),
                Provenance::CONFIGURED,
            ),
            (self.config.local_max, Provenance::LOCAL_INTERFACE),
            (self.config.serializer_max, Provenance::SERIALIZER),
        ] {
            if self.hard_max == bound {
                sources |= source;
            }
        }
        if self.peer_max == Some(self.hard_max) {
            sources |= Provenance::PEER_RECEIVE;
        }
        sources
    }
    fn evidence_scope(&self) -> Scope {
        if self.confirmed.is_none() {
            return Scope::None;
        }
        match (self.tier, self.config.secondary.map(|config| config.scope)) {
            (Tier::E, _) => Scope::EndpointForward,
            (Tier::I, Some(SecondaryScope::TunnelHost)) => Scope::EchoTunnelHost,
            (Tier::I, _) => Scope::EchoTunnelPlusPath,
            (Tier::R, Some(SecondaryScope::TunnelHost)) => Scope::ResponderTunnelHost,
            (Tier::R, _) => Scope::ResponderTunnelPlusPath,
            _ => Scope::None,
        }
    }

    /// Snapshot at the most recent event time. Supply Tick before reading at a later time.
    pub fn status(&self) -> Status {
        let hard_sources = self.hard_provenance();
        let upper = self.upper.map(|failed| failed.min(self.hard_max));
        let mut upper_sources = 0;
        if let Some(bound) = upper {
            if self.upper == Some(bound) {
                upper_sources |= Provenance::FAILED_CANDIDATE;
            }
            if bound == self.hard_max {
                upper_sources |= hard_sources;
            }
        }
        let mut provenance = 0;
        if let Some(op) = self.operational {
            for (bound, source) in [
                (self.config.configured_max, Provenance::CONFIGURED),
                (self.config.local_max, Provenance::LOCAL_INTERFACE),
                (self.config.serializer_max, Provenance::SERIALIZER),
            ] {
                if op == bound {
                    provenance |= source;
                }
            }
            if op == self.config.initial
                || op == self.config.floor
                || self.config.fallback == Some(op)
            {
                provenance |= Provenance::CONFIGURED;
            }
            if self.peer_max == Some(op) {
                provenance |= Provenance::PEER_RECEIVE;
            }
            if self.confirmed == Some(op) {
                provenance |= if secondary_tier(self.tier) {
                    Provenance::SECONDARY_RECEIPT
                } else {
                    Provenance::MATCHED_PROBE
                };
            }
            if op == self.hard_max {
                provenance |= hard_sources;
            }
            if self.tier == Tier::L && self.l_hint_cap == Some(op) {
                provenance |= Provenance::OS_HINT;
            }
            if self.confirmed.is_none() && self.retained_bound == Some(op) {
                provenance |= Provenance::RETAINED_RECOVERY;
            }
        }
        Status {
            state: self.state,
            tier: self.tier,
            scope: self.evidence_scope(),
            binding: self.binding,
            configured: self.config.configured_max,
            hinted: self.local_bound,
            operational: self.operational,
            confirmed: self.confirmed,
            observed: self.confirmed.filter(|_| self.tier == Tier::E),
            historical: self.historical,
            hard_max: self.hard_max,
            lower: self.confirmed,
            upper,
            operational_provenance: Provenance(provenance),
            upper_provenance: Provenance(upper_sources),
            hard_max_provenance: Provenance(hard_sources),
            capability: self.capability,
            reason: self.reason,
            provisional: self.confirmed.is_none(),
            evidence_age_ms: self
                .confirmed
                .and(self.lease)
                .map(|l| self.now.unwrap_or(l.success) - l.success),
            confirmation_due: self.lease.map(|l| MonotonicMillis(l.due)),
            evidence_expiry: self.lease.map(|l| MonotonicMillis(l.expiry)),
            activation_deadline: self.demand.and_then(|d| d.deadline).map(MonotonicMillis),
            readiness_deadline: self.readiness.map(MonotonicMillis),
            idle_deadline: self.idle.map(MonotonicMillis),
            upward_suspended_until: self.suspended.map(MonotonicMillis),
            raise_deadline: self.raise.map(MonotonicMillis),
            next_deadline: self.next_deadline(),
            retry_deadline: self.retry.map(MonotonicMillis),
            pending_count: u8::from(self.pending.is_some()),
            accepted_attempts: if self
                .pending
                .is_some_and(|p| p.purpose == Purpose::Candidate)
            {
                self.candidate.map_or(0, |c| c.failures)
                    + u8::from(self.pending.is_some_and(|p| p.accepted_at.is_some()))
            } else if self.pending.is_some_and(|p| p.purpose == Purpose::Base) {
                self.base_failure.map_or(0, |c| c.failures)
                    + u8::from(self.pending.is_some_and(|p| p.accepted_at.is_some()))
            } else {
                self.failures + u8::from(self.pending.is_some_and(|p| p.accepted_at.is_some()))
            },
            candidate_failures: self.candidate.map_or(0, |c| c.failures),
            network_timeouts: self.network_timeouts,
            srtt_ms: self.srtt,
            effective_inner: None,
            inner_ipv6_available: None,
            secondary: self.secondary,
            secondary_generation: self.secondary_generation,
            evidence_wrong_tier: self.evidence_wrong_tier,
            rr_upper: self.rr_upper,
            rr_upper_provenance: Provenance(if self.rr_upper.is_some() {
                Provenance::REQUEST_RESPONSE
            } else {
                0
            }),
            local_bound: self.local_bound,
            os_hint: self
                .hints
                .as_deref()
                .and_then(|h| h.observation(MonotonicMillis(self.now.unwrap_or(0)))),
            search_bound: self.search_bound.map(|bound| bound.grid),
            search_bound_provenance: Provenance(if self.search_bound.is_some() {
                Provenance::OS_HINT
            } else {
                0
            }),
            search_bound_expiry: self.search_bound.map(|bound| MonotonicMillis(bound.expiry)),
            l_hint_cap: self.l_hint_cap,
            reverse_envelope_u: None,
            hint_contradicted: self.hint_contradicted,
        }
    }
}

#[cfg(test)]
pub(super) fn set_test_counter(c: &mut Controller, field: &str, value: u64) {
    match field {
        "sequence" => c.sequence = value,
        "handle" => c.handle = value,
        "evidence" => c.binding.evidence = value,
        "secondary" => c.secondary_generation = value,
        "srtt" => c.srtt = Some(value),
        _ => panic!("unknown test counter"),
    }
}
#[cfg(test)]
pub(super) fn test_uniform(c: &mut Controller, maximum: u64) -> u64 {
    c.uniform(maximum)
}
#[cfg(test)]
pub(super) fn set_test_activity_deadline(c: &mut Controller, deadline: u64, idle: bool) {
    c.readiness = if idle { None } else { Some(deadline) };
    c.idle = if idle { Some(deadline) } else { None };
}

#[cfg(test)]
pub(super) fn set_test_upper(c: &mut Controller, upper: UdpPayloadBytes) {
    c.upper = Some(upper);
}
#[cfg(test)]
pub(super) fn test_contradictions(c: &Controller) -> u8 {
    c.contradictions
}

#[cfg(test)]
impl Controller {
    /// The (initial, floor, bootstrap) U of the current configuration.
    #[cfg(any(feature = "device", feature = "ffi-bindings"))]
    pub(super) fn test_sizes(&self) -> (u32, u32, u32) {
        let c = &self.config;
        (c.initial.get(), c.floor.get(), c.bootstrap.get())
    }
    pub(super) fn test_early(&self) -> bool {
        self.pending.is_some_and(|p| p.early.is_some())
    }
    pub(super) fn test_seed_candidate(&mut self, size: UdpPayloadBytes) {
        self.candidate = Some(Candidate { size, failures: 0 });
    }
    pub(super) fn test_retained_bound(&self) -> Option<UdpPayloadBytes> {
        self.retained_bound
    }
    pub(super) fn test_failed_base(&self) -> Option<UdpPayloadBytes> {
        self.failed_base
    }
    pub(super) fn test_outage(&self) -> u8 {
        self.outage
    }
    pub(super) fn test_set_raise(&mut self, deadline: Option<u64>) {
        self.raise = deadline;
    }
    pub(super) fn test_delay_pace(&mut self, last: u64) {
        self.last_initiation = Some(last);
    }
    pub(super) fn test_set_due(&mut self, due: u64) {
        self.lease.as_mut().unwrap().due = due;
    }
    pub(super) fn test_set_lease_expiry(&mut self, expiry: u64) {
        self.lease.as_mut().unwrap().expiry = expiry;
    }
    pub(super) fn test_seed_hint_bound(&mut self, raw: u32, grid: u32, expiry: u64) {
        self.search_bound = Some(SearchBound {
            raw: UdpPayloadBytes::new(raw).unwrap(),
            grid: UdpPayloadBytes::new(grid).unwrap(),
            expiry,
        });
    }
    pub(super) fn test_unanchor_demand(&mut self) {
        self.demand.as_mut().unwrap().deadline = None;
    }
    pub(super) fn test_e_fields(&self) -> impl std::fmt::Debug + Eq {
        (
            (
                self.state,
                self.tier,
                self.operational,
                self.recovery_cap,
                self.retained_bound,
                self.confirmed,
                self.historical,
                self.hard_max,
            ),
            (
                self.demand.map(|d| (d.timeout, d.deadline)),
                self.failed_cycle,
                self.capability,
                self.receiver_nonce,
                self.binding.evidence,
            ),
        )
    }
    pub(super) fn test_config(&self) -> Config {
        self.config
    }
    pub(super) fn test_pending(&self) -> Option<(ProbeRequest, Option<u64>, Option<u64>)> {
        self.pending
            .map(|p| (p.request, p.accepted_at, p.network_deadline))
    }
    pub(super) fn test_lease(&self) -> Option<(u64, u64, u64, bool)> {
        self.lease
            .map(|l| (l.success, l.due, l.expiry, l.hint_pull_used))
    }
    pub(super) fn test_search_bound(&self) -> Option<(u32, u32, u64)> {
        self.search_bound
            .map(|b| (b.raw.get(), b.grid.get(), b.expiry))
    }
    pub(super) fn test_recovery_cap(&self) -> UdpPayloadBytes {
        self.recovery_cap
    }
    pub(super) fn test_ring_slot(&self, slot: usize) -> Option<(hints::MatchedHint, bool)> {
        self.hints.as_deref().and_then(|h| h.test_slot(slot))
    }
    pub(super) fn test_initiations(&self) -> u64 {
        self.handle
    }
}
