//! Value-only correlation and classification of outer size reports.

use super::{Binding, Family, MonotonicMillis, SendHandle, UdpPayloadBytes};
use std::convert::TryInto;
use std::net::SocketAddr;

const WINDOW_BYTES: usize = 32;
const OBSERVATION_LIFETIME_MS: u64 = 600_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HintOrigin {
    Local,
    Icmp,
    Icmp6,
}

/// Facts provided by a qualified connected-socket adapter.
#[derive(Clone, Copy, Debug)]
pub struct HintReport<'a> {
    pub socket: u64,
    pub destination: SocketAddr,
    pub message_too_large: bool,
    pub origin: HintOrigin,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub mtu: Option<u32>,
    pub received_at: MonotonicMillis,
    /// Bytes measured from the beginning of the original UDP payload.
    pub quote: &'a [u8],
}

#[derive(Clone, Copy)]
pub(crate) struct HintFlow {
    pub active: bool,
    pub hints_enabled: bool,
    pub shared_socket: bool,
    pub family: Family,
    pub ip_headers: u32,
    pub path: u64,
    pub socket: u64,
    pub endpoint: Option<SocketAddr>,
    pub operational: Option<UdpPayloadBytes>,
    pub floor: UdpPayloadBytes,
    pub window_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(any(feature = "device", feature = "ffi-bindings")),
    allow(dead_code)
)]
pub(crate) enum SentClass {
    Initiated,
    Ordinary,
    Response,
}

#[derive(Clone, Copy)]
pub(crate) struct SentDatagram<'a> {
    pub handle: SendHandle,
    pub class: SentClass,
    pub transport_data: bool,
    pub accepted_bytes: u32,
    pub payload: &'a [u8],
    pub prefix_len: u16,
    pub binding: Binding,
    pub socket: u64,
    pub endpoint: SocketAddr,
    pub sent_at: MonotonicMillis,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MatchedHint {
    pub handle: SendHandle,
    pub size: UdpPayloadBytes,
    pub binding: Binding,
    pub sent_at: MonotonicMillis,
    pub(crate) class: SentClass,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityLimit {
    Short,
    Insufficient,
    Ambiguous,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HintGrade {
    Matched(MatchedHint),
    FlowOnly(IdentityLimit),
}

/// A classifier result. Only the classifier can supply evidence to the controller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedHint {
    value: UdpPayloadBytes,
    grade: HintGrade,
    received_at: MonotonicMillis,
}
impl ValidatedHint {
    fn new(value: UdpPayloadBytes, grade: HintGrade, received_at: MonotonicMillis) -> Self {
        Self {
            value,
            grade,
            received_at,
        }
    }

    pub fn value(self) -> UdpPayloadBytes {
        self.value
    }

    pub fn grade(self) -> HintGrade {
        self.grade
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HintObservation {
    pub value: UdpPayloadBytes,
    pub grade: HintGrade,
    pub received_at: MonotonicMillis,
    pub age_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HintRejectionReason {
    Inactive,
    HintsDisabled,
    SharedSocket,
    UnqualifiedFamily,
    OtherErrno,
    LocalOrigin,
    NoMtu,
    MtuInvalid,
    ImpossibleAge,
    TooOld,
    NonmatchingQuote,
    Duplicate,
    StaleSocket,
    WrongFlow,
    EndpointUnknown,
    NotSmaller,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HintRejection {
    pub reason: HintRejectionReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HintOutcome {
    Validated(ValidatedHint),
    Rejected(HintRejection),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HintCounters {
    applied: u64,
    ignored: [u64; HintRejectionReason::NotSmaller as usize + 1],
    identity: [u64; IdentityLimit::Ambiguous as usize + 1],
    below_min: u64,
}

impl HintCounters {
    pub fn applied(self) -> u64 {
        self.applied
    }

    pub fn ignored(self, reason: HintRejectionReason) -> u64 {
        self.ignored[reason as usize]
    }

    pub fn ignored_total(self) -> u64 {
        self.ignored.iter().copied().fold(0, u64::saturating_add)
    }

    pub fn identity(self, kind: IdentityLimit) -> u64 {
        self.identity[kind as usize]
    }

    pub fn below_min(self) -> u64 {
        self.below_min
    }

    pub fn applied_u32(self) -> u32 {
        self.applied.try_into().unwrap_or(u32::MAX)
    }

    pub fn ignored_total_u32(self) -> u32 {
        self.ignored_total().try_into().unwrap_or(u32::MAX)
    }
}

#[derive(Clone, Copy)]
struct Correlation {
    prefix_len: u16,
    bytes: [u8; WINDOW_BYTES],
}
impl Correlation {
    fn covered_by(self, payload: &[u8]) -> Option<&[u8]> {
        let start = usize::from(self.prefix_len);
        payload.get(start..start + WINDOW_BYTES)
    }
}

#[derive(Clone, Copy)]
struct SentEntry {
    facts: MatchedHint,
    socket: u64,
    endpoint: SocketAddr,
    correlation: Correlation,
    window_ms: u64,
    consumed: bool,
}

/// Bounded correlation, observation and accounting for one owner.
#[derive(Default)]
pub struct HintState {
    path: Option<u64>,
    entries: [Option<SentEntry>; 4],
    next_ordinary: usize,
    observation: Option<ValidatedHint>,
    counters: HintCounters,
}

impl HintState {
    pub fn counters(&self) -> HintCounters {
        self.counters
    }

    pub fn observation(&self, now: MonotonicMillis) -> Option<HintObservation> {
        let h = self.observation?;
        let age_ms = now.0.checked_sub(h.received_at.0)?;
        (age_ms <= OBSERVATION_LIFETIME_MS).then_some(HintObservation {
            value: h.value,
            grade: h.grade,
            received_at: h.received_at,
            age_ms,
        })
    }

    pub(crate) fn path_changed(&mut self, path: u64) {
        if self.path != Some(path) {
            self.entries.fill(None);
            self.next_ordinary = 0;
            self.observation = None;
            self.path = Some(path);
        }
    }

    pub(crate) fn clear_observation(&mut self) {
        self.observation = None;
    }

    fn expire(&mut self, now: MonotonicMillis) {
        for slot in &mut self.entries {
            if slot.is_some_and(|e| {
                now.0
                    .checked_sub(e.facts.sent_at.0)
                    .is_some_and(|age| age >= e.window_ms)
            }) {
                *slot = None;
            }
        }
    }

    #[allow(dead_code)] // The connected I/O caller is added in a later stage.
    pub(crate) fn record_sent(&mut self, sent: SentDatagram<'_>, flow: HintFlow) -> bool {
        if !sent.transport_data
            || sent.payload.len() != sent.accepted_bytes as usize
            || sent.binding.path != flow.path
        {
            return false;
        }
        let Ok(size) = UdpPayloadBytes::new(sent.accepted_bytes) else {
            return false;
        };
        if sent.class != SentClass::Initiated
            && (size.get() < flow.floor.get() + 8 || !flow.operational.is_some_and(|op| size <= op))
        {
            return false;
        }
        let start = usize::from(sent.prefix_len);
        let Some(window) = sent.payload.get(start..start + WINDOW_BYTES) else {
            return false;
        };
        let entry = SentEntry {
            facts: MatchedHint {
                handle: sent.handle,
                size,
                binding: sent.binding,
                sent_at: sent.sent_at,
                class: sent.class,
            },
            socket: sent.socket,
            endpoint: sent.endpoint,
            correlation: Correlation {
                prefix_len: sent.prefix_len,
                bytes: window.try_into().expect("fixed correlation window"),
            },
            window_ms: flow.window_ms,
            consumed: false,
        };
        self.path_changed(flow.path);
        self.expire(sent.sent_at);
        let slot = if sent.class == SentClass::Initiated {
            0
        } else {
            let slot = (0..3)
                .map(|offset| 1 + (self.next_ordinary + offset) % 3)
                .min_by_key(|&slot| self.entries[slot].map(|e| e.facts.sent_at))
                .expect("three transport-data slots");
            self.next_ordinary = slot % 3;
            slot
        };
        self.entries[slot] = Some(entry);
        true
    }

    #[allow(dead_code)] // No acquisition caller in this stage.
    pub(crate) fn ingest(
        &mut self,
        now: MonotonicMillis,
        flow: HintFlow,
        report: HintReport<'_>,
    ) -> HintOutcome {
        match self.classify_size_hint(now, flow, report) {
            Ok(hint) => {
                self.observation = Some(hint);
                self.counters.applied = self.counters.applied.saturating_add(1);
                if let HintGrade::FlowOnly(kind) = hint.grade {
                    let count = &mut self.counters.identity[kind as usize];
                    *count = count.saturating_add(1);
                }
                if hint.value < flow.floor {
                    self.counters.below_min = self.counters.below_min.saturating_add(1);
                }
                HintOutcome::Validated(hint)
            }
            Err(reason) => {
                let count = &mut self.counters.ignored[reason as usize];
                *count = count.saturating_add(1);
                HintOutcome::Rejected(HintRejection { reason })
            }
        }
    }

    fn classify_size_hint(
        &mut self,
        now: MonotonicMillis,
        flow: HintFlow,
        report: HintReport<'_>,
    ) -> Result<ValidatedHint, HintRejectionReason> {
        use HintRejectionReason::*;

        if !flow.active {
            return Err(Inactive);
        }
        if !flow.hints_enabled {
            return Err(HintsDisabled);
        }
        if flow.shared_socket {
            return Err(SharedSocket);
        }
        if flow.family != Family::Ipv4 {
            return Err(UnqualifiedFamily);
        }
        if !report.message_too_large {
            return Err(OtherErrno);
        }
        if (report.origin, report.icmp_type, report.icmp_code) != (HintOrigin::Icmp, 3, 4) {
            return Err(LocalOrigin);
        }
        let mtu = report.mtu.ok_or(NoMtu)?;
        let value = (mtu >= 68)
            .then(|| super::IpPacketBytes(mtu).udp_payload(flow.ip_headers).ok())
            .flatten()
            .ok_or(MtuInvalid)?;
        let age = now
            .0
            .checked_sub(report.received_at.0)
            .ok_or(ImpossibleAge)?;
        if age > flow.window_ms {
            return Err(TooOld);
        }

        self.path_changed(flow.path);
        self.expire(now);
        let identity = if report.quote.len() < WINDOW_BYTES {
            IdentityLimit::Short
        } else {
            let mut equal = self.entries.iter().enumerate().filter_map(|(slot, entry)| {
                let entry = entry.as_ref()?;
                entry
                    .correlation
                    .covered_by(report.quote)
                    .filter(|&window| window == entry.correlation.bytes)
                    .map(|_| slot)
            });
            match (equal.next(), equal.next()) {
                (Some(_), Some(_)) => IdentityLimit::Ambiguous,
                (Some(slot), None) => {
                    let entry = self.entries[slot].as_mut().expect("matching ring entry");
                    if entry.consumed {
                        return Err(Duplicate);
                    }
                    if entry.socket != report.socket {
                        return Err(StaleSocket);
                    }
                    if entry.endpoint != report.destination {
                        return Err(WrongFlow);
                    }
                    if report.received_at < entry.facts.sent_at {
                        return Err(ImpossibleAge);
                    }
                    if value >= entry.facts.size {
                        return Err(NotSmaller);
                    }
                    entry.consumed = true;
                    return Ok(ValidatedHint::new(
                        value,
                        HintGrade::Matched(entry.facts),
                        report.received_at,
                    ));
                }
                (None, _)
                    if self
                        .entries
                        .iter()
                        .flatten()
                        .all(|entry| entry.correlation.covered_by(report.quote).is_some()) =>
                {
                    return Err(NonmatchingQuote)
                }
                (None, _) => IdentityLimit::Insufficient,
            }
        };

        if flow.socket != report.socket {
            return Err(StaleSocket);
        }
        if flow
            .endpoint
            .is_some_and(|endpoint| endpoint != report.destination)
        {
            return Err(WrongFlow);
        }
        if flow.endpoint.is_none() {
            return Err(EndpointUnknown);
        }
        if flow.operational.is_some_and(|size| value >= size) {
            return Err(NotSmaller);
        }
        Ok(ValidatedHint::new(
            value,
            HintGrade::FlowOnly(identity),
            report.received_at,
        ))
    }
}

#[cfg(test)]
#[path = "hints_tests.rs"]
mod tests;

#[cfg(test)]
impl HintState {
    pub(super) fn test_slot(&self, slot: usize) -> Option<(MatchedHint, bool)> {
        self.entries[slot].map(|e| (e.facts, e.consumed))
    }
}
