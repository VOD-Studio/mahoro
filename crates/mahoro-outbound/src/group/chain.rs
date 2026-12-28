//! Only named dialer-proxy hops reach this boundary. Neither ordinary user
//! destinations nor the front group's own URL checks are chain observations.

use std::cell::RefCell;
use std::io;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use lru::LruCache;
use mahoro_common::{metadata::Metadata, notes};
use serde::Serialize;
use tokio::time::Instant;

use super::feedback::{self, Outcome};
use super::{
    DialContext, GroupMembers, ProxyAdapter, ProxySnapshot, TrackedDatagram, TrackedStream,
};

const ENDPOINTS: usize = 128;
const CARRIERS: usize = 32;
const WINDOW: Duration = Duration::from_secs(15);
const TTL: Duration = Duration::from_secs(300);

type Member = Arc<dyn ProxyAdapter>;

#[derive(Clone)]
pub(super) struct Identity(Weak<dyn ProxyAdapter>);

impl Identity {
    pub(super) fn of(node: &Member) -> Self {
        Self(Arc::downgrade(node))
    }
    pub(super) fn matches(&self, node: &Member) -> bool {
        std::ptr::addr_eq(self.0.as_ptr(), Arc::as_ptr(node))
    }
}

struct Evidence {
    node: Identity,
    updated: Instant,
    outcome: Outcome,
    failures: u8,
    backoff: u8,
    until: Option<Instant>,
    trial: Weak<()>,
}

impl Evidence {
    fn blocked(&self, now: Instant) -> bool {
        self.until
            .is_some_and(|until| now < until || self.trial.strong_count() != 0)
    }

    fn state(&self, now: Instant) -> &'static str {
        if self.trial.strong_count() != 0 {
            "probing"
        } else if self.blocked(now) {
            "blocked"
        } else if self.until.is_some() {
            "probation"
        } else if self.failures > 0 {
            "suspect"
        } else {
            "healthy"
        }
    }
}

#[derive(Default)]
struct Landing {
    owner: Option<Weak<dyn ProxyAdapter>>,
    samples: Vec<Evidence>,
    outage: Option<Instant>,
    trial: Weak<()>,
}

impl Landing {
    fn retain(&mut self, members: &ProxySnapshot, now: Instant) {
        self.samples.retain(|e| {
            now.duration_since(e.updated) < TTL && members.iter().any(|n| e.node.matches(n))
        });
        if self.samples.iter().filter(|e| e.until.is_some()).count() < 2 {
            self.outage = None;
        }
    }

    fn evidence(&self, node: &Member) -> Option<&Evidence> {
        self.samples.iter().find(|e| e.node.matches(node))
    }

    fn record(
        &mut self,
        node: &Member,
        started: Instant,
        now: Instant,
        outcome: Outcome,
        lease: Option<Arc<()>>,
    ) {
        // Release our lease under the landing lock. Any remaining live trial
        // belongs to another ticket and only that ticket may resolve it.
        drop(lease);
        if self.outage.is_some() && self.trial.strong_count() != 0 {
            return;
        }
        let existing = self.samples.iter().position(|e| e.node.matches(node));
        if let Some(i) = existing {
            let latest = &self.samples[i];
            if latest.trial.strong_count() != 0
                || (latest.updated > started && latest.outcome.success() != outcome.success())
            {
                return;
            }
        }
        let old = existing.map(|i| self.samples.remove(i));
        let mut e = Evidence {
            node: Identity::of(node),
            updated: now,
            outcome,
            failures: 0,
            backoff: 0,
            until: None,
            trial: Weak::new(),
        };
        if outcome.success() {
            if self.outage.take().is_some() {
                // A pair trial may already have been running when the outage began.
                self.samples.retain(|s| s.trial.strong_count() != 0);
            }
        } else {
            e.failures = old
                .as_ref()
                .filter(|s| now.duration_since(s.updated) <= WINDOW)
                .map_or(1, |s| s.failures.saturating_add(1));
            if let Some(previous) = &old
                && let Some(until) = previous.until
            {
                e.backoff = previous.backoff;
                if now < until && outcome != Outcome::ProbeFailed {
                    e.until = Some(until);
                }
            }
            if e.until.is_none()
                && (e.failures >= 2 || e.backoff != 0 || outcome == Outcome::ProbeFailed)
            {
                e.until = Some(now + Duration::from_secs((1u64 << e.backoff).min(60)));
                e.backoff = (e.backoff + 1).min(6);
            }
            if e.until.is_some()
                && self
                    .samples
                    .iter()
                    .any(|s| s.until.is_some() && now.duration_since(s.updated) <= WINDOW)
            {
                // Two different paths to this endpoint failed. Stop walking the
                // group and allow just one landing recovery attempt per window.
                self.outage = Some(now + Duration::from_secs(2));
            }
        }
        if self.samples.len() == CARRIERS {
            let Some(oldest) = self
                .samples
                .iter()
                .position(|s| s.trial.strong_count() == 0)
            else {
                return;
            };
            self.samples.remove(oldest);
        }
        self.samples.push(e);
    }

    fn choose(
        &mut self,
        candidates: &[Member],
        now: Instant,
        probe: bool,
        udp: bool,
    ) -> Option<(Member, Option<Arc<()>>, &'static str)> {
        if let Some(until) = self.outage
            && ((!probe && now < until) || self.trial.strong_count() != 0 || udp)
        {
            return None;
        }
        // A complete URL check may exercise a quarantined pair early. A direct
        // health check of the front member never gets here.
        let retry = candidates.iter().find(|n| {
            self.evidence(n).is_some_and(|e| {
                !udp && e.until.is_some_and(|until| probe || now >= until)
                    && e.trial.strong_count() == 0
            })
        });
        let winner = retry.or_else(|| {
            candidates
                .iter()
                .find(|n| self.evidence(n).is_none_or(|e| e.until.is_none()))
        })?;
        let trial = retry.is_some() || self.outage.is_some();
        let lease = trial.then(|| {
            let lease = Arc::new(());
            if let Some(e) = self.samples.iter_mut().find(|e| e.node.matches(winner)) {
                e.trial = Arc::downgrade(&lease);
            }
            if self.outage.is_some() {
                self.trial = Arc::downgrade(&lease);
            }
            lease
        });
        let reason = if trial {
            "probation"
        } else if Arc::ptr_eq(winner, &candidates[0]) {
            "preferred"
        } else {
            "avoid-pair"
        };
        Some((winner.clone(), lease, reason))
    }
}

pub(super) struct Chain {
    endpoints: Mutex<LruCache<String, Arc<Mutex<Landing>>>>,
    timeout: Duration,
}

impl Chain {
    pub(super) fn new(timeout: Duration) -> Self {
        Self {
            endpoints: Mutex::new(LruCache::new(NonZeroUsize::new(ENDPOINTS).unwrap())),
            timeout,
        }
    }

    fn landing(&self, key: String, ctx: &DialContext) -> Arc<Mutex<Landing>> {
        let mut endpoints = self.endpoints.lock().unwrap();
        let entry = endpoints.get_or_insert(key, || Arc::new(Mutex::new(Landing::default())));
        let mut state = entry.lock().unwrap();
        if state
            .owner
            .as_ref()
            .is_some_and(|owner| owner.strong_count() == 0)
        {
            *state = Landing::default();
        }
        state.owner = ctx.landing().cloned();
        entry.clone()
    }
}

struct Ticket {
    state: Arc<Mutex<Landing>>,
    carrier: Member,
    started: Instant,
    lease: Option<Arc<()>>,
}

impl Ticket {
    fn finish(self, outcome: Outcome) {
        let now = Instant::now();
        self.state
            .lock()
            .unwrap()
            .record(&self.carrier, self.started, now, outcome, self.lease);
        notes::mark("chain", outcome.reason());
    }
}

tokio::task_local! {
    static PROBES: RefCell<Vec<Ticket>>;
}

/// Commit the whole probe only after HTTP status checking. Dropping a cancelled
/// probe also drops its probation lease, without manufacturing a failed sample.
pub(crate) async fn probe<F: Future<Output = io::Result<(u16, bool)>>>(
    work: F,
) -> io::Result<(u16, bool)> {
    PROBES
        .scope(RefCell::default(), async {
            let result = work.await;
            if !result
                .as_ref()
                .is_err_and(|e| e.kind() == io::ErrorKind::Interrupted)
            {
                let passed = result.as_ref().is_ok_and(|(_, ok)| *ok);
                PROBES.with(|tickets| {
                    for ticket in tickets.take() {
                        ticket.finish(if passed {
                            Outcome::ProbePassed
                        } else {
                            Outcome::ProbeFailed
                        });
                    }
                });
            }
            result
        })
        .await
}

pub(super) fn probing() -> bool {
    PROBES.try_with(|_| ()).is_ok()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Health {
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    pairs: Vec<Pair>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Pair {
    landing: String,
    member: String,
    reason: &'static str,
    state: &'static str,
    failures: u8,
    retry_in_ms: u64,
    expires_in_ms: u64,
}

/// The view is present only on groups opting into named-hop scheduling.
pub struct Scheduler<'a> {
    pub(super) members: &'a GroupMembers,
    pub(super) chain: &'a Chain,
    pub(super) reason: Option<&'static str>,
}

impl Scheduler<'_> {
    #[must_use]
    pub fn health(&self) -> Health {
        let members = self.members.members();
        let now = Instant::now();
        let mut pairs = Vec::new();
        let endpoints = self.chain.endpoints.lock().unwrap();
        for (endpoint, landing) in endpoints.iter() {
            let mut landing = landing.lock().unwrap();
            if landing
                .owner
                .as_ref()
                .is_some_and(|owner| owner.strong_count() == 0)
            {
                continue;
            }
            landing.retain(&members, now);
            for e in &landing.samples {
                let Some(node) = e.node.0.upgrade() else {
                    continue;
                };
                let until = landing.outage.or(e.until).unwrap_or(now);
                pairs.push(Pair {
                    landing: endpoint.clone(),
                    member: node.name().to_owned(),
                    reason: e.outcome.reason(),
                    failures: e.failures,
                    state: if landing.outage.is_some() {
                        "landing-outage"
                    } else {
                        e.state(now)
                    },
                    retry_in_ms: until.saturating_duration_since(now).as_millis() as u64,
                    expires_in_ms: (e.updated + TTL).saturating_duration_since(now).as_millis()
                        as u64,
                });
            }
        }
        Health {
            reason: self.reason,
            pairs,
        }
    }

    fn select(
        &self,
        group: &dyn ProxyAdapter,
        metadata: &Metadata,
        ctx: &DialContext,
        udp: bool,
    ) -> io::Result<Ticket> {
        let members = self.members.members();
        if Arc::ptr_eq(&members, &self.members.fallback) || (udp && self.members.disable_udp) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no configured carrier",
            ));
        }
        let pin = group.fixed().filter(|p| !p.is_empty());
        // A landing is a carrier target, not a Smart user site.
        let preferred = if pin.is_none() {
            group.unwrap_member(&Metadata {
                network: metadata.network,
                ..Metadata::default()
            })
        } else {
            None
        };
        let mut candidates: Vec<_> = members
            .iter()
            .filter(|node| {
                (!udp || node.support_udp())
                    && pin.as_ref().map_or_else(
                        || node.alive_for_url(&self.members.test_url),
                        |name| node.name() == name,
                    )
            })
            .cloned()
            .collect();
        if let Some(preferred) = preferred
            && let Some(index) = candidates.iter().position(|n| Arc::ptr_eq(n, &preferred))
        {
            candidates[..=index].rotate_right(1);
        }
        let state = self.chain.landing(metadata.remote_address(), ctx);
        let started = Instant::now();
        let mut landing = state.lock().unwrap();
        landing.retain(&members, started);
        let Some((carrier, lease, reason)) = landing.choose(&candidates, started, probing(), udp)
        else {
            notes::mark(
                "chain",
                if landing.outage.is_some() {
                    "landing-outage"
                } else {
                    "no-carrier"
                },
            );
            return Err(io::Error::new(
                io::ErrorKind::HostUnreachable,
                "no eligible carrier for landing",
            ));
        };
        drop(landing);
        notes::mark("chain", reason);
        Ok(Ticket {
            state,
            carrier,
            started,
            lease,
        })
    }

    pub async fn dial(
        &self,
        group: &dyn ProxyAdapter,
        metadata: &Metadata,
        ctx: &DialContext,
    ) -> io::Result<TrackedStream> {
        self.members.touch();
        let ticket = self.select(group, metadata, ctx, false)?;
        let node = ticket.carrier.clone();
        super::record_member(group, node.as_ref());
        let attempt = node.dial_tracked(metadata, ctx);
        let mut dial = if probing() {
            PROBES.with(|batch| batch.borrow_mut().push(ticket));
            attempt.await?
        } else {
            let result = tokio::time::timeout(self.chain.timeout, attempt)
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
            match result {
                Err(error) => {
                    if error.kind() != io::ErrorKind::Interrupted {
                        ticket.finish(if error.kind() == io::ErrorKind::TimedOut {
                            Outcome::Timeout
                        } else {
                            Outcome::Dial
                        });
                    }
                    return Err(error);
                }
                Ok(mut dial) => {
                    dial.stream =
                        feedback::observe(dial.stream, move |outcome| ticket.finish(outcome));
                    dial
                }
            }
        };
        dial.append(group);
        Ok(dial)
    }

    pub async fn dial_datagram(
        &self,
        group: &dyn ProxyAdapter,
        metadata: &Metadata,
        ctx: &DialContext,
    ) -> io::Result<TrackedDatagram> {
        let ticket = self.select(group, metadata, ctx, true)?;
        self.members
            .dial_datagram(group, |_| ticket.carrier, metadata, ctx)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::DirectAdapter;

    fn member() -> Member {
        Arc::new(DirectAdapter::new())
    }

    fn fail(landing: &mut Landing, node: &Member, now: Instant) {
        landing.record(node, now, now, Outcome::NoReply, None);
    }

    #[test]
    fn passive_threshold_capped_backoff_exclusive_probation_and_early_recovery() {
        let nodes = [member(), member()];
        let mut landing = Landing::default();
        let mut now = Instant::now();
        fail(&mut landing, &nodes[0], now);
        assert_eq!(
            landing.choose(&nodes, now, false, false).unwrap().2,
            "preferred"
        );
        for seconds in [1, 2, 4, 8, 16, 32, 60, 60] {
            fail(&mut landing, &nodes[0], now);
            assert_eq!(
                landing.evidence(&nodes[0]).unwrap().until,
                Some(now + Duration::from_secs(seconds))
            );
            assert_eq!(
                landing.choose(&nodes, now, false, false).unwrap().2,
                "avoid-pair"
            );
            assert!(landing.choose(&nodes[..1], now, false, false).is_none());
            now += Duration::from_secs(seconds);
            let trial = landing.choose(&nodes, now, false, false).unwrap();
            assert_eq!(trial.2, "probation");
            assert_eq!(
                landing.choose(&nodes, now, false, false).unwrap().2,
                "avoid-pair"
            );
            drop(trial);
            assert_eq!(
                landing.choose(&nodes, now, false, false).unwrap().2,
                "probation"
            );
        }
        fail(&mut landing, &nodes[0], now);
        let trial = landing.choose(&nodes, now, true, false).unwrap();
        assert!(Arc::ptr_eq(&trial.0, &nodes[0]));
        landing.record(&nodes[0], now, now, Outcome::ProbePassed, trial.1);
        assert_eq!(
            landing.choose(&nodes, now, false, false).unwrap().2,
            "preferred"
        );
        assert_eq!(landing.evidence(&nodes[0]).unwrap().failures, 0);
    }

    #[test]
    fn late_failure_cannot_reopen_probation_or_mask_the_trial_reply() {
        let nodes = [member()];
        let mut landing = Landing::default();
        let started = Instant::now();
        fail(&mut landing, &nodes[0], started);
        fail(&mut landing, &nodes[0], started);

        let retry = started + Duration::from_secs(1);
        let trial = landing.choose(&nodes, retry, false, false).unwrap();
        let late = retry + Duration::from_secs(1);
        landing.record(&nodes[0], started, late, Outcome::Timeout, None);
        let later = late + Duration::from_secs(2);
        assert!(landing.choose(&nodes, later, false, false).is_none());
        assert!(landing.choose(&nodes, later, true, false).is_none());

        landing.record(&trial.0, retry, later, Outcome::Reply(None), trial.1);
        assert_eq!(
            landing.choose(&nodes, later, false, false).unwrap().2,
            "preferred"
        );
    }

    #[test]
    fn other_carriers_cannot_discard_an_in_flight_pair_trial() {
        let nodes: [Member; CARRIERS + 1] = std::array::from_fn(|_| member());
        let mut landing = Landing::default();
        let now = Instant::now();
        fail(&mut landing, &nodes[0], now);
        fail(&mut landing, &nodes[0], now);
        let retry = now + Duration::from_secs(1);
        let trial = landing.choose(&nodes, retry, false, false).unwrap();

        // Other in-flight results trigger and clear an outage, then fill the cache.
        landing.record(&nodes[1], now, retry, Outcome::ProbeFailed, None);
        landing.record(&nodes[2], now, retry, Outcome::Reply(None), None);
        for node in &nodes[1..] {
            landing.record(node, now, retry, Outcome::Reply(None), None);
        }
        assert!(landing.choose(&nodes[..1], retry, true, false).is_none());
        drop(trial);
        assert_eq!(
            landing.choose(&nodes[..1], retry, false, false).unwrap().2,
            "probation"
        );
    }

    #[test]
    fn distinct_carriers_localize_an_outage_and_replacement_discards_old_evidence() {
        let nodes = [member(), member(), member()];
        let mut landing = Landing::default();
        let mut other = Landing::default();
        let now = Instant::now();
        for node in &nodes[..2] {
            fail(&mut landing, node, now);
            fail(&mut landing, node, now);
        }
        assert!(landing.choose(&nodes, now, false, false).is_none());
        assert_eq!(
            other.choose(&nodes, now, false, false).unwrap().2,
            "preferred"
        );
        let later = now + Duration::from_secs(2);
        let trial = landing.choose(&nodes, later, false, false).unwrap();
        assert!(landing.choose(&nodes, later, false, false).is_none());
        // A reply from a different carrier predating the outage is not the trial.
        landing.record(&nodes[2], now, later, Outcome::Reply(None), None);
        assert!(landing.choose(&nodes, later, true, false).is_none());
        landing.record(&trial.0, later, later, Outcome::Reply(None), trial.1);
        assert_eq!(
            landing.choose(&nodes, later, false, false).unwrap().2,
            "preferred"
        );
        fail(&mut landing, &nodes[0], later);
        fail(&mut landing, &nodes[0], later);
        let replaced = Arc::from([member(), nodes[1].clone()]);
        landing.retain(&replaced, later);
        assert!(landing.samples.is_empty());
        fail(&mut landing, &nodes[1], later);
        landing.retain(&replaced, later + TTL);
        assert!(landing.samples.is_empty());
    }
}
