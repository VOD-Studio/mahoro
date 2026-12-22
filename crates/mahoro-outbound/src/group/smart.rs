//! Smart selection. No user destinations leave this process and only actual
//! dials publish feedback. Inspection, pin lookup and planning are read-only.

use std::borrow::Cow;
use std::io;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lru::LruCache;
use mahoro_common::{
    metadata::{Metadata, Network},
    notes,
};
use tokio::time::Instant;

use super::balance::destination_key;
use super::chain::{Identity, Scheduler, probing};
use super::feedback::{self, Outcome};
use super::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, GroupMembers, GroupMeta,
    ProxyAdapter, ProxyInfo, ProxySnapshot, ProxyType, TrackedDatagram, TrackedStream,
};

const SITES: usize = if cfg!(feature = "low-memory") {
    128
} else {
    512
};
const SITE_NODES: usize = 16;
const SAMPLE_AGE: Duration = Duration::from_secs(120);
const FAILURE_WINDOW: Duration = Duration::from_secs(15);
const HOLD: Duration = Duration::from_secs(1);
const EJECT: Duration = Duration::from_secs(3);

type Member = Arc<dyn ProxyAdapter>;

struct Candidate {
    node: Member,
    probe_ms: u32,
    alive: bool,
}

struct Sample {
    node: Identity,
    at: Instant,
    latency: Option<u32>,
    failures: u8,
    until: Option<Instant>,
}

impl Sample {
    fn new(node: &Member, at: Instant) -> Self {
        Self {
            node: Identity::of(node),
            at,
            latency: None,
            failures: 0,
            until: None,
        }
    }

    fn update(&mut self, now: Instant, ms: Option<u32>) {
        if let Some(value) = ms {
            self.latency = Some(
                self.latency
                    .filter(|_| now.duration_since(self.at) < SAMPLE_AGE)
                    .map_or(value, |old| (old * 3 + value) / 4),
            );
        }
        self.at = now;
    }

    fn score(&self, now: Instant, baseline: u32) -> u32 {
        let Some(measured) = self.latency else {
            return baseline;
        };
        let age = now
            .saturating_duration_since(self.at)
            .as_secs()
            .min(SAMPLE_AGE.as_secs()) as u32;
        let total = SAMPLE_AGE.as_secs() as u32;
        (measured * (total - age) + baseline * age) / total
    }
}

#[derive(Default)]
struct Site {
    affinity: Option<(Identity, Instant)>,
    observations: Vec<Sample>,
}

struct State {
    sites: LruCache<String, Site>,
    nodes: Vec<Sample>,
    fixed: Option<String>,
    next_probe: Option<Instant>,
    reason: &'static str,
}

struct Decision<'a> {
    winner: &'a Member,
    reason: &'static str,
}

fn millis(duration: Duration) -> u32 {
    duration.as_millis().min(60_000) as u32
}

fn touch<'a>(
    samples: &'a mut Vec<Sample>,
    limit: usize,
    node: &Member,
    now: Instant,
) -> &'a mut Sample {
    let sample = if let Some(index) = samples.iter().position(|s| s.node.matches(node)) {
        samples.remove(index)
    } else {
        if samples.len() == limit {
            samples.remove(0);
        }
        Sample::new(node, now)
    };
    samples.push(sample);
    samples.last_mut().unwrap()
}

impl State {
    fn new(selected: Option<&str>) -> Self {
        Self {
            sites: LruCache::new(NonZeroUsize::new(SITES).unwrap()),
            nodes: Vec::new(),
            fixed: selected.filter(|s| !s.is_empty()).map(str::to_owned),
            next_probe: None,
            reason: "cold-start",
        }
    }

    // The caller, never this state machine, starts the provider probes. Never
    // probe the user's site or trigger an unbounded burst from concurrent dials.
    fn probe_unavailable(&mut self, now: Instant) -> bool {
        if self.fixed.is_some() || self.next_probe.is_some_and(|at| now < at) {
            return false;
        }
        self.next_probe = Some(now + FAILURE_WINDOW);
        true
    }

    /// Side-effect-free decision over a single membership and clock snapshot.
    fn choose<'a>(
        &self,
        candidates: &'a [Candidate],
        key: &str,
        now: Instant,
        tolerance: u16,
    ) -> Option<Decision<'a>> {
        if let Some(fixed) = &self.fixed {
            return candidates
                .iter()
                .find(|c| c.node.name() == fixed)
                .map(|c| Decision {
                    winner: &c.node,
                    reason: "pinned",
                });
        }
        let site = self.sites.peek(key);
        let mut best = None;
        let mut incumbent = None;
        let mut avoided = false;
        for candidate in candidates.iter().filter(|c| c.alive) {
            let node = &candidate.node;
            let observation =
                site.and_then(|s| s.observations.iter().find(|s| s.node.matches(node)));
            if observation
                .and_then(|s| s.until)
                .is_some_and(|until| now < until)
            {
                avoided = true;
                continue;
            }
            let dial = self
                .nodes
                .iter()
                .find(|s| s.node.matches(node))
                .map_or(0, |s| s.score(now, 0).min(200));
            let baseline = candidate.probe_ms + dial / 4;
            let score =
                observation.map_or(baseline, |s| (3 * s.score(now, baseline) + baseline) / 4);
            if let Some((previous, switched)) = site.and_then(|s| s.affinity.as_ref())
                && previous.matches(node)
            {
                incumbent = Some((node, score, *switched));
            }
            if best.is_none_or(|(_, current)| score < current) {
                best = Some((node, score));
            }
        }
        let (winner, score) = best?;
        if let Some((previous, old, switched)) = incumbent {
            let margin = u32::from(tolerance).max(8).max((old / 5).min(80));
            if now.duration_since(switched) < HOLD || old <= score + margin {
                return Some(Decision {
                    winner: previous,
                    reason: if avoided {
                        "site-ejection"
                    } else {
                        "site-affinity"
                    },
                });
            }
        }
        let reason = if avoided {
            "site-ejection"
        } else if site.is_none() {
            "probe-order"
        } else {
            "site-latency"
        };
        Some(Decision { winner, reason })
    }

    fn record(
        &mut self,
        key: String,
        node: &Member,
        now: Instant,
        dial: Duration,
        outcome: Outcome,
    ) {
        if key.is_empty() {
            return;
        }
        if outcome.success() {
            // Only completed connections inform global dial cost. A failure to
            // reach a single destination is never a global node ejection.
            touch(&mut self.nodes, 128, node, now).update(now, Some(millis(dial)));
        }
        let site = self.sites.get_or_insert_mut(key, Site::default);
        let sample = touch(&mut site.observations, SITE_NODES, node, now);
        if let Outcome::Reply(response) = outcome {
            sample.failures = 0;
            sample.until = None;
            sample.update(now, response.map(|d| millis(dial.saturating_add(d))));
            if site
                .affinity
                .as_ref()
                .is_none_or(|(id, _)| !id.matches(node))
            {
                site.affinity = Some((Identity::of(node), now));
            }
        } else {
            if now.duration_since(sample.at) > FAILURE_WINDOW {
                sample.failures = 0;
            }
            sample.failures = sample.failures.saturating_add(1);
            sample.at = now;
            if sample.failures >= 2 {
                sample.until = Some(now + EJECT);
                sample.latency = None;
            }
        }
    }
}

pub(super) struct SmartGroup {
    name: String,
    members: GroupMembers,
    state: Arc<Mutex<State>>,
    tolerance: u16,
    timeout: Duration,
    delays: DelayStore,
    meta: GroupMeta,
}

impl SmartGroup {
    pub(super) fn new(
        name: String,
        members: GroupMembers,
        selected: Option<&str>,
        tolerance: u16,
        timeout: Duration,
        meta: GroupMeta,
    ) -> Self {
        Self {
            name,
            members,
            state: Arc::new(Mutex::new(State::new(selected))),
            tolerance,
            timeout,
            delays: DelayStore::new(),
            meta,
        }
    }

    fn configured(&self) -> ProxySnapshot {
        let members = self.members.members();
        if Arc::ptr_eq(&members, &self.members.fallback) {
            ProxySnapshot::default()
        } else {
            members
        }
    }

    fn choose(&self, site: &str, udp: bool, publish: bool) -> Option<Member> {
        if udp && self.members.disable_udp {
            return None;
        }
        let url = &self.members.test_url;
        let candidates: Vec<_> = self
            .configured()
            .iter()
            .filter(|p| !udp || p.support_udp())
            .map(|node| {
                let delay = node
                    .delay_store()
                    .and_then(|s| s.last_delay_for_url(url))
                    .filter(|&d| d != 0);
                Candidate {
                    node: node.clone(),
                    probe_ms: u32::from(delay.unwrap_or(300)),
                    alive: node.alive_for_url(url),
                }
            })
            .collect();
        let mut state = self.state.lock().unwrap();
        let decision = state.choose(&candidates, site, Instant::now(), self.tolerance);
        if publish {
            state.reason = decision.as_ref().map_or("no-eligible-member", |d| d.reason);
            notes::mark("smart", state.reason);
        }
        decision.map(|d| d.winner.clone())
    }

    fn selected(&self, metadata: &Metadata) -> Option<Member> {
        let udp = metadata.network == Network::Udp;
        if udp {
            self.choose("", true, false)
        } else {
            self.choose(&destination_key(metadata), false, false)
        }
    }

    fn unavailable() -> io::Error {
        io::Error::new(io::ErrorKind::HostUnreachable, "no eligible Smart member")
    }

    async fn dial(&self, metadata: &Metadata, ctx: &DialContext) -> io::Result<TrackedStream> {
        self.members.touch();
        let probe = probing();
        let key = if probe {
            Cow::Borrowed("")
        } else {
            destination_key(metadata)
        };
        let Some(node) = self.choose(&key, false, !probe) else {
            if !probe
                && let Some(checks) = self.members.dial_failures()
                && self.state.lock().unwrap().probe_unavailable(Instant::now())
            {
                notes::mark("smart", "recheck-providers");
                checks.recheck(ctx);
            }
            return Err(Self::unavailable());
        };
        super::record_member(self, node.as_ref());
        let start = Instant::now();
        let result = tokio::time::timeout(self.timeout, node.dial_tracked(metadata, ctx))
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        let dial_time = start.elapsed();
        let mut dial = match result {
            Ok(dial) => dial,
            Err(error) => {
                if !probe && error.kind() != io::ErrorKind::Interrupted {
                    let event = if error.kind() == io::ErrorKind::TimedOut {
                        Outcome::Timeout
                    } else {
                        Outcome::Dial
                    };
                    self.state.lock().unwrap().record(
                        key.into_owned(),
                        &node,
                        Instant::now(),
                        dial_time,
                        event,
                    );
                }
                return Err(error);
            }
        };
        if !probe && !key.is_empty() {
            let state = self.state.clone();
            let key = key.into_owned();
            dial.stream = feedback::observe(dial.stream, move |event| {
                state
                    .lock()
                    .unwrap()
                    .record(key, &node, Instant::now(), dial_time, event);
            });
        }
        dial.append(self);
        Ok(dial)
    }
}

impl ProxyAdapter for SmartGroup {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::Smart
    }
    fn scheduler(&self) -> Option<Scheduler<'_>> {
        let mut scheduler = self.members.scheduler()?;
        scheduler.reason = Some(self.state.lock().unwrap().reason);
        Some(scheduler)
    }
    fn support_udp(&self) -> bool {
        // Capability, not transient health: a temporary outage must not make
        // the rule matcher fall through to a less restrictive route.
        !self.members.disable_udp && self.configured().iter().any(|p| p.support_udp())
    }
    fn is_l3_protocol(&self, metadata: &Metadata) -> bool {
        self.selected(metadata)
            .is_some_and(|p| p.is_l3_protocol(metadata))
    }
    fn unwrap_member(&self, metadata: &Metadata) -> Option<Member> {
        self.selected(metadata)
    }
    fn members(&self) -> Option<ProxySnapshot> {
        Some(self.configured())
    }
    fn test_url(&self) -> Option<&str> {
        Some(&self.members.test_url)
    }
    fn chain(&self, metadata: &Metadata) -> Vec<String> {
        let mut chain = self
            .selected(metadata)
            .map(|p| p.chain(metadata))
            .unwrap_or_default();
        chain.push(self.name.clone());
        chain
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move { Ok(self.dial(metadata, ctx).await?.stream) })
    }
    fn dial_tracked<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedStream>> {
        Box::pin(self.dial(metadata, ctx))
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let node = self
                .choose("", true, !probing())
                .ok_or_else(Self::unavailable)?;
            self.members
                .dial_datagram(self, || node, metadata, ctx)
                .await
        })
    }
    fn record_delay(&self, delay: u16) {
        self.delays.push(delay);
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
    fn alive(&self) -> bool {
        self.choose("", false, false).is_some()
    }
    fn now(&self) -> Option<String> {
        self.choose("", false, false).map(|n| n.name().to_owned())
    }
    fn all(&self) -> Option<Vec<String>> {
        Some(
            self.configured()
                .iter()
                .map(|p| p.name().to_owned())
                .collect(),
        )
    }
    fn select(&self, name: &str) -> Result<(), String> {
        if !name.is_empty() && !self.configured().iter().any(|p| p.name() == name) {
            return Err("proxy not exist".into());
        }
        self.state.lock().unwrap().fixed = (!name.is_empty()).then(|| name.to_owned());
        Ok(())
    }
    #[cfg(feature = "embed")]
    fn restore_selection(&self, name: &str) -> Result<(), String> {
        self.state.lock().unwrap().fixed = (!name.is_empty()).then(|| name.to_owned());
        Ok(())
    }
    fn fixed(&self) -> Option<String> {
        Some(self.state.lock().unwrap().fixed.clone().unwrap_or_default())
    }
    fn info(&self) -> ProxyInfo {
        let now = self.now();
        ProxyInfo {
            name: self.name.clone(),
            proxy_type: ProxyType::Smart,
            udp: self.support_udp(),
            tfo: false,
            mptcp: false,
            xudp: false,
            smux: false,
            uot: false,
            alive: now.is_some(),
            history: self.delay_history(),
            now,
            all: self.all(),
            hidden: self.meta.hidden,
            icon: self.meta.icon.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::DirectAdapter;

    fn candidate(probe_ms: u32) -> Candidate {
        Candidate {
            node: Arc::new(DirectAdapter::new()),
            probe_ms,
            alive: true,
        }
    }

    fn winner(state: &State, members: &[Candidate], key: &str, now: Instant) -> Option<usize> {
        let choice = state.choose(members, key, now, 0)?;
        members
            .iter()
            .position(|c| Arc::ptr_eq(&c.node, choice.winner))
    }

    #[test]
    fn opposite_site_preferences_survive_jitter_reorder_and_then_decay() {
        let now = Instant::now();
        let mut members = [candidate(10), candidate(12)];
        let mut state = State::new(None);
        for (site, times) in [("one", [5, 90]), ("two", [90, 5])] {
            for (node, ms) in members.iter().zip(times) {
                state.record(
                    site.into(),
                    &node.node,
                    now,
                    Duration::from_millis(1),
                    Outcome::Reply(Some(Duration::from_millis(ms))),
                );
            }
        }
        for n in 1..=25 {
            let later = now + Duration::from_secs(n);
            members[0].probe_ms = 10 + n as u32 + n as u32 % 3;
            members[1].probe_ms = 11 + n as u32;
            assert_eq!(winner(&state, &members, "one", later), Some(0));
            assert_eq!(winner(&state, &members, "two", later), Some(1));
        }
        members.swap(0, 1);
        assert_eq!(winner(&state, &members, "one", now + HOLD), Some(1));
        assert_eq!(winner(&state, &members, "two", now + HOLD), Some(0));
        members[0].probe_ms = 200;
        assert_eq!(winner(&state, &members, "two", now + SAMPLE_AGE), Some(1));
        assert_eq!(winner(&state, &members[..1], "one", now + HOLD), Some(0));
    }

    #[test]
    fn timeouts_and_ejections_are_local_and_provider_identity_is_not_a_name() {
        let now = Instant::now();
        let mut members = [candidate(5), candidate(30)];
        let mut state = State::new(None);
        for (i, c) in members.iter().enumerate() {
            state.record("one".into(), &c.node, now, Duration::ZERO, Outcome::Timeout);
            assert_eq!(winner(&state, &members, "one", now), Some(i));
            state.record("one".into(), &c.node, now, Duration::ZERO, Outcome::NoReply);
            assert_eq!(winner(&state, &members, "two", now), Some(0));
        }
        assert_eq!(winner(&state, &members, "one", now), None);
        assert_eq!(winner(&state, &members, "one", now + EJECT), Some(0));
        members[1] = candidate(30);
        assert_eq!(winner(&state, &members, "one", now), Some(1));
        members[1].alive = false;
        assert_eq!(winner(&state, &members, "one", now), None);
        let mut fixed = State::new(Some("absent"));
        assert_eq!(winner(&fixed, &members, "one", now), None);
        fixed.fixed = Some(members[0].node.name().to_owned());
        assert_eq!(winner(&fixed, &members, "one", now), Some(0));
    }

    #[test]
    fn missing_members_schedule_one_bounded_provider_check_without_overriding_a_pin() {
        let now = Instant::now();
        let mut state = State::new(None);
        assert!(state.probe_unavailable(now));
        assert!(!state.probe_unavailable(now));
        assert!(!state.probe_unavailable(now + EJECT));
        assert!(state.probe_unavailable(now + FAILURE_WINDOW));
        state.fixed = Some("manual".into());
        assert!(!state.probe_unavailable(now + FAILURE_WINDOW * 2));
    }

    #[test]
    fn planning_does_not_insert_sites_and_oldest_feedback_is_evicted() {
        let nodes = [candidate(2), candidate(15)];
        let now = Instant::now();
        let mut state = State::new(None);
        for i in 0..=SITES {
            state.record(
                i.to_string(),
                &nodes[0].node,
                now,
                Duration::ZERO,
                Outcome::NoReply,
            );
            state.record(
                i.to_string(),
                &nodes[0].node,
                now,
                Duration::ZERO,
                Outcome::Dial,
            );
        }
        assert_eq!(winner(&state, &nodes, "0", now), Some(0));
        assert_eq!(winner(&state, &nodes, "1", now), Some(1));
        assert_eq!(winner(&state, &nodes, "preview", now), Some(0));
        assert_eq!(winner(&state, &nodes, "1", now), Some(1));
    }
}
