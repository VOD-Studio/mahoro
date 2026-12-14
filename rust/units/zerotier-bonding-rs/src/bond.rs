// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One peer's multipath state. Callers supply monotonic timestamps so the
//! embedding node can share its scheduler and physical receive observations.

mod active;
mod negotiation;
mod qos;
mod quality;

use crate::{Link, LinkMode, NO_FLOW_ID, Options, Policy};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::ops::Deref;
use std::time::{Duration, Instant};

pub const PATH_ACTIVE: Duration = Duration::from_secs(19);
pub const PATH_EXPIRATION: Duration = Duration::from_secs(243);
pub const MAX_PEER_PATHS: usize = 64;
const MAX_FLOWS: usize = 64 * 1024;
const OPTIMIZE: Duration = Duration::from_secs(15);
const MAINTENANCE: Duration = Duration::from_millis(100);
const REFRACTORY: Duration = Duration::from_secs(8);
const MAX_REFRACTORY: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PathKey {
    pub local_socket: i64,
    pub endpoint: SocketAddr,
}

#[derive(Clone, Debug, Default)]
pub struct PathState {
    pub last_receive: Option<Instant>,
    pub last_send: Option<Instant>,
    pub last_wire_receive: Option<Instant>,
    pub last_wire_send: Option<Instant>,
    pub last_probe: Option<Instant>,
    pub latency: Duration,
    pub latency_measured: bool,
    pub priority: i32,

    pub bond_latency: Duration,
    timing: qos::Timing,
    pub last_qos_sent: Option<Instant>,
    pub last_qos_receive: Option<Instant>,
    pub jitter: Duration,
    pub loss: f64,
    pub packet_error: f64,
    nominated: Option<Instant>,
    alive_since: Option<Instant>,
    pub eligible_at: Option<Instant>,
    pub alive: bool,
    pub eligible: bool,
    pub avoid: bool,
    pub negotiated: bool,
    pub refractory: Duration,
    pub quality: f64,
    pub capacity: f64,
    pub score: i32,
    pub assigned_flows: u16,
    pub packets_in: u64,
    pub packets_out: u64,
}

impl PathState {
    pub fn new(now: Instant) -> Self {
        Self {
            last_receive: Some(now),
            ..Self::default()
        }
    }

    pub fn wire_age(&self, now: Instant) -> Duration {
        self.last_wire_receive
            .or(self.last_receive)
            .map_or(Duration::from_nanos(i64::MAX as u64), |t| {
                now.saturating_duration_since(t)
            })
    }

    fn refresh(&mut self, now: Instant, allowed: bool, options: &Options, active_backup: bool) {
        if self.nominated.is_none() {
            self.nominated = Some(now);
            self.eligible_at = Some(now);
            self.eligible = true;
        }
        let age = self.wire_age(now);
        let alive = age < options.failover_interval;
        if alive && !self.alive {
            self.alive_since = Some(now);
        }
        self.alive = alive;
        let trial = self
            .nominated
            .is_some_and(|start| now.saturating_duration_since(start) < OPTIMIZE);
        // Summing Go durations past MaxInt64 wraps into a negative interval.
        let down = options.failover_interval + options.down_delay;
        let recent = down.as_nanos() <= i64::MAX as u128 && age < down;
        let stable = self.alive_since.is_some_and(|start| {
            now.checked_duration_since(start)
                .is_some_and(|age| age >= options.up_delay)
        });
        let measured = active_backup
            || self
                .last_qos_receive
                .is_some_and(|at| now.saturating_duration_since(at) < PATH_EXPIRATION);
        let eligible = allowed && (trial || (recent && stable && measured));
        if eligible {
            self.eligible_at = Some(now);
            if self.alive
                && self
                    .alive_since
                    .is_some_and(|start| now.saturating_duration_since(start) >= self.refractory)
            {
                self.refractory = Duration::ZERO;
            }
        } else if self.eligible {
            self.refractory = (REFRACTORY + self.refractory * 2).min(MAX_REFRACTORY);
            self.avoid = true;
        }
        self.eligible = eligible;
    }
}

#[derive(Clone, Copy, Debug)]
struct Flow {
    path: PathKey,
    last_active: Instant,
}

/// The normal single-path result is allocation-free.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Selection {
    None,
    Single(PathKey),
    Broadcast(Vec<PathKey>),
}

impl From<Option<PathKey>> for Selection {
    fn from(path: Option<PathKey>) -> Self {
        path.map_or(Self::None, Self::Single)
    }
}

impl Deref for Selection {
    type Target = [PathKey];
    fn deref(&self) -> &Self::Target {
        match self {
            Self::None => &[],
            Self::Single(path) => std::slice::from_ref(path),
            Self::Broadcast(paths) => paths,
        }
    }
}

#[derive(Debug)]
pub struct Bond {
    pub root: bool,
    pub paths: BTreeMap<PathKey, PathState>,
    policy: Policy,
    options: Options,
    flows: HashMap<i32, Flow>,
    qos_rate: Rate,
    rr_index: u64,
    rr_packets: u64,
    active: Option<PathKey>,
    failover: Vec<PathKey>,
    negotiated: Option<PathKey>,
    negotiation: negotiation::Negotiation,
    last_active_change: Option<Instant>,
    last_maintenance: Option<Instant>,
    bonded: Vec<PathKey>,
    known_path_count: usize,
}

impl Default for Bond {
    fn default() -> Self {
        // INFALLIBLE: the zero configuration selects the validated protocol defaults.
        Self::new(Policy::None, Options::default(), false).expect("protocol defaults")
    }
}

impl Bond {
    pub fn new(policy: Policy, options: Options, root: bool) -> Result<Self, String> {
        if matches!(policy, Policy::Unknown(_)) {
            return Err("invalid ZeroTier bonding policy".into());
        }
        Ok(Self {
            root,
            paths: BTreeMap::new(),
            policy,
            options: options.normalize()?,
            flows: HashMap::new(),
            qos_rate: Rate::default(),
            rr_index: 0,
            rr_packets: 0,
            active: None,
            failover: Vec::new(),
            negotiated: None,
            negotiation: negotiation::Negotiation::default(),
            last_active_change: None,
            last_maintenance: None,
            bonded: Vec::new(),
            known_path_count: 0,
        })
    }

    /// Resolve per-peer overrides independently. An explicit None disables
    /// bonding for this peer even when it is enabled at node level.
    pub fn for_peer(
        &self,
        policy: Option<Policy>,
        options: Option<Options>,
        root: bool,
    ) -> Result<Self, String> {
        if matches!(policy, Some(Policy::Unknown(_))) {
            return Err("invalid ZeroTier peer bonding policy".into());
        }
        Self::new(
            policy.unwrap_or(self.policy),
            options.unwrap_or_else(|| self.options.clone()),
            root,
        )
    }

    pub fn policy(&self) -> Policy {
        self.policy
    }
    pub fn options(&self) -> &Options {
        &self.options
    }
    pub fn bonded(&self) -> &[PathKey] {
        &self.bonded
    }
    pub fn active(&self) -> Option<PathKey> {
        self.active
    }
    pub fn failover(&self) -> &[PathKey] {
        &self.failover
    }
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }
    pub fn flow_path(&self, id: i32) -> Option<PathKey> {
        self.flows.get(&id).map(|f| f.path)
    }
    pub fn invalidate(&mut self) {
        self.last_maintenance = None;
    }

    /// Select the physical destinations. The caller computes the ordinary
    /// best-path fallback, which may point to an upstream relay.
    pub fn select(
        &mut self,
        verb: u8,
        flow_id: i32,
        packet_id: u64,
        now: Instant,
        best: Option<PathKey>,
    ) -> Selection {
        if self.root || self.policy == Policy::None {
            return best.into();
        }
        if self.policy == Policy::Broadcast {
            let mut active = self
                .paths
                .iter()
                .filter_map(|(key, p)| (p.wire_age(now) < PATH_ACTIVE).then_some(*key));
            if !matches!(verb, 6 | 7) {
                return active.next().or(best).into();
            }
            let paths: Vec<_> = active.collect();
            return if paths.is_empty() {
                best.into()
            } else {
                Selection::Broadcast(paths)
            };
        }
        if self
            .last_maintenance
            .is_none_or(|t| now.saturating_duration_since(t) >= MAINTENANCE)
            || self.known_path_count != self.paths.len()
        {
            self.maintain(now);
        }
        let count = self.bonded.len();
        if count == 0 {
            return best.into();
        }
        if self.policy == Policy::ActiveBackup {
            return Selection::Single(
                self.active
                    .filter(|p| self.bonded.contains(p))
                    .unwrap_or(self.bonded[0]),
            );
        }
        if self.policy == Policy::BalanceRoundRobin {
            let run = self.options.packets_per_link.unwrap_or(64) as u64;
            if run != 0 {
                if self.rr_packets >= run {
                    self.rr_packets = 0;
                    self.rr_index = self.rr_index.wrapping_add(1);
                }
                let selected = self.bonded[(self.rr_index % count as u64) as usize];
                self.rr_packets = self.rr_packets.wrapping_add(1);
                return Selection::Single(selected);
            }
        }
        if flow_id == NO_FLOW_ID || self.policy == Policy::BalanceRoundRobin {
            return Selection::Single(self.bonded[(packet_id % count as u64) as usize]);
        }
        if let Some(flow) = self.flows.get_mut(&flow_id)
            && self.bonded.contains(&flow.path)
            && self
                .paths
                .get(&flow.path)
                .is_some_and(|p| self.policy != Policy::BalanceAware || !p.avoid)
        {
            flow.last_active = now;
            return Selection::Single(flow.path);
        }
        if let Some(old) = self.flows.remove(&flow_id) {
            self.unassign(old);
        }
        let selected = if self.policy == Policy::BalanceAware {
            self.aware_path(flow_id)
        } else {
            self.bonded[flow_id as u32 as usize % count]
        };
        self.assign(flow_id, selected, now);
        Selection::Single(selected)
    }

    fn assign(&mut self, id: i32, path: PathKey, now: Instant) {
        if self.flows.len() >= MAX_FLOWS
            && let Some((&oldest, _)) = self.flows.iter().min_by_key(|(_, flow)| flow.last_active)
            && let Some(old) = self.flows.remove(&oldest)
        {
            self.unassign(old);
        }
        if let Some(state) = self.paths.get_mut(&path) {
            state.assigned_flows = state.assigned_flows.wrapping_add(1);
            self.flows.insert(
                id,
                Flow {
                    path,
                    last_active: now,
                },
            );
        }
    }

    fn unassign(&mut self, flow: Flow) {
        if let Some(state) = self.paths.get_mut(&flow.path) {
            state.assigned_flows = state.assigned_flows.saturating_sub(1);
        }
    }

    pub fn expire_flows(&mut self, now: Instant) {
        self.flows.retain(|_, flow| {
            if now.saturating_duration_since(flow.last_active) < PATH_EXPIRATION {
                return true;
            }
            if let Some(path) = self.paths.get_mut(&flow.path) {
                path.assigned_flows = path.assigned_flows.saturating_sub(1);
            }
            false
        });
    }

    pub fn maintain(&mut self, now: Instant) {
        let active_backup = self.policy == Policy::ActiveBackup;
        let mut paths = std::mem::take(&mut self.bonded);
        paths.clear();
        for (&key, state) in &mut self.paths {
            state.refresh(now, self.options.allows(key), &self.options, active_backup);
            if state.eligible {
                paths.push(key);
            }
        }
        if !active_backup {
            self.options.select_links(&mut paths);
        }
        self.estimate_quality(&paths);
        if active_backup {
            self.maintain_active(&mut paths, now);
        }
        self.bonded = paths;
        self.last_maintenance = Some(now);
        self.known_path_count = self.paths.len();
    }

    pub fn probes_due(&mut self, now: Instant) -> Vec<PathKey> {
        if self.root || self.policy == Policy::None {
            return Vec::new();
        }
        let mut probes = Vec::new();
        for (&key, path) in &mut self.paths {
            if !self.options.allows(key) {
                continue;
            }
            let interval = if path.alive {
                self.options.failover_interval / 3
            } else {
                self.options.failover_interval
            };
            if path.wire_age(now) >= interval
                && path
                    .last_probe
                    .is_none_or(|t| now.saturating_duration_since(t) >= interval)
            {
                path.last_probe = Some(now);
                probes.push(key);
            }
        }
        probes
    }
}

impl Options {
    fn configured(&self, key: PathKey) -> Option<&Link> {
        self.links
            .iter()
            .find(|link| link.local_sockets.contains(&key.local_socket))
    }

    pub fn allows(&self, key: PathKey) -> bool {
        self.links.is_empty()
            || self.configured(key).is_some_and(|link| {
                !link.disabled
                    && match link.ip_preference {
                        4 => key.endpoint.is_ipv4(),
                        6 => key.endpoint.is_ipv6(),
                        _ => true,
                    }
            })
    }

    fn preferred(&self, key: PathKey) -> bool {
        match self.configured(key).map(|link| link.ip_preference) {
            Some(4 | 46) => key.endpoint.is_ipv4(),
            Some(6 | 64) => key.endpoint.is_ipv6(),
            _ => true,
        }
    }

    fn primary(&self, key: PathKey) -> bool {
        self.configured(key)
            .is_none_or(|link| link.mode == LinkMode::Primary)
    }

    fn select_links(&self, paths: &mut Vec<PathKey>) {
        // Implicit links each represent one socket. PathKey order has
        // already grouped them and all are primary without a family bias.
        if self.links.is_empty() {
            return;
        }
        let have_primary = paths.iter().any(|&key| self.primary(key));
        let mut links: Vec<(&str, Vec<PathKey>)> = Vec::new();
        for key in paths.drain(..) {
            let Some(link) = self.configured(key) else {
                continue;
            };
            if (link.mode == LinkMode::Primary) != have_primary {
                continue;
            }
            if let Some((_, group)) = links.iter_mut().find(|(name, _)| *name == link.name) {
                group.push(key);
            } else {
                links.push((&link.name, vec![key]));
            }
        }
        for (_, group) in links {
            let any_preferred = group.iter().any(|&key| self.preferred(key));
            paths.extend(
                group
                    .into_iter()
                    .filter(|&key| !any_preferred || self.preferred(key)),
            );
        }
    }
}

// Go time.Sub may be negative for a clock sample taken before a receive.
fn elapsed_ns(now: Instant, earlier: Instant) -> i64 {
    if now >= earlier {
        i64::try_from((now - earlier).as_nanos()).unwrap_or(i64::MAX)
    } else {
        i64::try_from(-((earlier - now).as_nanos() as i128)).unwrap_or(i64::MIN)
    }
}

#[derive(Debug, Default)]
struct Rate {
    last: Option<Instant>,
    count: u16,
}

impl Rate {
    fn accept(&mut self, now: Instant, interval: i64) -> bool {
        self.count = if self
            .last
            .is_some_and(|last| elapsed_ns(now, last) <= interval)
        {
            self.count.wrapping_add(1)
        } else {
            0
        };
        self.last = Some(now);
        usize::from(self.count) < MAX_PEER_PATHS * 2
    }
}
