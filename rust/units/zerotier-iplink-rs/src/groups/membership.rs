// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Track IP memberships and translate them into group-only Ethernet subscriptions.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use super::{MAX_GROUPS, MulticastGroup, Subscriptions};
use crate::FrameSender;

pub(super) const MAX_SOURCES: usize = 4096;

/// A complete INCLUDE set becomes inactive when its last source is removed.
/// A split or truncated set remains active until an explicit leave.
pub(super) struct Filter {
    exclude: bool,
    incomplete: bool,
    sources: HashSet<IpAddr>,
    last_report: Instant,
    pub(super) deadline: Option<Instant>,
}

impl Filter {
    fn new(now: Instant) -> Self {
        Self {
            exclude: false,
            incomplete: false,
            sources: HashSet::new(),
            last_report: now,
            deadline: None,
        }
    }

    fn add(&mut self, sources: Vec<IpAddr>) {
        for source in sources {
            if self.sources.len() >= MAX_SOURCES && !self.sources.contains(&source) {
                self.incomplete = true;
                break;
            }
            self.sources.insert(source);
        }
    }

    fn apply(&mut self, kind: u8, sources: Vec<IpAddr>, now: Instant) -> bool {
        self.last_report = now;
        self.deadline = None;
        match kind {
            1 | 3 if sources.is_empty() => return false,
            1 | 3 => {
                // A current-state report may continue a snapshot from an
                // earlier packet. A mode change starts a fresh snapshot.
                if kind == 3 || !self.incomplete {
                    self.sources.clear();
                }
                self.exclude = false;
                self.incomplete = true;
                self.add(sources);
            }
            2 | 4 => {
                self.exclude = true;
                self.incomplete = false;
                self.sources = HashSet::new();
            }
            5 if !self.exclude => self.add(sources),
            6 if !self.exclude => {
                for source in sources {
                    self.sources.remove(&source);
                }
            }
            _ => {}
        }
        self.exclude || self.incomplete || !self.sources.is_empty()
    }
}

pub(super) struct Record {
    pub group: IpAddr,
    pub kind: u8,
    pub sources: Vec<IpAddr>,
}

impl Record {
    pub(super) fn legacy(group: IpAddr, joined: bool) -> Self {
        Self {
            group,
            kind: if joined { 2 } else { 3 },
            sources: Vec::new(),
        }
    }
}

impl Subscriptions {
    pub(super) fn observe_query(&mut self, v6: bool, now: Instant, interval: Duration) {
        let deadline = now + interval;
        for (group, filter) in &mut self.reported {
            if group.is_ipv6() == v6 && filter.last_report <= now {
                // Repeated queries cannot keep a silent membership alive.
                filter.deadline = Some(
                    filter
                        .deadline
                        .map_or(deadline, |previous| deadline.min(previous)),
                );
            }
        }
    }

    pub(super) fn accepts(&self, destination: IpAddr) -> bool {
        self.automatic.contains(&destination) || self.reported.contains_key(&destination)
    }

    pub(super) fn report(
        &mut self,
        network_id: u64,
        records: Vec<Record>,
        now: Instant,
        sender: &mut impl FrameSender,
    ) {
        if records.is_empty() {
            return;
        }
        // Distinct IP groups can share a MAC. Track these counts for the
        // whole batch so a leave releases capacity for subsequent records.
        let mut counts = HashMap::<MulticastGroup, usize>::new();
        for &ip in self.automatic.iter().chain(self.reported.keys()) {
            if let Some(group) = MulticastGroup::from_ip(ip) {
                *counts.entry(group).or_default() += 1;
            }
        }
        for record in records {
            let ip = record.group.to_canonical();
            let Some(group) = MulticastGroup::from_ip(ip) else {
                continue;
            };
            let existed = self.reported.contains_key(&ip);
            if !existed
                && (self.reported.len() >= MAX_GROUPS
                    || counts.len() >= MAX_GROUPS && !counts.contains_key(&group))
            {
                continue;
            }
            let state = self.reported.entry(ip).or_insert_with(|| Filter::new(now));
            let active = state.apply(record.kind, record.sources, now);
            if !active {
                self.reported.remove(&ip);
            }
            if active && !existed {
                *counts.entry(group).or_default() += 1;
            } else if !active
                && existed
                && let Some(count) = counts.get_mut(&group)
            {
                *count -= 1;
                if *count == 0 {
                    counts.remove(&group);
                }
            }
        }
        // Failure retains desired state. The scheduler retries only entries
        // that were not successfully reconciled.
        let _ = self.sync(network_id, false, sender);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Frame;
    use std::net::Ipv4Addr;

    struct Sink;

    impl FrameSender for Sink {
        fn send_frame(&mut self, _: Frame) -> Result<(), String> {
            unreachable!()
        }
    }

    #[test]
    fn a_shared_mac_does_not_consume_the_last_group_slot_twice() {
        let now = Instant::now();
        let mut groups = Subscriptions::default();
        let address = |i: usize| IpAddr::V4(Ipv4Addr::from_bits(0xef00_0000 | i as u32));
        groups.automatic.insert(address(0));
        let joins = (1..=MAX_GROUPS)
            .map(|i| Record::legacy(address(i), true))
            .collect();
        groups.report(1, joins, now, &mut Sink);
        assert_eq!(groups.active.len(), MAX_GROUPS);
        let extra = address(MAX_GROUPS);
        assert!(!groups.accepts(extra));

        let alias = address(1 << 23);
        groups.report(1, vec![Record::legacy(alias, true)], now, &mut Sink);
        assert!(groups.accepts(alias));
        assert_eq!(groups.reported.len(), MAX_GROUPS);
        groups.report(
            1,
            vec![Record::legacy(alias, false), Record::legacy(extra, true)],
            now,
            &mut Sink,
        );
        assert!(!groups.accepts(extra));
        assert!(groups.accepts(address(0)));
        groups.report(
            1,
            vec![
                Record::legacy(address(1), false),
                Record::legacy(extra, true),
            ],
            now,
            &mut Sink,
        );
        assert!(groups.accepts(extra));
        assert_eq!(groups.active.len(), MAX_GROUPS);
    }

    #[test]
    fn a_truncated_source_set_stays_active_until_an_explicit_leave() {
        let now = Instant::now();
        let sources: Vec<_> = (0..MAX_SOURCES)
            .map(|i| IpAddr::V4(Ipv4Addr::from_bits(0x0a00_0001 + i as u32)))
            .collect();
        for overflow in [false, true] {
            let mut filter = Filter::new(now);
            assert!(filter.apply(5, sources.clone(), now));
            assert!(filter.apply(5, vec![sources[0]], now));
            if overflow {
                assert!(filter.apply(5, vec![Ipv4Addr::new(10, 1, 0, 1).into()], now));
            }
            assert_eq!(filter.sources.len(), MAX_SOURCES);
            assert_eq!(filter.apply(6, sources.clone(), now), overflow);
            assert!(!filter.apply(3, vec![], now));
        }
    }
}
