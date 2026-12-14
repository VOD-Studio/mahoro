// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Link-level multicast groups and transactional subscription changes.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{FrameSender, Mac};
use ipnet::IpNet;

pub(super) const MAX_GROUPS: usize = 4096;

#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MulticastGroup {
    pub mac: Mac,
    pub adi: u32,
}

pub(super) fn valid_ipv6_group(addr: Ipv6Addr) -> bool {
    let flags_scope = addr.octets()[1];
    let scope = flags_scope & 15;
    addr.is_multicast() && !matches!(scope, 0 | 15) && matches!(flags_scope >> 4, 0 | 1 | 3 | 7)
}

pub(super) fn solicited_node(addr: Ipv6Addr) -> Ipv6Addr {
    Ipv6Addr::from_bits(0xff02_0000_0000_0000_0000_0001_ff00_0000 | (addr.to_bits() & 0xff_ffff))
}

impl MulticastGroup {
    pub(super) fn from_ip(address: IpAddr) -> Option<Self> {
        let mac = match address.to_canonical() {
            IpAddr::V4(addr) if addr.is_multicast() => {
                Mac(0x0100_5e00_0000 | u64::from(addr.to_bits() & 0x7f_ffff))
            }
            IpAddr::V6(addr) if valid_ipv6_group(addr) && addr.octets()[1] & 15 > 1 => {
                Mac(0x3333_0000_0000 | u64::from(addr.to_bits() as u32))
            }
            _ => return None,
        };
        Some(Self { mac, adi: 0 })
    }
}

fn automatic(assigned: &[IpNet]) -> BTreeSet<MulticastGroup> {
    let mut groups = BTreeSet::new();
    for prefix in assigned {
        match prefix.addr() {
            IpAddr::V4(_) => {
                groups.extend(MulticastGroup::from_ip(Ipv4Addr::new(224, 0, 0, 1).into()))
            }
            IpAddr::V6(addr) => {
                groups.extend(MulticastGroup::from_ip(
                    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1).into(),
                ));
                groups.extend(MulticastGroup::from_ip(solicited_node(addr).into()));
            }
        }
    }
    groups
}

#[derive(Default)]
pub(super) struct Subscriptions {
    automatic: BTreeSet<MulticastGroup>,
    active: BTreeSet<MulticastGroup>,
    dirty: bool,
}

impl Subscriptions {
    pub(super) fn configure(
        &mut self,
        network_id: u64,
        assigned: &[IpNet],
        sender: &mut impl FrameSender,
    ) -> Result<(), String> {
        let previous = std::mem::replace(&mut self.automatic, automatic(assigned));
        // A node can lose its multicast state during a controller update.
        // Reassert every subscription even when the addresses are unchanged.
        if let Err(mut error) = self.sync(network_id, true, sender) {
            self.automatic = previous;
            if let Err(rollback) = self.sync(network_id, false, sender) {
                error.push('\n');
                error.push_str(&rollback);
            }
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn retry(
        &mut self,
        network_id: u64,
        sender: &mut impl FrameSender,
    ) -> Result<(), String> {
        if self.dirty {
            self.sync(network_id, false, sender)
        } else {
            Ok(())
        }
    }

    fn sync(
        &mut self,
        network_id: u64,
        refresh: bool,
        sender: &mut impl FrameSender,
    ) -> Result<(), String> {
        let desired = &self.automatic;
        if desired.len() > MAX_GROUPS {
            self.dirty = true;
            return Err("too many ZeroTier IP multicast groups".into());
        }
        // Track the successful operations even on partial failure, so
        // retries and rollback touch only subscriptions that need changes.
        let mut errors = Vec::new();
        self.active.retain(|group| {
            if desired.contains(group) {
                return true;
            }
            if let Err(error) = sender.unsubscribe_multicast(network_id, *group) {
                errors.push(error);
                true
            } else {
                false
            }
        });
        for &group in desired {
            if !refresh && self.active.contains(&group) {
                continue;
            }
            match sender.subscribe_multicast(network_id, group) {
                Ok(()) => {
                    self.active.insert(group);
                }
                Err(error) => {
                    self.active.remove(&group);
                    errors.push(error);
                }
            }
        }
        self.dirty = !errors.is_empty();
        if self.dirty {
            Err(errors.join("\n"))
        } else {
            Ok(())
        }
    }
}
