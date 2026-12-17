// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Controller-provided addresses and routes.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

use ipnet::IpNet;

use crate::groups::valid_ipv6_group;

pub const DEFAULT_MTU: u32 = 2800;
pub const MIN_MTU: u32 = 1280;
pub const MAX_MTU: u32 = 10000;
pub const ENABLE_BROADCAST: u64 = 2;
pub const ENABLE_NDP_EMULATION: u64 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct NetworkRoute {
    pub target: IpNet,
    pub via: Option<IpAddr>,
    pub flags: u16,
    pub metric: u16,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LinkConfig {
    pub network_id: u64,
    pub flags: u64,
    pub mtu: u32,
    pub multicast_limit: u32,
    pub assigned: Vec<IpNet>,
    pub routes: Vec<NetworkRoute>,
}

impl LinkConfig {
    pub(super) fn normalize(&self, network_id: u64) -> Result<Self, String> {
        if self.network_id != network_id {
            return Err(format!(
                "ZeroTier network configuration is for {:016x}, want {network_id:016x}",
                self.network_id
            ));
        }
        if self.assigned.is_empty() {
            return Err("ZeroTier controller assigned no managed addresses".into());
        }
        let mut normalized = self.clone();
        let mut seen = HashSet::with_capacity(self.assigned.len());
        for prefix in &self.assigned {
            let addr = prefix.addr().to_canonical();
            if addr.is_unspecified() || addr.is_multicast() {
                return Err(format!("invalid ZeroTier managed address {prefix}"));
            }
        }
        normalized.assigned.retain(|prefix| seen.insert(*prefix));
        normalized.routes.retain_mut(|route| {
            // Even an explicit gateway cannot override an assigned subnet
            // with exactly the same prefix length.
            if normalized.assigned.iter().any(|local| {
                route.target.prefix_len() == local.prefix_len()
                    && route.target.contains(&local.addr())
            }) {
                return false;
            }
            let Some(via) = route.via.map(|ip| ip.to_canonical()) else {
                return true;
            };
            route.via = (!via.is_unspecified()).then_some(via);
            route.via.is_none()
                || (via.is_ipv4() == route.target.addr().is_ipv4()
                    && !via.is_multicast()
                    && !via.is_loopback()
                    && !normalized
                        .assigned
                        .iter()
                        .any(|local| local.addr().to_canonical() == via))
        });
        normalized.mtu = if self.mtu == 0 {
            DEFAULT_MTU
        } else {
            self.mtu.clamp(MIN_MTU, MAX_MTU)
        };
        Ok(normalized)
    }

    /// Prefer the most specific route, then the lowest metric. Preserve
    /// controller order for ties, including the order of local addresses.
    pub(super) fn route_for(&self, destination: IpAddr) -> Result<IpAddr, String> {
        let mut best = None;
        let mut gateway = destination;
        for route in &self.routes {
            if !route.target.contains(&destination) {
                continue;
            }
            let score = (route.target.prefix_len(), std::cmp::Reverse(route.metric));
            if best.is_none_or(|previous| score > previous) {
                best = Some(score);
                gateway = route.via.unwrap_or(destination);
            }
        }
        if self.assigned.iter().any(|prefix| {
            best.is_none_or(|(bits, _)| prefix.prefix_len() > bits) && prefix.contains(&destination)
        }) {
            return Ok(destination);
        }
        best.map(|_| gateway)
            .ok_or_else(|| format!("destination {destination} is outside ZeroTier managed routes"))
    }

    pub(super) fn is_broadcast(&self, destination: IpAddr) -> bool {
        let IpAddr::V4(addr) = destination else {
            return false;
        };
        addr==Ipv4Addr::BROADCAST || self.assigned.iter().any(|prefix| {
            matches!(prefix,IpNet::V4(local) if local.prefix_len()<=30 && local.broadcast()==addr)
        })
    }

    pub(super) fn source_for(&self, destination: IpAddr) -> Result<IpAddr, String> {
        let destination = destination.to_canonical();
        let next_hop = if destination.is_multicast() || self.is_broadcast(destination) {
            if let IpAddr::V6(ip) = destination {
                if !valid_ipv6_group(ip) {
                    return Err("invalid IPv6 multicast destination".into());
                }
                if ip.octets()[1] & 15 == 1 {
                    return Err("IPv6 interface-local multicast cannot leave the host".into());
                }
            } else if !destination.is_multicast() && self.flags & ENABLE_BROADCAST == 0 {
                return Err("ZeroTier network has broadcast disabled".into());
            }
            if self.multicast_limit == 0 {
                return Err("ZeroTier network has multicast disabled".into());
            }
            destination
        } else {
            self.route_for(destination)?
        };
        self.local_address(None, next_hop)
    }

    pub(super) fn local_address(
        &self,
        preferred: Option<IpAddr>,
        target: IpAddr,
    ) -> Result<IpAddr, String> {
        let mut first = None;
        let mut on_link = None;
        for prefix in &self.assigned {
            let addr = prefix.addr();
            if addr.is_ipv4() != target.is_ipv4() {
                continue;
            }
            if Some(addr) == preferred {
                return Ok(addr);
            }
            first.get_or_insert(addr);
            if on_link.is_none() && prefix.contains(&target) {
                on_link = Some(addr);
            }
        }
        on_link.or(first).ok_or_else(|| {
            let family = if target.is_ipv4() { 4 } else { 6 };
            format!("ZeroTier network has no managed IPv{family} address")
        })
    }
}
