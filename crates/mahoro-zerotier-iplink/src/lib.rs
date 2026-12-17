// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! IP-to-Ethernet translation for a single ZeroTier network.

mod address;

pub use address::{
    Mac, address_from_rfc4193, address_from_six_plane, rfc4193_address, six_plane_address,
};

mod groups;
mod link;
mod ndp;
mod neighbors;
mod packet;
mod route;

pub use groups::MulticastGroup;
use groups::Subscriptions;
pub use route::{
    DEFAULT_MTU, ENABLE_BROADCAST, ENABLE_NDP_EMULATION, LinkConfig, MAX_MTU, MIN_MTU, NetworkRoute,
};
use std::net::IpAddr;
use std::sync::Arc;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const NOT_CONFIGURED: &str = "ZeroTier IP link is not configured";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Frame {
    pub network_id: u64,
    pub source: Mac,
    pub destination: Mac,
    pub ether_type: u16,
    pub payload: Vec<u8>,
}

/// Synchronous node actions within a single link transaction. A node that
/// has no multicast subscription API can use the two default methods.
pub trait FrameSender {
    fn send_frame(&mut self, frame: Frame) -> Result<(), String>;

    fn subscribe_multicast(
        &mut self,
        _network_id: u64,
        _group: MulticastGroup,
    ) -> Result<(), String> {
        Ok(())
    }

    fn unsubscribe_multicast(
        &mut self,
        _network_id: u64,
        _group: MulticastGroup,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// Immutable view of one successfully applied network configuration.
/// A later update or rollback cannot change a snapshot held by a dialer.
#[derive(Clone, Debug)]
pub struct RouteTable(Arc<LinkConfig>);

impl RouteTable {
    /// Validate a controller configuration without opening a link or
    /// subscribing to any multicast groups.
    pub fn new(config: &LinkConfig) -> Result<Self, String> {
        if config.network_id == 0 {
            return Err("invalid ZeroTier network ID".into());
        }
        config.normalize(config.network_id).map(Arc::new).map(Self)
    }

    pub fn config(&self) -> &LinkConfig {
        &self.0
    }

    pub fn source_for(&self, destination: IpAddr) -> Result<IpAddr, String> {
        self.0.source_for(destination)
    }

    pub fn validate_destination(&self, destination: IpAddr) -> Result<(), String> {
        self.source_for(destination).map(|_| ())
    }
}

/// Managed configuration changes and packet transactions take exclusive
/// access to this link. Read-only route checks can run concurrently.
pub struct Link {
    network_id: u64,
    mac: Mac,
    config: Option<Arc<LinkConfig>>,
    groups: Subscriptions,
    neighbors: neighbors::Neighbors,
}

impl Link {
    pub fn new(network_id: u64, address: u64) -> Result<Self, String> {
        if network_id == 0 {
            return Err("invalid ZeroTier network ID".into());
        }
        Ok(Self {
            network_id,
            mac: Mac::for_address(address, network_id),
            config: None,
            groups: Subscriptions::default(),
            neighbors: neighbors::Neighbors::default(),
        })
    }

    pub fn mac(&self) -> Mac {
        self.mac
    }

    pub fn config(&self) -> Result<&LinkConfig, String> {
        self.config.as_deref().ok_or_else(|| NOT_CONFIGURED.into())
    }

    /// Snapshot the active controller routes without locking the link while
    /// a caller validates a dial destination.
    pub fn route_table(&self) -> Result<RouteTable, String> {
        self.config
            .clone()
            .map(RouteTable)
            .ok_or_else(|| NOT_CONFIGURED.into())
    }

    pub fn apply_network_config(
        &mut self,
        config: &LinkConfig,
        sender: &mut impl FrameSender,
    ) -> Result<(), String> {
        let next = config.normalize(self.network_id)?;
        let interface_changed = self
            .config
            .as_ref()
            .is_some_and(|old| old.mtu != next.mtu || !same_members(&old.assigned, &next.assigned));
        self.groups
            .configure(self.network_id, &next.assigned, interface_changed, sender)?;
        if interface_changed
            || self
                .config
                .as_ref()
                .is_none_or(|old| !same_members(&old.routes, &next.routes))
        {
            self.neighbors = neighbors::Neighbors::default();
        }
        self.config = Some(Arc::new(next));
        Ok(())
    }

    pub fn source_for(&self, destination: IpAddr) -> Result<IpAddr, String> {
        self.config()?.source_for(destination)
    }

    pub fn validate_destination(&self, destination: IpAddr) -> Result<(), String> {
        self.source_for(destination).map(|_| ())
    }
}

// Changes in controller order alone do not invalidate learned mappings.
fn same_members<T: Ord + Copy>(a: &[T], b: &[T]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if a == b {
        return true;
    }
    let (mut left, mut right) = (a.to_vec(), b.to_vec());
    left.sort_unstable();
    right.sort_unstable();
    left == right
}
