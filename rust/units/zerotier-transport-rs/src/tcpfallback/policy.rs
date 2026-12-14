// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use super::FRAGMENT_HEADER_SIZE;

pub const FALLBACK_AFTER: Duration = Duration::from_secs(60);
pub const CONNECT_AFTER: Duration = Duration::from_millis(2500);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub relay: bool,
    pub connect: bool,
}

/// Timing state for one transport. A new policy starts inactive.
#[derive(Debug)]
pub struct Policy {
    force: bool,
    started: Option<Instant>,
    last_direct: Option<Instant>,
    last_send: Option<Instant>,
}

impl Policy {
    pub fn new(force: bool) -> Self {
        Self {
            force,
            started: None,
            last_direct: None,
            last_send: None,
        }
    }

    pub fn force(&self) -> bool {
        self.force
    }

    /// Pass `None` when retiring the transport.
    pub fn reset(&mut self, now: Option<Instant>) {
        self.started = now;
        self.last_direct = None;
        self.last_send = None;
    }

    pub fn observe_send(&mut self, now: Instant) -> Decision {
        let previous = self.last_send.replace(now);
        let relay = self.relay_required(now);
        let connect = self.force
            || previous.is_some_and(|previous| {
                let elapsed = now.saturating_duration_since(previous);
                elapsed > CONNECT_AFTER && elapsed < FALLBACK_AFTER
            });
        Decision {
            relay,
            connect: relay && connect,
        }
    }

    pub fn relay_required(&self, now: Instant) -> bool {
        let expired = |at| now.saturating_duration_since(at) > FALLBACK_AFTER;
        self.force || (self.started.is_some_and(expired) && self.last_direct.is_none_or(expired))
    }

    pub fn observe_direct(&mut self, now: Instant) {
        self.last_direct = Some(now);
    }
}

pub fn eligible(remote: SocketAddr, size: usize) -> bool {
    remote.is_ipv4() && direct_evidence(remote, size)
}

pub fn direct_evidence(remote: SocketAddr, size: usize) -> bool {
    size > FRAGMENT_HEADER_SIZE && is_global_physical_address(remote.ip())
}

/// Match the node's physical path scope. IPv6 HE tunnel addresses still
/// count as direct evidence even though the path selector excludes them.
pub fn is_global_physical_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(addr) => !matches!(addr.octets(),
            [0 | 6 | 10 | 11 | 21 | 22 | 25 | 26 | 28..=30 | 51 | 55 | 56 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 168, ..]
            | [192, 0, 2, _]
            | [198, 18..=19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
        ),
        IpAddr::V6(addr) => {
            !addr.is_unspecified()
                && !addr.is_loopback()
                && !addr.is_multicast()
                && !addr.is_unicast_link_local()
                && !addr.is_unique_local()
        }
    }
}
