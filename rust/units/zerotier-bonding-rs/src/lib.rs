// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! ZeroTier multipath bonding. The embedding node owns the clock and wire I/O.

mod flow;
mod options;
pub use flow::{NO_FLOW_ID, frame_flow_id, packet_flow_id, packet_network_id};
pub use options::{Link, LinkMode, LinkSelectMethod, Options, Policy, Quality};

mod bond;
pub use bond::{Bond, MAX_PEER_PATHS, PATH_ACTIVE, PATH_EXPIRATION, PathKey, PathState, Selection};
