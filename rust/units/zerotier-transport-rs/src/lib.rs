// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Physical datagrams and TCP fallback for an embedded ZeroTier leaf node.

pub mod tcpfallback;

/// The node protocol allows up to seven default-sized physical packets.
pub const MAX_PACKET_SIZE: usize = 7 * 1432;
