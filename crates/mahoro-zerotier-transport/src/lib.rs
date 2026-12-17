// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Physical datagrams and TCP fallback for an embedded ZeroTier leaf node.
mod config;
mod dialer;
mod scope;
pub mod tcpfallback;
mod transport;

pub use config::{
    Config, Interface, InterfaceProvider, LogFunc, LogLevel, TcpFallbackMode, relay_address,
};
pub use dialer::{Datagram, Dialer, NetDialer, Node, Stream};
pub use scope::path_scope;
pub use tcpfallback::DEFAULT_RELAY as DEFAULT_TCP_FALLBACK_RELAY;
pub use transport::Transport;

/// The node protocol allows up to seven default-sized physical packets.
pub const MAX_PACKET_SIZE: usize = 7 * 1432;
/// The packet has no learned local socket, as on a relay or connected UDP path.
pub const ANY_LOCAL_SOCKET: i64 = -1;

fn lock<T>(state: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
