//! Hysteria 2 Realm UDP address discovery and peer connectivity checks.

mod punch;
mod stun;

pub use punch::{PunchMetadata, PunchResult, PunchType, punch};
pub use stun::{discover, resolve_stun_servers};

#[cfg(test)]
mod tests;
