//! Wire transports used by Hysteria 1.

mod client;
mod datagrams;
#[cfg(all(
    feature = "proto-faketcp",
    any(target_os = "linux", target_os = "android")
))]
pub mod faketcp;
pub mod hopping;
pub mod obfs;
pub mod udp;
mod wechat;

pub use client::{Session, Stream};
pub use datagrams::Association;

/// Targets on which the reference enables Hysteria path MTU discovery by default.
pub const PATH_MTU_DISCOVERY_AVAILABLE: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_os = "windows",
    target_os = "macos",
    target_os = "ios",
));

#[cfg(test)]
pub(crate) mod test_peer;
