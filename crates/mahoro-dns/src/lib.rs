//! Policy-driven DNS resolver (UDP/TCP/DoT/DoH/DoQ/DoH3), FakeIP pool, and hosts table.

mod dhcp;
mod doh;
mod doh3;
mod doq;
mod dot;
#[cfg(feature = "embed")]
mod embed;
pub mod fakeip;
pub mod fallback;
pub mod hosts;
mod picker;
pub mod policy;
mod quic_socket;
pub mod resolver;
pub mod server;
mod system;

#[cfg(feature = "embed")]
pub use embed::{SystemDnsProvider, set_system_dns_provider, system_dns_provider};
pub use system::SystemDnsBlacklist;
#[cfg(all(target_os = "android", feature = "android-cmfa"))]
pub use system::update_system_dns;
pub mod upstream;
mod wire_cache;

pub use wire_cache::WireCache;
