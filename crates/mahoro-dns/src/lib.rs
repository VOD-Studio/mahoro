//! Policy-driven DNS resolver (UDP/TCP/DoT/DoH/DoQ/DoH3), FakeIP pool, and hosts table.

mod dhcp;
mod doh;
mod doh3;
mod doq;
mod dot;
pub mod fakeip;
pub mod fallback;
pub mod hosts;
mod picker;
pub mod policy;
mod quic_socket;
pub mod resolver;
pub mod server;
mod system;

pub use system::SystemDnsBlacklist;
pub mod upstream;
mod wire_cache;

pub use wire_cache::WireCache;
