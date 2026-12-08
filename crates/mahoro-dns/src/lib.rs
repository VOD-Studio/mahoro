//! Policy-driven DNS resolver (UDP/TCP/DoT/DoH/DoQ/DoH3), FakeIP pool, and hosts table.

pub mod fakeip;
pub mod fallback;
pub mod hosts;
pub mod resolver;
pub mod server;
mod wire_cache;
