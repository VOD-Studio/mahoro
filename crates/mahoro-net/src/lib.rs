//! Cross-platform dialer, interface binding, routing marks, NAT, process lookup, and protocol sniffer.

pub mod auth;
pub mod datagram_queue;
pub mod dialer;
pub mod interfaces;
pub mod listener;
pub mod loopback;
pub mod memory;
pub mod nat;
pub mod process;
pub mod sniffer;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd"
))]
mod sockopt;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod splice;
mod tcp;
pub mod tcp_brutal;
pub mod transparent;
