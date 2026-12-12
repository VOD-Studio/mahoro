//! Outbound proxy adapters, proxy groups, and dynamic proxy providers.

pub mod adapter;
pub mod group;
pub mod outbound;
pub mod provider;

/// Whether named native Tailscale adapters can be built on this platform.
pub const TAILSCALE_ENABLED: bool = cfg!(all(target_os = "linux", feature = "proto-tailscale"));

/// Whether this build supports the explicitly pinned SSH outbound.
pub const SSH_ENABLED: bool = cfg!(feature = "proto-ssh");

/// Returns enabled outbound compile-time feature tags (aligned with mihomo build tags).
#[must_use]
pub fn feature_tags() -> Vec<&'static str> {
    let mut tags = mahoro_transport::feature_tags();
    if !cfg!(feature = "proto-easytier") {
        tags.push("no_easytier");
    }
    if !TAILSCALE_ENABLED {
        tags.push("no_tailscale");
    }
    if !cfg!(feature = "proto-zerotier") {
        tags.push("no_zerotier");
    }
    tags
}
