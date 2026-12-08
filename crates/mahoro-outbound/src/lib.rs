//! Outbound proxy adapters, proxy groups, and dynamic proxy providers.

pub mod adapter;
pub mod group;
pub mod outbound;
pub mod provider;

/// Returns enabled outbound compile-time feature tags (aligned with mihomo build tags).
#[must_use]
pub fn feature_tags() -> Vec<&'static str> {
    let mut tags = mahoro_transport::feature_tags();
    if !cfg!(feature = "proto-easytier") {
        tags.push("no_easytier");
    }
    if !cfg!(feature = "proto-tailscale") {
        tags.push("no_tailscale");
    }
    if !cfg!(feature = "proto-zerotier") {
        tags.push("no_zerotier");
    }
    tags
}
