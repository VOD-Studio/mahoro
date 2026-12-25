//! Outbound proxy adapters, proxy groups, and dynamic proxy providers.

pub mod adapter;
pub mod group;
pub mod outbound;
pub mod provider;
#[cfg(all(feature = "embed", native_tailscale))]
pub mod tailscale_network;

/// Whether named native Tailscale adapters can be built on this platform.
pub const TAILSCALE_ENABLED: bool = cfg!(native_tailscale);

/// Whether this build includes the native ZeroTier leaf and IP adapter.
pub const ZEROTIER_ENABLED: bool = cfg!(feature = "proto-zerotier");

/// Whether this build supports the explicitly pinned SSH outbound.
pub const SSH_ENABLED: bool = cfg!(feature = "proto-ssh");

/// Whether this build includes the WireGuard outbound.
pub const WIREGUARD_ENABLED: bool = cfg!(feature = "proto-wireguard");

/// Whether this build includes the EasyTier outbound.
pub const EASYTIER_ENABLED: bool = cfg!(feature = "proto-easytier");

/// Whether this build includes the MASQUE outbound.
pub const MASQUE_ENABLED: bool = cfg!(feature = "proto-masque");

/// Whether this build includes the OpenVPN outbound.
pub const OPENVPN_ENABLED: bool = cfg!(feature = "proto-openvpn");

/// Whether this build includes the FakeTCP transport for Hysteria.
pub const FAKETCP_ENABLED: bool = cfg!(feature = "proto-faketcp");

/// Whether this build includes the NaiveProxy outbound.
pub const NAIVE_ENABLED: bool = cfg!(feature = "proto-naive");

/// Returns enabled outbound compile-time feature tags (aligned with mihomo build tags).
#[must_use]
pub fn feature_tags() -> Vec<&'static str> {
    let mut tags = mahoro_transport::feature_tags();
    if !NAIVE_ENABLED {
        tags.push("no_naive");
    }
    if !cfg!(feature = "proto-easytier") {
        tags.push("no_easytier");
    }
    if !TAILSCALE_ENABLED {
        tags.push("no_tailscale");
    }
    if !ZEROTIER_ENABLED {
        tags.push("no_zerotier");
    }
    tags
}
