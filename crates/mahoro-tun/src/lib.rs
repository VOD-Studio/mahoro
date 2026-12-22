//! Cross-platform TUN device, smoltcp userspace TCP/IP stack, and OS route automation.

#[cfg(any(feature = "device", feature = "ip-stack"))]
mod bbr_v1;
#[cfg(feature = "device")]
pub mod device;
#[cfg(feature = "ip-stack")]
pub mod ip_stack;

/// Whether the userspace TUN stack feature (`with_gvisor`) is enabled in this build.
pub const TUN_USERSPACE_ENABLED: bool = cfg!(feature = "tun-userspace");

/// Returns enabled TUN compile-time feature tags (aligned with mihomo build tags).
pub fn feature_tags() -> Vec<&'static str> {
    let mut tags = Vec::new();
    if cfg!(feature = "tun-userspace") {
        tags.push("with_gvisor");
    }
    if cfg!(feature = "android-cmfa") {
        tags.push("cmfa");
    }
    tags
}
