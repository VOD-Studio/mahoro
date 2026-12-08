//! Stream/packet transports, multiplexers, QUIC/congestion control, and obfuscation layers.

/// Returns enabled transport compile-time feature tags (aligned with mihomo build tags).
pub fn feature_tags() -> Vec<&'static str> {
    let mut tags = Vec::new();
    if !cfg!(feature = "proto-faketcp") {
        tags.push("no_fake_tcp");
    }
    tags
}
