//! TLS abstraction (rustls default + optional utls-boring), Reality, ECH, and TLS obfuscators.

/// Returns enabled TLS compile-time feature tags.
pub fn feature_tags() -> Vec<&'static str> {
    let mut tags = Vec::new();
    if cfg!(feature = "utls-boring") {
        tags.push("utls_boring");
    }
    tags
}
