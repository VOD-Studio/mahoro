//! Mahoro CLI entry point (Phase 0 skeleton).

fn collect_feature_tags() -> Vec<&'static str> {
    let mut tags = mahoro_core::feature_tags();
    tags.extend(mahoro_tls::feature_tags());
    tags.extend(mahoro_outbound::feature_tags());
    tags
}

fn main() {
    println!(
        "Mahoro {} (mihomo-compat skeleton)",
        env!("CARGO_PKG_VERSION")
    );
    let tags = collect_feature_tags();
    if !tags.is_empty() {
        println!("Use tags: {}", tags.join(", "));
    }
}

#[cfg(test)]
mod tests {
    use super::collect_feature_tags;

    #[test]
    fn default_features_include_userspace_tun_tag() {
        let tags = collect_feature_tags();
        assert!(tags.contains(&"with_gvisor"));
    }
}
