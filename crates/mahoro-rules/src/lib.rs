//! Routing rule engine, DomainTrie, CIDR sets, GeoIP/GeoSite/MMDB, and MRS ruleset codec.

mod case;
pub mod cidr;
pub mod geodata;
pub mod mmdb;
pub mod mrs;
pub mod provider;
pub mod rule;
pub mod strmatcher;
pub mod trie;
pub mod wildcard;

/// Returns enabled rule-engine compile-time feature tags.
pub fn feature_tags() -> Vec<&'static str> {
    let mut tags = Vec::new();
    if cfg!(feature = "low-memory") {
        tags.push("with_low_memory");
    }
    tags
}
