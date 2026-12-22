//! Central tunnel engine, connection/traffic statistics, config lifecycle, cache, and geo updater.

pub mod cache;
pub mod config;
pub mod core_update;
mod dial_proxy;
mod dial_retry;
mod dns_config;
mod geo_rules;
mod geo_runtime;
pub mod go_regexp;
mod hosts_config;
pub mod inner;
pub mod lint;
#[cfg(feature = "embed")]
pub mod logging;
#[cfg(feature = "mitm")]
pub mod mitm;
pub mod pressure;
pub mod process;
pub mod proxy_provider;
mod resource;
pub mod rule_provider;
#[cfg(feature = "mitm-script")]
pub mod script;
mod sniffer;
pub mod stats;
pub mod tunnel;
pub mod udp;
pub mod udp_dispatch;
pub mod ui;

#[cfg(feature = "embed")]
pub use dns_config::Geodata;
#[cfg(feature = "embed")]
pub use geo_runtime::{GeoCandidate, GeoRuntime};

/// Aggregates compile-time feature tags from core subsystems.
pub fn feature_tags() -> Vec<&'static str> {
    let mut tags = mahoro_tun::feature_tags();
    tags.extend(mahoro_rules::feature_tags());
    tags
}
