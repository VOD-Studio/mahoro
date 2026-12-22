//! Feature/platform compatibility, DNS fallback effectiveness, UDP capability gaps,
//! missing/remote data classification, and read-only semantic validation bridge.

mod data;
mod dns;
mod platform;
mod semantic;
mod udp;

pub(crate) use self::data::check_missing_data;
pub(crate) use self::dns::check_dns_fallback;
pub(crate) use self::platform::check_features_and_platform;
pub(crate) use self::semantic::check_semantic_validation;
pub(crate) use self::udp::{AdapterCapabilities, UdpSupport, check_udp_gaps};
