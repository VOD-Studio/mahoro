//! Complete routing rule engine (21 rule types, logic rules `AND`/`OR`/`NOT`/`SUB-RULE`,
//! `RuleWrapper` hit/miss stats & disable toggle, and Clash/mihomo rule parser).
//!
//! Ported from `reference/mihomo/rules/` (`common/`, `logic/`, `wrapper/`, `parser.go`).

pub mod common;
pub mod index;
pub mod logic;
pub mod parser;

pub use index::CompiledRuleTable;

use std::fmt;
use std::sync::Arc;

use self::logic::SubRulesMap;
use crate::cidr::IpPrefix;
use mahoro_common::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};

use mahoro_common::constant::RuleType;
use mahoro_common::metadata::{InboundType, Metadata, Network};

/// Errors produced during rule parsing or compilation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleError {
    /// Missing required payload parameter.
    MissingPayload(String),
    /// Unknown or unsupported rule type.
    UnsupportedType(String),
    /// Invalid rule payload format or value.
    InvalidPayload(String),
    /// Invalid DSCP, port or UID range payload.
    InvalidRange(String),
    /// Empty entry in a REMATCH-NAME rule.
    EmptyRematchName,
    /// UID rules are unavailable for the target platform.
    UidUnsupported,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPayload(tp) => write!(f, "missing subsequent parameters: {tp}"),
            Self::UnsupportedType(tp) => write!(f, "unsupported rule type: {tp}"),
            Self::InvalidPayload(msg) | Self::InvalidRange(msg) => f.write_str(msg),
            Self::EmptyRematchName => f.write_str("rematch name couldn't be empty"),
            Self::UidUnsupported => f.write_str("uid rule not support this platform"),
        }
    }
}

impl std::error::Error for RuleError {}

pub type RuleSetMatcher<'a> = dyn Fn(&str, &mut Metadata, &mut RuleMatchHelper<'_>) -> bool + 'a;
pub type GeoSiteMatcher<'a> = dyn Fn(&str, &str) -> bool + 'a;
pub type GeoIpMatcher<'a> = dyn Fn(&str, &mut Metadata, bool) -> bool + 'a;
pub type AsnMatcher<'a> = dyn Fn(&str, &mut Metadata, bool) -> bool + 'a;
pub type PassRuleMatcher<'a> = dyn Fn(&str, &Metadata) -> bool + 'a;

/// Optional callbacks invoked lazily by rules that need IP resolution, process lookup,
/// or `PASS-RULE` inspection (mirroring `constant.RuleMatchHelper`).
#[derive(Default)]
pub struct RuleMatchHelper<'a> {
    /// Resolves `metadata.dst_ip` lazily when an IP rule needs it.
    pub resolve_ip: Option<&'a mut dyn FnMut(&mut Metadata)>,
    /// Resolves `metadata.process` / `process_path` / `uid` lazily.
    pub find_process: Option<&'a mut dyn FnMut(&mut Metadata)>,
    /// Returns `true` when the adapter resolves to `PASS-RULE`.
    pub check_pass_rule: Option<&'a PassRuleMatcher<'a>>,
    pub match_rule_set: Option<&'a RuleSetMatcher<'a>>,
    /// Matches a domain against a named GeoSite list.
    pub match_geosite: Option<&'a GeoSiteMatcher<'a>>,
    /// Matches a country against the source or destination and fills its metadata.
    pub match_geoip: Option<&'a GeoIpMatcher<'a>>,
    /// Looks up a source or destination ASN and fills its metadata.
    pub match_asn: Option<&'a AsnMatcher<'a>>,
    /// The configured chains available for nested SUB-RULE dispatch.
    pub sub_rules: Option<&'a SubRulesMap>,
}

/// Port field matched by a [`RuleIndexKind::Port`] rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortRuleKind {
    Dst,
    Src,
    In,
}

/// Side-effect-free rule pattern that can be indexed in [`CompiledRuleTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleIndexKind<'a> {
    /// Exact lowercase domain match (`DOMAIN`).
    Domain(&'a str),
    /// Lowercase domain suffix match (`DOMAIN-SUFFIX`, non-empty, no leading `.`).
    DomainSuffix(&'a str),
    /// Lowercase domain substring match (`DOMAIN-KEYWORD`, non-empty).
    DomainKeyword(&'a str),
    /// RE2-compatible domain regular expression (`DOMAIN-REGEX`, case-insensitive default).
    DomainRegex(&'a str),
    /// Lowercase byte-level domain wildcard (`DOMAIN-WILDCARD`).
    DomainWildcard(&'a str),
    /// Side-effect-free CIDR match (`IP-CIDR`/`IP-CIDR6` with `no-resolve`, or `SRC-IP-CIDR`).
    IpCidrNoResolve {
        prefix: IpPrefix,
        is_source_ip: bool,
    },
    /// Port range match (`DST-PORT` / `SRC-PORT` / `IN-PORT`).
    Port {
        kind: PortRuleKind,
        ranges: &'a [std::ops::RangeInclusive<u16>],
    },
    /// Transport network match (`NETWORK`).
    Network(Network),
    /// Inbound listener type match (`IN-TYPE`).
    InboundTypes(&'a [InboundType]),
    /// IP DSCP range match (`DSCP`, empty slice matches all 0..=63).
    Dscp(&'a [std::ops::RangeInclusive<u8>]),
}

/// Core routing rule interface mirroring `constant.Rule` (`constant/rule.go:126`).
pub trait Rule: Send + Sync + fmt::Debug {
    /// Returns the rule kind enum.
    fn rule_type(&self) -> RuleType;

    /// Evaluates this rule against `metadata`, returning `(matched, adapter_name)`.
    fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> (bool, String);

    /// Returns the target adapter or sub-rule group name.
    fn adapter(&self) -> &str;

    /// Returns the rule payload string (for `/rules` REST API reporting).
    fn payload(&self) -> &str;

    /// Returns an indexable pattern when this rule can participate in O(1)/O(bits) lookup
    /// without triggering DNS or process-lookup side effects.
    fn index_kind(&self) -> Option<RuleIndexKind<'_>> {
        None
    }

    /// Returns the destination IP prefix for an `IP-CIDR`/`IP-CIDR6` rule that requires DNS
    /// resolution when `metadata.dst_ip` is absent (i.e. without `no-resolve` or `src`).
    fn resolve_ip_cidr(&self) -> Option<IpPrefix> {
        None
    }

    /// Returns rule-provider names referenced by this rule (used by `RULE-SET` and logic rules).
    fn provider_names(&self) -> Vec<String> {
        Vec::new()
    }

    /// Returns the component rules of a logic rule.
    fn children(&self) -> &[RuleRef] {
        &[]
    }
}

/// Shared boxed rule handle.
pub type RuleRef = Arc<dyn Rule>;

/// Wraps any [`Rule`] with runtime disable toggle and atomic hit/miss counters
/// (mirroring `reference/mihomo/rules/wrapper/`).
#[derive(Debug)]
pub struct RuleWrapper {
    inner: RuleRef,
    disabled: AtomicBool,
    hit_count: AtomicU64,
    miss_count: AtomicU64,
    hit_at: AtomicU64,
    miss_at: AtomicU64,
}

impl RuleWrapper {
    /// Wraps `inner` with counters initialized to zero and enabled by default.
    #[must_use]
    pub fn new(inner: RuleRef) -> Self {
        Self {
            inner,
            disabled: AtomicBool::new(false),
            hit_count: AtomicU64::new(0),
            miss_count: AtomicU64::new(0),
            hit_at: AtomicU64::new(0),
            miss_at: AtomicU64::new(0),
        }
    }

    /// Enables or disables this rule at runtime (`/rules/disable` API).
    pub fn set_disabled(&self, disabled: bool) {
        self.disabled.store(disabled, Ordering::Relaxed);
    }

    /// Atomically updates the disabled state and returns the previous value.
    pub fn swap_disabled(&self, disabled: bool) -> bool {
        self.disabled.swap(disabled, Ordering::Relaxed)
    }

    /// Returns `true` if this rule is currently disabled.
    #[must_use]
    pub fn is_disabled(&self) -> bool {
        self.disabled.load(Ordering::Relaxed)
    }

    /// Returns total match hits.
    #[must_use]
    pub fn hit_count(&self) -> u64 {
        self.hit_count.load(Ordering::Relaxed)
    }

    /// Returns total match misses.
    #[must_use]
    pub fn miss_count(&self) -> u64 {
        self.miss_count.load(Ordering::Relaxed)
    }

    pub fn hit_at(&self) -> u64 {
        self.hit_at.load(Ordering::Relaxed)
    }

    pub fn miss_at(&self) -> u64 {
        self.miss_at.load(Ordering::Relaxed)
    }

    /// Records one evaluation after all inputs needed by the rule are available.
    pub fn record_match(&self, matched: bool) {
        self.record_match_at(matched, now_unix_secs());
    }

    /// Records one evaluation using a pre-fetched Unix timestamp in seconds.
    pub fn record_match_at(&self, matched: bool, now: u64) {
        if matched {
            self.record_hit_at(now);
        } else {
            self.add_misses(1, now);
        }
    }

    /// Records a hit at Unix timestamp `now`.
    pub fn record_hit_at(&self, now: u64) {
        self.add_hits(1, now);
    }

    /// Adds `count` hits observed up through Unix timestamp `at`.
    pub fn add_hits(&self, count: u64, at: u64) {
        if count == 0 {
            return;
        }
        if self.hit_at.load(Ordering::Relaxed) < at {
            self.hit_at.fetch_max(at, Ordering::Relaxed);
        }
        self.hit_count.fetch_add(count, Ordering::Relaxed);
    }

    /// Adds `count` misses observed up through Unix timestamp `at`.
    pub fn add_misses(&self, count: u64, at: u64) {
        if count == 0 {
            return;
        }
        if self.miss_at.load(Ordering::Relaxed) < at {
            self.miss_at.fetch_max(at, Ordering::Relaxed);
        }
        self.miss_count.fetch_add(count, Ordering::Relaxed);
    }

    /// Returns the wrapped [`RuleRef`].
    #[must_use]
    pub fn unwrap_inner(&self) -> &RuleRef {
        &self.inner
    }
}

impl Rule for RuleWrapper {
    fn rule_type(&self) -> RuleType {
        self.inner.rule_type()
    }

    fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> (bool, String) {
        if self.is_disabled() {
            return (false, String::new());
        }
        let (matched, adapter) = self.inner.matches(metadata, helper);
        self.record_match(matched);
        (matched, adapter)
    }

    fn adapter(&self) -> &str {
        self.inner.adapter()
    }

    fn payload(&self) -> &str {
        self.inner.payload()
    }

    fn provider_names(&self) -> Vec<String> {
        self.inner.provider_names()
    }
}

/// Returns the current Unix timestamp in seconds for rule hit/miss stats.
#[must_use]
pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
