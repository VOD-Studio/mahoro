//! Concrete implementations of all 21 Clash/mihomo routing rules.
//!
//! Ported from `reference/mihomo/rules/common/`.

use std::fmt;
use std::net::IpAddr;
use std::ops::{Range, RangeInclusive};

use arrayvec::ArrayString;
use fancy_regex::Regex as FancyRegex;
use mahoro_common::constant::RuleType;
use mahoro_common::integer_ranges::parse_unsigned_ranges;
use mahoro_common::metadata::{InboundType, Metadata, Network};

use crate::case::{equal_fold, go_to_lower, go_to_lower_cow};
use crate::cidr::{IpPrefix, is_lan};
use crate::rule::{PortRuleKind, Rule, RuleError, RuleIndexKind, RuleMatchHelper};
use crate::wildcard;

/// Parses `no-resolve` and `src` rule parameters (`rules/common/base.go:27`).
#[must_use]
pub fn parse_params(params: &[String]) -> (bool, bool) {
    parse_flags(params.iter().map(String::as_str))
}

pub(super) fn parse_flags<'a>(params: impl Iterator<Item = &'a str>) -> (bool, bool) {
    let mut no_resolve = false;
    for param in params {
        match param {
            "src" => return (true, true),
            "no-resolve" => no_resolve = true,
            _ => {}
        }
    }
    (false, no_resolve)
}

#[derive(Debug)]
struct RuleText {
    text: Box<str>,
    payload_len: usize,
}

impl RuleText {
    // Both fields are immutable and live for the lifetime of the rule.
    fn new(payload: &str, adapter: &str) -> Self {
        Self {
            text: [payload, adapter].concat().into_boxed_str(),
            payload_len: payload.len(),
        }
    }

    fn ascii_lower(payload: &str, adapter: &str) -> Self {
        let mut fields = Self::new(payload, adapter);
        fields.text[..fields.payload_len].make_ascii_lowercase();
        fields
    }

    fn payload(&self) -> &str {
        &self.text[..self.payload_len]
    }

    fn adapter(&self) -> &str {
        &self.text[self.payload_len..]
    }
}

fn parse_nonempty_rule_ranges<T: Ord>(
    raw: &str,
    narrow: impl Fn(u64) -> T,
) -> Result<Vec<RangeInclusive<T>>, RuleError> {
    let ranges = parse_unsigned_ranges(raw, narrow)
        .map_err(|err| RuleError::InvalidRange(format!("payloadRule error, {err}")))?;
    if ranges.is_empty() {
        return Err(RuleError::InvalidRange("payloadRule error".to_owned()));
    }
    Ok(ranges)
}

/// `DOMAIN,<domain>,<adapter>`
#[derive(Debug)]
pub struct DomainRule(PatternText);

impl DomainRule {
    #[must_use]
    pub fn new(domain: &str, adapter: &str) -> Self {
        Self(PatternText::domain(domain, adapter))
    }
}

impl Rule for DomainRule {
    fn rule_type(&self) -> RuleType {
        RuleType::Domain
    }

    fn matches(
        &self,
        metadata: &mut Metadata,
        _helper: &mut RuleMatchHelper<'_>,
    ) -> (bool, String) {
        let host = metadata.rule_host();
        let domain = self.payload();
        let matched = if host.is_ascii() && domain.is_ascii() {
            host.eq_ignore_ascii_case(domain)
        } else {
            go_to_lower_cow(host) == domain
        };
        if matched {
            (true, self.adapter().to_owned())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        self.0.adapter()
    }

    fn payload(&self) -> &str {
        self.0.payload()
    }

    fn index_kind(&self) -> Option<RuleIndexKind<'_>> {
        Some(RuleIndexKind::Domain(self.payload()))
    }
}

/// `DOMAIN-SUFFIX,<suffix>,<adapter>`
#[derive(Debug)]
pub struct DomainSuffixRule(PatternText);

impl DomainSuffixRule {
    #[must_use]
    pub fn new(suffix: &str, adapter: &str) -> Self {
        Self(PatternText::domain(suffix, adapter))
    }
}

impl Rule for DomainSuffixRule {
    fn rule_type(&self) -> RuleType {
        RuleType::DomainSuffix
    }

    fn matches(
        &self,
        metadata: &mut Metadata,
        _helper: &mut RuleMatchHelper<'_>,
    ) -> (bool, String) {
        let host = metadata.rule_host();
        let suffix = self.payload();
        let matched = if host.is_ascii() && suffix.is_ascii() {
            let slen = suffix.len();
            host.len() >= slen
                && host[host.len() - slen..].eq_ignore_ascii_case(suffix)
                && (host.len() == slen || host.as_bytes()[host.len() - slen - 1] == b'.')
        } else {
            go_to_lower_cow(host)
                .strip_suffix(suffix)
                .is_some_and(|head| head.is_empty() || head.ends_with('.'))
        };
        if matched {
            (true, self.adapter().to_owned())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        self.0.adapter()
    }

    fn payload(&self) -> &str {
        self.0.payload()
    }

    fn index_kind(&self) -> Option<RuleIndexKind<'_>> {
        let suffix = self.payload();
        if !suffix.is_empty() && !suffix.starts_with('.') {
            Some(RuleIndexKind::DomainSuffix(suffix))
        } else {
            None
        }
    }
}

/// `DOMAIN-KEYWORD,<keyword>,<adapter>`
#[derive(Debug)]
pub struct DomainKeywordRule(PatternText);

impl DomainKeywordRule {
    #[must_use]
    pub fn new(keyword: &str, adapter: &str) -> Self {
        Self(PatternText::domain(keyword, adapter))
    }
}

impl Rule for DomainKeywordRule {
    fn rule_type(&self) -> RuleType {
        RuleType::DomainKeyword
    }

    fn matches(
        &self,
        metadata: &mut Metadata,
        _helper: &mut RuleMatchHelper<'_>,
    ) -> (bool, String) {
        let domain = go_to_lower_cow(metadata.rule_host());
        if domain.contains(self.payload()) {
            (true, self.adapter().to_owned())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        self.0.adapter()
    }

    fn payload(&self) -> &str {
        self.0.payload()
    }

    fn index_kind(&self) -> Option<RuleIndexKind<'_>> {
        let keyword = self.payload();
        (!keyword.is_empty()).then_some(RuleIndexKind::DomainKeyword(keyword))
    }
}

/// `DOMAIN-REGEX,<regex>,<adapter>` (supports lookaround/backreferences via `fancy-regex`).
pub struct DomainRegexRule {
    text: RuleText,
    regex: FancyRegex,
    standard_regex: bool,
}

impl fmt::Debug for DomainRegexRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainRegexRule")
            .field("raw", &self.payload())
            .field("adapter", &self.adapter())
            .finish()
    }
}

impl DomainRegexRule {
    pub fn new(pattern: &str, adapter: &str) -> Result<Self, RuleError> {
        let regex =
            mahoro_common::regexp::compile(pattern, true).map_err(RuleError::InvalidPayload)?;
        let standard_regex = is_standard_regex_pattern(pattern);
        Ok(Self {
            text: RuleText::new(pattern, adapter),
            regex,
            standard_regex,
        })
    }
}

fn is_standard_regex_pattern(pattern: &str) -> bool {
    pattern.is_ascii()
        && !pattern.contains("\\Z")
        && !pattern.contains("\\G")
        && !pattern.contains("\\K")
        && !pattern.contains("\\R")
        && !pattern.contains("\\k")
        && regex::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .build()
            .is_ok()
}

impl Rule for DomainRegexRule {
    fn rule_type(&self) -> RuleType {
        RuleType::DomainRegex
    }

    fn matches(
        &self,
        metadata: &mut Metadata,
        _helper: &mut RuleMatchHelper<'_>,
    ) -> (bool, String) {
        let domain = go_to_lower_cow(metadata.rule_host());
        if self.regex.is_match(domain.as_ref()).unwrap_or(false) {
            (true, self.adapter().to_owned())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        self.text.adapter()
    }

    fn payload(&self) -> &str {
        self.text.payload()
    }

    fn index_kind(&self) -> Option<RuleIndexKind<'_>> {
        self.standard_regex
            .then_some(RuleIndexKind::DomainRegex(self.payload()))
    }
}

/// `DOMAIN-WILDCARD,<pattern>,<adapter>`
#[derive(Debug)]
pub struct DomainWildcardRule(PatternText);

impl DomainWildcardRule {
    #[must_use]
    pub fn new(pattern: &str, adapter: &str) -> Self {
        Self(PatternText::domain(pattern, adapter))
    }
}

impl Rule for DomainWildcardRule {
    fn rule_type(&self) -> RuleType {
        RuleType::DomainWildcard
    }

    fn matches(
        &self,
        metadata: &mut Metadata,
        _helper: &mut RuleMatchHelper<'_>,
    ) -> (bool, String) {
        let host = go_to_lower_cow(metadata.rule_host());
        if wildcard::r#match(self.payload(), &host) {
            (true, self.adapter().to_owned())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        self.0.adapter()
    }

    fn payload(&self) -> &str {
        self.0.payload()
    }

    fn index_kind(&self) -> Option<RuleIndexKind<'_>> {
        Some(RuleIndexKind::DomainWildcard(self.payload()))
    }
}

// Keep typical domain/network labels and their targets inside the rule's
// Arc allocation. Long labels still share one unbounded backing string.
const INLINE_PATTERN_TEXT: usize = 40;

#[derive(Debug)]
enum PatternText {
    Inline {
        text: ArrayString<INLINE_PATTERN_TEXT>,
        split: u8,
    },
    Long(RuleText),
}

impl PatternText {
    fn domain(payload: &str, adapter: &str) -> Self {
        if !payload.is_ascii() {
            return Self::new(&go_to_lower(payload), adapter);
        }
        let mut fields = Self::new(payload, adapter);
        let text: &mut str = match &mut fields {
            Self::Inline { text, .. } => text,
            Self::Long(text) => &mut text.text,
        };
        text[..payload.len()].make_ascii_lowercase();
        fields
    }

    fn new(payload: &str, adapter: &str) -> Self {
        if payload.len() + adapter.len() > INLINE_PATTERN_TEXT {
            return Self::Long(RuleText::new(payload, adapter));
        }
        let mut text = ArrayString::new();
        text.push_str(payload);
        text.push_str(adapter);
        Self::Inline {
            text,
            split: payload.len() as u8,
        }
    }

    fn payload(&self) -> &str {
        match self {
            Self::Inline { text, split } => &text[..*split as usize],
            Self::Long(text) => text.payload(),
        }
    }

    fn adapter(&self) -> &str {
        match self {
            Self::Inline { text, split } => &text[*split as usize..],
            Self::Long(text) => text.adapter(),
        }
    }
}

#[derive(Debug)]
struct IpPattern {
    text: PatternText,
    prefix: IpPrefix,
    is_source_ip: bool,
    no_resolve: bool,
}

impl IpPattern {
    fn new(
        payload: &str,
        adapter: &str,
        is_source_ip: bool,
        no_resolve: bool,
    ) -> Result<Self, RuleError> {
        let prefix = payload
            .parse()
            .map_err(|_| RuleError::InvalidPayload("payloadRule error".to_owned()))?;
        Ok(Self {
            text: PatternText::new(payload, adapter),
            prefix,
            is_source_ip,
            no_resolve,
        })
    }

    fn matches(
        &self,
        metadata: &mut Metadata,
        helper: &mut RuleMatchHelper<'_>,
        suffix: bool,
    ) -> (bool, String) {
        if !self.no_resolve
            && !self.is_source_ip
            && let Some(resolve) = helper.resolve_ip.as_deref_mut()
        {
            resolve(metadata);
        }
        let ip = if self.is_source_ip {
            metadata.src_ip
        } else {
            metadata.dst_ip
        };
        // XOR counts equal bits from either end without storing a second
        // range or materializing byte vectors, including for /0 and /128.
        let equal_bits = match (ip, self.prefix.addr()) {
            (Some(IpAddr::V4(ip)), IpAddr::V4(base)) => {
                let diff = ip.to_bits() ^ base.to_bits();
                if suffix {
                    diff.trailing_zeros()
                } else {
                    diff.leading_zeros()
                }
            }
            (Some(IpAddr::V6(ip)), IpAddr::V6(base)) => {
                let diff = ip.to_bits() ^ base.to_bits();
                if suffix {
                    diff.trailing_zeros()
                } else {
                    diff.leading_zeros()
                }
            }
            _ => return (false, String::new()),
        };
        if equal_bits >= u32::from(self.prefix.bits()) {
            (true, self.text.adapter().to_owned())
        } else {
            (false, String::new())
        }
    }
}

/// `IP-CIDR` / `IP-CIDR6` / `SRC-IP-CIDR`
#[derive(Debug)]
pub struct IpCidrRule(IpPattern);

impl IpCidrRule {
    pub fn new(
        payload: &str,
        adapter: &str,
        is_source_ip: bool,
        no_resolve: bool,
    ) -> Result<Self, RuleError> {
        IpPattern::new(payload, adapter, is_source_ip, no_resolve).map(Self)
    }
}

impl Rule for IpCidrRule {
    fn rule_type(&self) -> RuleType {
        if self.0.is_source_ip {
            RuleType::SrcIpCidr
        } else {
            RuleType::IpCidr
        }
    }

    fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> (bool, String) {
        self.0.matches(metadata, helper, false)
    }

    fn adapter(&self) -> &str {
        self.0.text.adapter()
    }

    fn payload(&self) -> &str {
        self.0.text.payload()
    }

    fn index_kind(&self) -> Option<RuleIndexKind<'_>> {
        if self.0.no_resolve {
            Some(RuleIndexKind::IpCidrNoResolve {
                prefix: self.0.prefix,
                is_source_ip: self.0.is_source_ip,
            })
        } else {
            None
        }
    }

    fn resolve_ip_cidr(&self) -> Option<IpPrefix> {
        (!self.0.no_resolve && !self.0.is_source_ip).then_some(self.0.prefix)
    }
}

/// `IP-SUFFIX` / `SRC-IP-SUFFIX` (matches trailing `bits` of IPv4/IPv6 address).
#[derive(Debug)]
pub struct IpSuffixRule(IpPattern);

impl IpSuffixRule {
    pub fn new(
        payload: &str,
        adapter: &str,
        is_source_ip: bool,
        no_resolve: bool,
    ) -> Result<Self, RuleError> {
        IpPattern::new(payload, adapter, is_source_ip, no_resolve).map(Self)
    }
}

impl Rule for IpSuffixRule {
    fn rule_type(&self) -> RuleType {
        if self.0.is_source_ip {
            RuleType::SrcIpSuffix
        } else {
            RuleType::IpSuffix
        }
    }

    fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> (bool, String) {
        self.0.matches(metadata, helper, true)
    }

    fn adapter(&self) -> &str {
        self.0.text.adapter()
    }

    fn payload(&self) -> &str {
        self.0.text.payload()
    }
}

/// `GEOIP` / `SRC-GEOIP` (matches against `Metadata.dst_geo_ip` / `src_geo_ip`).
#[derive(Debug)]
pub struct GeoIpRule {
    text: RuleText,
    is_source_ip: bool,
    no_resolve: bool,
}

impl GeoIpRule {
    #[must_use]
    pub fn new(country: &str, adapter: &str, is_source_ip: bool, no_resolve: bool) -> Self {
        Self {
            text: RuleText::ascii_lower(country, adapter),
            is_source_ip,
            no_resolve,
        }
    }
}

impl Rule for GeoIpRule {
    fn rule_type(&self) -> RuleType {
        if self.is_source_ip {
            RuleType::SrcGeoIp
        } else {
            RuleType::GeoIp
        }
    }

    fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> (bool, String) {
        if !self.no_resolve
            && !self.is_source_ip
            && let Some(resolve) = helper.resolve_ip.as_deref_mut()
        {
            resolve(metadata);
        }
        let country = self.payload();
        if country == "lan" {
            let address = if self.is_source_ip {
                metadata.src_ip
            } else {
                metadata.dst_ip
            };
            return if address.is_some_and(is_lan) {
                (true, self.adapter().to_owned())
            } else {
                (false, String::new())
            };
        }
        if let Some(matches) = helper.match_geoip {
            return if matches(country, metadata, self.is_source_ip) {
                (true, self.adapter().to_owned())
            } else {
                (false, String::new())
            };
        }
        let codes = if self.is_source_ip {
            metadata.src_geo_ip.as_deref()
        } else {
            metadata.dst_geo_ip.as_deref()
        };
        if codes.is_some_and(|list| list.iter().any(|c| c.eq_ignore_ascii_case(country))) {
            (true, self.adapter().to_owned())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        self.text.adapter()
    }

    fn payload(&self) -> &str {
        self.text.payload()
    }
}

/// `GEOSITE,<site-code>,<adapter>`.
#[derive(Debug)]
pub struct GeoSiteRule(RuleText);

impl GeoSiteRule {
    pub fn new(country: &str, adapter: &str) -> Result<Self, RuleError> {
        if country.is_empty() {
            return Err(RuleError::InvalidPayload(
                "geosite code cannot be empty".to_owned(),
            ));
        }
        Ok(Self(RuleText::new(country, adapter)))
    }
}

impl Rule for GeoSiteRule {
    fn rule_type(&self) -> RuleType {
        RuleType::GeoSite
    }

    fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> (bool, String) {
        let host = go_to_lower_cow(metadata.rule_host());
        if !host.is_empty()
            && helper
                .match_geosite
                .is_some_and(|matches| matches(self.payload(), &host))
        {
            (true, self.adapter().to_owned())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        self.0.adapter()
    }

    fn payload(&self) -> &str {
        self.0.payload()
    }
}

/// `IP-ASN` / `SRC-IP-ASN`
#[derive(Debug)]
pub struct IpAsnRule {
    text: RuleText,
    is_source_ip: bool,
    no_resolve: bool,
}

impl IpAsnRule {
    pub fn new(
        asn: &str,
        adapter: &str,
        is_source_ip: bool,
        no_resolve: bool,
    ) -> Result<Self, RuleError> {
        if asn.is_empty() {
            return Err(RuleError::InvalidPayload(format!("invalid IP-ASN: {asn}")));
        }
        Ok(Self {
            text: RuleText::new(asn, adapter),
            is_source_ip,
            no_resolve,
        })
    }
}

impl Rule for IpAsnRule {
    fn rule_type(&self) -> RuleType {
        if self.is_source_ip {
            RuleType::SrcIpAsn
        } else {
            RuleType::IpAsn
        }
    }

    fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> (bool, String) {
        if !self.no_resolve
            && !self.is_source_ip
            && let Some(resolve) = helper.resolve_ip.as_deref_mut()
        {
            resolve(metadata);
        }
        if let Some(matches) = helper.match_asn {
            return if matches(self.payload(), metadata, self.is_source_ip) {
                (true, self.adapter().to_owned())
            } else {
                (false, String::new())
            };
        }
        let field = if self.is_source_ip {
            &metadata.src_ip_asn
        } else {
            &metadata.dst_ip_asn
        };
        if field.split_whitespace().next() == Some(self.payload()) {
            (true, self.adapter().to_owned())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        self.text.adapter()
    }

    fn payload(&self) -> &str {
        self.text.payload()
    }
}

/// `SRC-PORT` / `DST-PORT` / `IN-PORT`
#[derive(Debug)]
pub struct PortRule {
    text: RuleText,
    ranges: Vec<RangeInclusive<u16>>,
    rule_type: RuleType,
}

impl PortRule {
    pub fn new(payload: &str, adapter: &str, rule_type: RuleType) -> Result<Self, RuleError> {
        let ranges = parse_nonempty_rule_ranges(payload, |port| port as u16)?;
        Ok(Self {
            text: RuleText::new(payload, adapter),
            ranges,
            rule_type,
        })
    }
}

impl Rule for PortRule {
    fn rule_type(&self) -> RuleType {
        self.rule_type
    }

    fn matches(
        &self,
        metadata: &mut Metadata,
        _helper: &mut RuleMatchHelper<'_>,
    ) -> (bool, String) {
        let port = match self.rule_type {
            RuleType::InPort => metadata.in_port,
            RuleType::SrcPort => metadata.src_port,
            _ => metadata.dst_port,
        };
        if self.ranges.iter().any(|range| range.contains(&port)) {
            (true, self.adapter().to_owned())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        self.text.adapter()
    }

    fn payload(&self) -> &str {
        self.text.payload()
    }

    fn index_kind(&self) -> Option<RuleIndexKind<'_>> {
        let kind = match self.rule_type {
            RuleType::InPort => PortRuleKind::In,
            RuleType::SrcPort => PortRuleKind::Src,
            _ => PortRuleKind::Dst,
        };
        Some(RuleIndexKind::Port {
            kind,
            ranges: &self.ranges,
        })
    }
}

/// `DSCP,<range list>,<adapter>`
#[derive(Debug)]
pub struct DscpRule {
    text: RuleText,
    ranges: Vec<RangeInclusive<u8>>,
}

impl DscpRule {
    pub fn new(payload: &str, adapter: &str) -> Result<Self, RuleError> {
        let ranges = parse_unsigned_ranges(payload, |code| code as u8)
            .map_err(|err| RuleError::InvalidRange(format!("parse DSCP rule fail: {err}")))?;
        if ranges.iter().any(|range| *range.end() > 63) {
            return Err(RuleError::InvalidRange(
                "DSCP couldn't be negative or exceed 63".to_owned(),
            ));
        }
        Ok(Self {
            text: RuleText::new(payload, adapter),
            ranges,
        })
    }
}

impl Rule for DscpRule {
    fn rule_type(&self) -> RuleType {
        RuleType::Dscp
    }

    fn matches(
        &self,
        metadata: &mut Metadata,
        _helper: &mut RuleMatchHelper<'_>,
    ) -> (bool, String) {
        if self.ranges.is_empty()
            || self
                .ranges
                .iter()
                .any(|range| range.contains(&metadata.dscp))
        {
            (true, self.adapter().to_owned())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        self.text.adapter()
    }

    fn payload(&self) -> &str {
        self.text.payload()
    }

    fn index_kind(&self) -> Option<RuleIndexKind<'_>> {
        Some(RuleIndexKind::Dscp(&self.ranges))
    }
}

/// Trimmed name spans refer to the original display payload, including
/// when a name contains multibyte characters or Unicode whitespace.
#[derive(Debug)]
struct NameList {
    text: RuleText,
    spans: Vec<Range<usize>>,
}

impl NameList {
    fn new(payload: &str, adapter: &str) -> Option<Self> {
        let mut spans = Vec::new();
        let mut offset = 0;
        for part in payload.split('/') {
            let end = offset + part.len();
            let tail = part.trim_start();
            let start = end - tail.len();
            let name = tail.trim_end();
            if name.is_empty() {
                return None;
            }
            spans.push(start..start + name.len());
            offset = end + 1;
        }
        Some(Self {
            text: RuleText::new(payload, adapter),
            spans,
        })
    }

    fn matches(&self, name: &str) -> (bool, String) {
        let payload = self.text.payload();
        if self.spans.iter().any(|span| &payload[span.clone()] == name) {
            (true, self.text.adapter().to_owned())
        } else {
            (false, String::new())
        }
    }
}

/// `IN-USER,<user1/user2>,<adapter>`
#[derive(Debug)]
pub struct InUserRule(NameList);

impl InUserRule {
    pub fn new(payload: &str, adapter: &str) -> Result<Self, RuleError> {
        NameList::new(payload, adapter)
            .map(Self)
            .ok_or_else(|| RuleError::InvalidPayload("in user couldn't be empty".to_owned()))
    }
}

impl Rule for InUserRule {
    fn rule_type(&self) -> RuleType {
        RuleType::InUser
    }

    fn matches(
        &self,
        metadata: &mut Metadata,
        _helper: &mut RuleMatchHelper<'_>,
    ) -> (bool, String) {
        self.0.matches(&metadata.in_user)
    }

    fn adapter(&self) -> &str {
        self.0.text.adapter()
    }

    fn payload(&self) -> &str {
        self.0.text.payload()
    }
}

/// `IN-NAME,<name1/name2>,<adapter>`
#[derive(Debug)]
pub struct InNameRule(NameList);

impl InNameRule {
    pub fn new(payload: &str, adapter: &str) -> Result<Self, RuleError> {
        NameList::new(payload, adapter)
            .map(Self)
            .ok_or_else(|| RuleError::InvalidPayload("in name couldn't be empty".to_owned()))
    }
}

impl Rule for InNameRule {
    fn rule_type(&self) -> RuleType {
        RuleType::InName
    }

    fn matches(
        &self,
        metadata: &mut Metadata,
        _helper: &mut RuleMatchHelper<'_>,
    ) -> (bool, String) {
        self.0.matches(&metadata.in_name)
    }

    fn adapter(&self) -> &str {
        self.0.text.adapter()
    }

    fn payload(&self) -> &str {
        self.0.text.payload()
    }
}

/// `IN-TYPE,<HTTP/SOCKS5/...>,<adapter>`
#[derive(Debug)]
pub struct InTypeRule {
    text: RuleText,
    types: Vec<InboundType>,
}

impl InTypeRule {
    pub fn new(payload: &str, adapter: &str) -> Result<Self, RuleError> {
        let raw = payload.to_uppercase();
        let parts = raw.split('/').map(str::trim);
        // Empty entries take precedence over unknown types anywhere in the list.
        if parts.clone().any(str::is_empty) {
            return Err(RuleError::InvalidPayload(
                "in type couldn't be empty".to_owned(),
            ));
        }
        let mut types = Vec::new();
        for part in parts {
            if part == "SOCKS" {
                types.extend([InboundType::Socks4, InboundType::Socks5]);
            } else {
                types.push(InboundType::parse(part).map_err(RuleError::InvalidPayload)?);
            }
        }
        Ok(Self {
            text: RuleText::new(&raw, adapter),
            types,
        })
    }
}

impl Rule for InTypeRule {
    fn rule_type(&self) -> RuleType {
        RuleType::InType
    }

    fn matches(
        &self,
        metadata: &mut Metadata,
        _helper: &mut RuleMatchHelper<'_>,
    ) -> (bool, String) {
        if self.types.contains(&metadata.inbound_type) {
            (true, self.adapter().to_owned())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        self.text.adapter()
    }

    fn payload(&self) -> &str {
        self.text.payload()
    }

    fn index_kind(&self) -> Option<RuleIndexKind<'_>> {
        Some(RuleIndexKind::InboundTypes(&self.types))
    }
}

/// `PROCESS-NAME*` / `PROCESS-PATH*` (exact, regex, wildcard).
pub struct ProcessRule {
    text: RuleText,
    matcher: ProcessMatcher,
    rule_type: RuleType,
}

enum ProcessMatcher {
    Exact,
    Regex(Box<FancyRegex>),
    Wildcard(String),
}

impl fmt::Debug for ProcessRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessRule")
            .field("raw", &self.payload())
            .field("rule_type", &self.rule_type)
            .field("adapter", &self.adapter())
            .finish()
    }
}

impl ProcessRule {
    pub fn new(payload: &str, adapter: &str, rule_type: RuleType) -> Result<Self, RuleError> {
        let matcher = match rule_type {
            RuleType::ProcessNameRegex | RuleType::ProcessPathRegex => {
                ProcessMatcher::Regex(Box::new(
                    mahoro_common::regexp::compile(payload, true)
                        .map_err(RuleError::InvalidPayload)?,
                ))
            }
            RuleType::ProcessNameWildcard | RuleType::ProcessPathWildcard => {
                ProcessMatcher::Wildcard(go_to_lower(payload))
            }
            _ => ProcessMatcher::Exact,
        };
        Ok(Self {
            text: RuleText::new(payload, adapter),
            matcher,
            rule_type,
        })
    }
}

impl Rule for ProcessRule {
    fn rule_type(&self) -> RuleType {
        self.rule_type
    }

    fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> (bool, String) {
        if let Some(find_proc) = helper.find_process.as_deref_mut() {
            find_proc(metadata);
        }
        let target = match self.rule_type {
            RuleType::ProcessPath | RuleType::ProcessPathRegex | RuleType::ProcessPathWildcard => {
                metadata.process_path.as_str()
            }
            RuleType::ProcessName | RuleType::ProcessNameRegex | RuleType::ProcessNameWildcard => {
                metadata.process.as_str()
            }
            _ => return (false, self.adapter().to_owned()),
        };
        let matched = match &self.matcher {
            ProcessMatcher::Exact => equal_fold(target, self.payload()),
            ProcessMatcher::Regex(regex) => regex.is_match(target).unwrap_or(false),
            ProcessMatcher::Wildcard(pattern) => {
                wildcard::r#match(pattern, &go_to_lower_cow(target))
            }
        };
        if matched {
            (true, self.adapter().to_owned())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        self.text.adapter()
    }

    fn payload(&self) -> &str {
        self.text.payload()
    }
}

/// `NETWORK,<TCP|UDP>,<adapter>`
#[derive(Debug)]
pub struct NetworkTypeRule {
    network: Network,
    adapter: String,
}

impl NetworkTypeRule {
    pub fn new(payload: &str, adapter: &str) -> Result<Self, RuleError> {
        let network = if payload.eq_ignore_ascii_case("TCP") {
            Network::Tcp
        } else if payload.eq_ignore_ascii_case("UDP") {
            Network::Udp
        } else {
            return Err(RuleError::InvalidPayload(
                "unsupported network type, only TCP/UDP".to_owned(),
            ));
        };
        Ok(Self {
            network,
            adapter: adapter.to_owned(),
        })
    }
}

impl Rule for NetworkTypeRule {
    fn rule_type(&self) -> RuleType {
        RuleType::Network
    }

    fn matches(
        &self,
        metadata: &mut Metadata,
        _helper: &mut RuleMatchHelper<'_>,
    ) -> (bool, String) {
        if metadata.network == self.network {
            (true, self.adapter.clone())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        self.network.as_str()
    }

    fn index_kind(&self) -> Option<RuleIndexKind<'_>> {
        Some(RuleIndexKind::Network(self.network))
    }
}

/// `UID,<uid1/uid2-uid3>,<adapter>`
#[derive(Debug)]
pub struct UidRule {
    text: RuleText,
    ranges: Vec<RangeInclusive<u32>>,
}

impl UidRule {
    pub fn new(payload: &str, adapter: &str) -> Result<Self, RuleError> {
        if !cfg!(any(target_os = "linux", target_os = "android")) {
            return Err(RuleError::UidUnsupported);
        }
        let ranges = parse_nonempty_rule_ranges(payload, |uid| uid as u32)?;
        Ok(Self {
            text: RuleText::new(payload, adapter),
            ranges,
        })
    }
}

impl Rule for UidRule {
    fn rule_type(&self) -> RuleType {
        RuleType::Uid
    }

    fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> (bool, String) {
        if let Some(find_proc) = helper.find_process.as_deref_mut() {
            find_proc(metadata);
        }
        if metadata.uid != 0
            && self
                .ranges
                .iter()
                .any(|range| range.contains(&metadata.uid))
        {
            (true, self.adapter().to_owned())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        self.text.adapter()
    }

    fn payload(&self) -> &str {
        self.text.payload()
    }
}

/// `REMATCH-NAME,<name[/name...]>,<adapter>`
#[derive(Debug)]
pub struct RematchNameRule(NameList);

impl RematchNameRule {
    pub fn new(payload: &str, adapter: &str) -> Result<Self, RuleError> {
        NameList::new(payload, adapter)
            .map(Self)
            .ok_or(RuleError::EmptyRematchName)
    }
}

impl Rule for RematchNameRule {
    fn rule_type(&self) -> RuleType {
        RuleType::RematchName
    }

    fn matches(
        &self,
        metadata: &mut Metadata,
        _helper: &mut RuleMatchHelper<'_>,
    ) -> (bool, String) {
        self.0.matches(&metadata.rematch_name)
    }

    fn adapter(&self) -> &str {
        self.0.text.adapter()
    }

    fn payload(&self) -> &str {
        self.0.text.payload()
    }
}

/// `RULE-SET,<provider-name>,<adapter>[,no-resolve|src]`
#[derive(Debug)]
pub struct RuleSetRefRule {
    text: RuleText,
    is_source_ip: bool,
    no_resolve: bool,
}

impl RuleSetRefRule {
    #[must_use]
    pub fn new(provider_name: &str, adapter: &str, is_source_ip: bool, no_resolve: bool) -> Self {
        Self {
            text: RuleText::new(provider_name, adapter),
            is_source_ip,
            no_resolve,
        }
    }

    #[must_use]
    pub const fn is_source_ip(&self) -> bool {
        self.is_source_ip
    }

    #[must_use]
    pub const fn no_resolve(&self) -> bool {
        self.no_resolve
    }
}

impl Rule for RuleSetRefRule {
    fn rule_type(&self) -> RuleType {
        RuleType::RuleSet
    }

    fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> (bool, String) {
        let Some(match_rule_set) = helper.match_rule_set else {
            return (false, String::new());
        };
        if self.is_source_ip {
            metadata.swap_src_dst();
        }
        let matched = if self.is_source_ip || self.no_resolve {
            let resolve = helper.resolve_ip.take();
            let matched = match_rule_set(self.payload(), metadata, helper);
            helper.resolve_ip = resolve;
            matched
        } else {
            match_rule_set(self.payload(), metadata, helper)
        };
        if self.is_source_ip {
            metadata.swap_src_dst();
        }
        if matched {
            (true, self.adapter().to_owned())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        self.text.adapter()
    }

    fn payload(&self) -> &str {
        self.text.payload()
    }

    fn provider_names(&self) -> Vec<String> {
        vec![self.payload().to_owned()]
    }
}

/// `MATCH,<adapter>` (catch-all final rule).
#[derive(Debug)]
pub struct MatchRule {
    adapter: String,
}

impl MatchRule {
    #[must_use]
    pub fn new(adapter: &str) -> Self {
        Self {
            adapter: adapter.to_owned(),
        }
    }
}

impl Rule for MatchRule {
    fn rule_type(&self) -> RuleType {
        RuleType::Match
    }

    fn matches(
        &self,
        _metadata: &mut Metadata,
        _helper: &mut RuleMatchHelper<'_>,
    ) -> (bool, String) {
        (true, self.adapter.clone())
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_regex_and_geosite_lowercase_rule_host_before_matching() {
        let mut helper = RuleMatchHelper::default();
        let mut metadata = Metadata {
            host: "Example.COM".to_owned(),
            ..Default::default()
        };

        let lower_regex = DomainRegexRule::new("(?-i)^example\\.com$", "PROXY").unwrap();
        assert!(lower_regex.matches(&mut metadata, &mut helper).0);

        let upper_regex = DomainRegexRule::new("(?-i)^EXAMPLE\\.COM$", "PROXY").unwrap();
        assert!(!upper_regex.matches(&mut metadata, &mut helper).0);

        let geosite = GeoSiteRule::new("cn", "DIRECT").unwrap();
        let seen = std::cell::RefCell::new(String::new());
        let check = |_country: &str, host: &str| {
            *seen.borrow_mut() = host.to_owned();
            host == "example.com"
        };
        let mut geo_helper = RuleMatchHelper {
            match_geosite: Some(&check),
            ..Default::default()
        };
        assert!(geosite.matches(&mut metadata, &mut geo_helper).0);
        assert_eq!(*seen.borrow(), "example.com");
    }
}
