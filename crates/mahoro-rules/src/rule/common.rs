//! Concrete implementations of all 21 Clash/mihomo routing rules.
//!
//! Ported from `reference/mihomo/rules/common/`.

use std::fmt;
use std::net::IpAddr;
use std::ops::RangeInclusive;

use fancy_regex::Regex as FancyRegex;
use mahoro_common::constant::RuleType;
use mahoro_common::integer_ranges::parse_unsigned_ranges;
use mahoro_common::metadata::{InboundType, Metadata, Network};

use crate::case::{equal_fold, go_to_lower};
use crate::cidr::{IpPrefix, IpRange, is_lan};
use crate::rule::{Rule, RuleError, RuleIndexKind, RuleMatchHelper};
use crate::wildcard;

/// Parses `no-resolve` and `src` rule parameters (`rules/common/base.go:27`).
#[must_use]
pub fn parse_params(params: &[String]) -> (bool, bool) {
    let is_src = params.iter().any(|p| p == "src");
    let no_resolve = if is_src {
        true
    } else {
        params.iter().any(|p| p == "no-resolve")
    };
    (is_src, no_resolve)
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
pub struct DomainRule {
    domain: String,
    adapter: String,
}

impl DomainRule {
    #[must_use]
    pub fn new(domain: &str, adapter: &str) -> Self {
        Self {
            domain: crate::case::go_to_lower(domain),
            adapter: adapter.to_owned(),
        }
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
        let matched = if host.is_ascii() && self.domain.is_ascii() {
            host.eq_ignore_ascii_case(&self.domain)
        } else {
            crate::case::go_to_lower_cow(host) == self.domain
        };
        if matched {
            (true, self.adapter.clone())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.domain
    }

    fn index_kind(&self) -> Option<RuleIndexKind<'_>> {
        Some(RuleIndexKind::Domain(&self.domain))
    }
}

/// `DOMAIN-SUFFIX,<suffix>,<adapter>`
#[derive(Debug)]
pub struct DomainSuffixRule {
    suffix: String,
    adapter: String,
}

impl DomainSuffixRule {
    #[must_use]
    pub fn new(suffix: &str, adapter: &str) -> Self {
        Self {
            suffix: crate::case::go_to_lower(suffix),
            adapter: adapter.to_owned(),
        }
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
        let matched = if host.is_ascii() && self.suffix.is_ascii() {
            let slen = self.suffix.len();
            host.len() >= slen
                && host[host.len() - slen..].eq_ignore_ascii_case(&self.suffix)
                && (host.len() == slen || host.as_bytes()[host.len() - slen - 1] == b'.')
        } else {
            let lowered = crate::case::go_to_lower_cow(host);
            lowered == self.suffix
                || (lowered.ends_with(&self.suffix)
                    && lowered
                        .as_bytes()
                        .get(lowered.len() - self.suffix.len() - 1)
                        == Some(&b'.'))
        };
        if matched {
            (true, self.adapter.clone())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.suffix
    }

    fn index_kind(&self) -> Option<RuleIndexKind<'_>> {
        if !self.suffix.is_empty() && !self.suffix.starts_with('.') {
            Some(RuleIndexKind::DomainSuffix(&self.suffix))
        } else {
            None
        }
    }
}

/// `DOMAIN-KEYWORD,<keyword>,<adapter>`
#[derive(Debug)]
pub struct DomainKeywordRule {
    keyword: String,
    adapter: String,
}

impl DomainKeywordRule {
    #[must_use]
    pub fn new(keyword: &str, adapter: &str) -> Self {
        Self {
            keyword: crate::case::go_to_lower(keyword),
            adapter: adapter.to_owned(),
        }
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
        let domain = crate::case::go_to_lower_cow(metadata.rule_host());
        let matched = domain.contains(&self.keyword);
        (matched, self.adapter.clone())
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.keyword
    }
}

/// `DOMAIN-REGEX,<regex>,<adapter>` (supports lookaround/backreferences via `fancy-regex`).
pub struct DomainRegexRule {
    raw: String,
    regex: FancyRegex,
    adapter: String,
}

impl fmt::Debug for DomainRegexRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainRegexRule")
            .field("raw", &self.raw)
            .field("adapter", &self.adapter)
            .finish()
    }
}

impl DomainRegexRule {
    pub fn new(pattern: &str, adapter: &str) -> Result<Self, RuleError> {
        let regex =
            mahoro_common::regexp::compile(pattern, true).map_err(RuleError::InvalidPayload)?;
        Ok(Self {
            raw: pattern.to_owned(),
            regex,
            adapter: adapter.to_owned(),
        })
    }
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
        let domain = crate::case::go_to_lower_cow(metadata.rule_host());
        let matched = self.regex.is_match(domain.as_ref()).unwrap_or(false);
        (matched, self.adapter.clone())
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.raw
    }
}

/// `DOMAIN-WILDCARD,<pattern>,<adapter>`
#[derive(Debug)]
pub struct DomainWildcardRule {
    pattern: String,
    adapter: String,
}

impl DomainWildcardRule {
    #[must_use]
    pub fn new(pattern: &str, adapter: &str) -> Self {
        Self {
            pattern: crate::case::go_to_lower(pattern),
            adapter: adapter.to_owned(),
        }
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
        let host = crate::case::go_to_lower_cow(metadata.rule_host());
        (
            wildcard::r#match(&self.pattern, &host),
            self.adapter.clone(),
        )
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.pattern
    }
}

/// `IP-CIDR` / `IP-CIDR6` / `SRC-IP-CIDR`
#[derive(Debug)]
pub struct IpCidrRule {
    raw: String,
    prefix: IpPrefix,
    range: IpRange,
    adapter: String,
    is_source_ip: bool,
    no_resolve: bool,
}

impl IpCidrRule {
    pub fn new(
        payload: &str,
        adapter: &str,
        is_source_ip: bool,
        no_resolve: bool,
    ) -> Result<Self, RuleError> {
        let prefix: IpPrefix = payload
            .parse()
            .map_err(|_| RuleError::InvalidPayload("payloadRule error".to_owned()))?;
        Ok(Self {
            raw: payload.to_owned(),
            prefix,
            range: prefix.to_range(),
            adapter: adapter.to_owned(),
            is_source_ip,
            no_resolve,
        })
    }
}

impl Rule for IpCidrRule {
    fn rule_type(&self) -> RuleType {
        if self.is_source_ip {
            RuleType::SrcIpCidr
        } else {
            RuleType::IpCidr
        }
    }

    fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> (bool, String) {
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
        if ip.is_some_and(|addr| self.range.contains(addr)) {
            (true, self.adapter.clone())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.raw
    }

    fn index_kind(&self) -> Option<RuleIndexKind<'_>> {
        if self.no_resolve {
            Some(RuleIndexKind::IpCidrNoResolve {
                prefix: self.prefix,
                is_source_ip: self.is_source_ip,
            })
        } else {
            None
        }
    }
}

/// `IP-SUFFIX` / `SRC-IP-SUFFIX` (matches trailing `bits` of IPv4/IPv6 address).
#[derive(Debug)]
pub struct IpSuffixRule {
    raw: String,
    ip_bytes: Vec<u8>,
    bits: usize,
    adapter: String,
    is_source_ip: bool,
    no_resolve: bool,
}

impl IpSuffixRule {
    pub fn new(
        payload: &str,
        adapter: &str,
        is_source_ip: bool,
        no_resolve: bool,
    ) -> Result<Self, RuleError> {
        let prefix: IpPrefix = payload
            .parse()
            .map_err(|_| RuleError::InvalidPayload("payloadRule error".to_owned()))?;
        let ip_bytes = match prefix.addr() {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        Ok(Self {
            raw: payload.to_owned(),
            ip_bytes,
            bits: usize::from(prefix.bits()),
            adapter: adapter.to_owned(),
            is_source_ip,
            no_resolve,
        })
    }
}

impl Rule for IpSuffixRule {
    fn rule_type(&self) -> RuleType {
        if self.is_source_ip {
            RuleType::SrcIpSuffix
        } else {
            RuleType::IpSuffix
        }
    }

    fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> (bool, String) {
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
        let Some(addr) = ip else {
            return (false, String::new());
        };
        let m_bytes: Vec<u8> = match addr {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        if m_bytes.len() != self.ip_bytes.len() {
            return (false, String::new());
        }
        let size = m_bytes.len();
        let full_bytes = self.bits / 8;
        let rem_bits = self.bits % 8;

        for i in 1..=full_bytes {
            if self.ip_bytes[size - i] != m_bytes[size - i] {
                return (false, String::new());
            }
        }
        if rem_bits != 0 {
            let shift = 8 - rem_bits;
            if (self.ip_bytes[size - full_bytes - 1] << shift)
                != (m_bytes[size - full_bytes - 1] << shift)
            {
                return (false, String::new());
            }
        }
        (true, self.adapter.clone())
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.raw
    }
}

/// `GEOIP` / `SRC-GEOIP` (matches against `Metadata.dst_geo_ip` / `src_geo_ip`).
#[derive(Debug)]
pub struct GeoIpRule {
    country: String,
    adapter: String,
    is_source_ip: bool,
    no_resolve: bool,
}

impl GeoIpRule {
    #[must_use]
    pub fn new(country: &str, adapter: &str, is_source_ip: bool, no_resolve: bool) -> Self {
        Self {
            country: country.to_ascii_lowercase(),
            adapter: adapter.to_owned(),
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
        if self.country == "lan" {
            let address = if self.is_source_ip {
                metadata.src_ip
            } else {
                metadata.dst_ip
            };
            return (address.is_some_and(is_lan), self.adapter.clone());
        }
        if let Some(matches) = helper.match_geoip {
            return (
                matches(&self.country, metadata, self.is_source_ip),
                self.adapter.clone(),
            );
        }
        let codes = if self.is_source_ip {
            metadata.src_geo_ip.as_deref()
        } else {
            metadata.dst_geo_ip.as_deref()
        };
        let matched =
            codes.is_some_and(|list| list.iter().any(|c| c.eq_ignore_ascii_case(&self.country)));
        (matched, self.adapter.clone())
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.country
    }
}

/// `GEOSITE,<site-code>,<adapter>`.
#[derive(Debug)]
pub struct GeoSiteRule {
    country: String,
    adapter: String,
}

impl GeoSiteRule {
    pub fn new(country: &str, adapter: &str) -> Result<Self, RuleError> {
        if country.is_empty() {
            return Err(RuleError::InvalidPayload(
                "geosite code cannot be empty".to_owned(),
            ));
        }
        Ok(Self {
            country: country.to_owned(),
            adapter: adapter.to_owned(),
        })
    }
}

impl Rule for GeoSiteRule {
    fn rule_type(&self) -> RuleType {
        RuleType::GeoSite
    }

    fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> (bool, String) {
        let host = crate::case::go_to_lower_cow(metadata.rule_host());
        let matched = !host.is_empty()
            && helper
                .match_geosite
                .is_some_and(|matches| matches(&self.country, &host));
        (matched, self.adapter.clone())
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.country
    }
}

/// `IP-ASN` / `SRC-IP-ASN`
#[derive(Debug)]
pub struct IpAsnRule {
    asn: String,
    adapter: String,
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
            asn: asn.to_owned(),
            adapter: adapter.to_owned(),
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
            return (
                matches(&self.asn, metadata, self.is_source_ip),
                self.adapter.clone(),
            );
        }
        let field = if self.is_source_ip {
            &metadata.src_ip_asn
        } else {
            &metadata.dst_ip_asn
        };
        let matched = field.split_whitespace().next() == Some(self.asn.as_str());
        (matched, self.adapter.clone())
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.asn
    }
}

/// `SRC-PORT` / `DST-PORT` / `IN-PORT`
#[derive(Debug)]
pub struct PortRule {
    raw: String,
    ranges: Vec<RangeInclusive<u16>>,
    rule_type: RuleType,
    adapter: String,
}

impl PortRule {
    pub fn new(payload: &str, adapter: &str, rule_type: RuleType) -> Result<Self, RuleError> {
        let ranges = parse_nonempty_rule_ranges(payload, |port| port as u16)?;
        Ok(Self {
            raw: payload.to_owned(),
            ranges,
            rule_type,
            adapter: adapter.to_owned(),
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
            (true, self.adapter.clone())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.raw
    }
}

/// `DSCP,<range list>,<adapter>`
#[derive(Debug)]
pub struct DscpRule {
    raw: String,
    ranges: Vec<RangeInclusive<u8>>,
    adapter: String,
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
            raw: payload.to_owned(),
            ranges,
            adapter: adapter.to_owned(),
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
        let matched = self.ranges.is_empty()
            || self
                .ranges
                .iter()
                .any(|range| range.contains(&metadata.dscp));
        (matched, self.adapter.clone())
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.raw
    }
}

fn inbound_values<'a>(payload: &'a str, field: &str) -> Result<Vec<&'a str>, RuleError> {
    payload
        .split('/')
        .map(|s| {
            let value = s.trim();
            if value.is_empty() {
                Err(RuleError::InvalidPayload(format!(
                    "in {field} couldn't be empty"
                )))
            } else {
                Ok(value)
            }
        })
        .collect()
}

/// `IN-USER,<user1/user2>,<adapter>`
#[derive(Debug)]
pub struct InUserRule {
    raw: String,
    users: Vec<String>,
    adapter: String,
}

impl InUserRule {
    pub fn new(payload: &str, adapter: &str) -> Result<Self, RuleError> {
        let users = inbound_values(payload, "user")?
            .into_iter()
            .map(str::to_owned)
            .collect();
        Ok(Self {
            raw: payload.to_owned(),
            users,
            adapter: adapter.to_owned(),
        })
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
        let matched = self.users.iter().any(|u| u == &metadata.in_user);
        (matched, self.adapter.clone())
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.raw
    }
}

/// `IN-NAME,<name1/name2>,<adapter>`
#[derive(Debug)]
pub struct InNameRule {
    raw: String,
    names: Vec<String>,
    adapter: String,
}

impl InNameRule {
    pub fn new(payload: &str, adapter: &str) -> Result<Self, RuleError> {
        let names = inbound_values(payload, "name")?
            .into_iter()
            .map(str::to_owned)
            .collect();
        Ok(Self {
            raw: payload.to_owned(),
            names,
            adapter: adapter.to_owned(),
        })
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
        let matched = self.names.iter().any(|n| n == &metadata.in_name);
        (matched, self.adapter.clone())
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.raw
    }
}

/// `IN-TYPE,<HTTP/SOCKS5/...>,<adapter>`
#[derive(Debug)]
pub struct InTypeRule {
    raw: String,
    types: Vec<InboundType>,
    adapter: String,
}

impl InTypeRule {
    pub fn new(payload: &str, adapter: &str) -> Result<Self, RuleError> {
        let mut types = Vec::new();
        for part in inbound_values(payload, "type")? {
            let upper = part.to_uppercase();
            if upper == "SOCKS" {
                types.extend([InboundType::Socks4, InboundType::Socks5]);
            } else {
                types.push(InboundType::parse(&upper).map_err(RuleError::InvalidPayload)?);
            }
        }
        Ok(Self {
            raw: payload.to_uppercase(),
            types,
            adapter: adapter.to_owned(),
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
        let matched = self.types.contains(&metadata.inbound_type);
        (matched, self.adapter.clone())
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.raw
    }
}

/// `PROCESS-NAME*` / `PROCESS-PATH*` (exact, regex, wildcard).
pub struct ProcessRule {
    raw: String,
    matcher: ProcessMatcher,
    rule_type: RuleType,
    adapter: String,
}

enum ProcessMatcher {
    Exact,
    Regex(Box<FancyRegex>),
    Wildcard(String),
}

impl fmt::Debug for ProcessRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessRule")
            .field("raw", &self.raw)
            .field("rule_type", &self.rule_type)
            .field("adapter", &self.adapter)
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
            raw: payload.to_owned(),
            matcher,
            rule_type,
            adapter: adapter.to_owned(),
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
            _ => return (false, self.adapter.clone()),
        };
        let matched = match &self.matcher {
            ProcessMatcher::Exact => equal_fold(target, &self.raw),
            ProcessMatcher::Regex(regex) => regex.is_match(target).unwrap_or(false),
            ProcessMatcher::Wildcard(pattern) => wildcard::r#match(pattern, &go_to_lower(target)),
        };
        (matched, self.adapter.clone())
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.raw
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
        let network = match payload.to_ascii_uppercase().as_str() {
            "TCP" => Network::Tcp,
            "UDP" => Network::Udp,
            _ => {
                return Err(RuleError::InvalidPayload(
                    "unsupported network type, only TCP/UDP".to_owned(),
                ));
            }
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
        (metadata.network == self.network, self.adapter.clone())
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        self.network.as_str()
    }
}

/// `UID,<uid1/uid2-uid3>,<adapter>`
#[derive(Debug)]
pub struct UidRule {
    raw: String,
    ranges: Vec<RangeInclusive<u32>>,
    adapter: String,
}

impl UidRule {
    pub fn new(payload: &str, adapter: &str) -> Result<Self, RuleError> {
        if !cfg!(any(target_os = "linux", target_os = "android")) {
            return Err(RuleError::UidUnsupported);
        }
        let ranges = parse_nonempty_rule_ranges(payload, |uid| uid as u32)?;
        Ok(Self {
            raw: payload.to_owned(),
            ranges,
            adapter: adapter.to_owned(),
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
            (true, self.adapter.clone())
        } else {
            (false, String::new())
        }
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.raw
    }
}

/// `REMATCH-NAME,<name[/name...]>,<adapter>`
#[derive(Debug)]
pub struct RematchNameRule {
    raw: String,
    names: Vec<String>,
    adapter: String,
}

impl RematchNameRule {
    pub fn new(payload: &str, adapter: &str) -> Result<Self, RuleError> {
        let names: Vec<_> = payload
            .split('/')
            .map(str::trim)
            .map(str::to_owned)
            .collect();
        if names.iter().any(String::is_empty) {
            return Err(RuleError::EmptyRematchName);
        }
        Ok(Self {
            raw: payload.to_owned(),
            names,
            adapter: adapter.to_owned(),
        })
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
        (
            self.names.contains(&metadata.rematch_name),
            self.adapter.clone(),
        )
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.raw
    }
}

/// `RULE-SET,<provider-name>,<adapter>[,no-resolve|src]`
#[derive(Debug)]
pub struct RuleSetRefRule {
    provider_name: String,
    adapter: String,
    is_source_ip: bool,
    no_resolve: bool,
}

impl RuleSetRefRule {
    #[must_use]
    pub fn new(provider_name: &str, adapter: &str, is_source_ip: bool, no_resolve: bool) -> Self {
        Self {
            provider_name: provider_name.to_owned(),
            adapter: adapter.to_owned(),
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
            let matched = match_rule_set(&self.provider_name, metadata, helper);
            helper.resolve_ip = resolve;
            matched
        } else {
            match_rule_set(&self.provider_name, metadata, helper)
        };
        if self.is_source_ip {
            metadata.swap_src_dst();
        }
        (matched, self.adapter.clone())
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.provider_name
    }

    fn provider_names(&self) -> Vec<String> {
        vec![self.provider_name.clone()]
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
