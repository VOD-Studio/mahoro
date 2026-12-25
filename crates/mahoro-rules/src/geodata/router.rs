//! V2Ray `geosite.dat` / `geoip.dat` protobuf schema and domain/IP matcher groups.
//!
//! Ported from `reference/mihomo/component/geodata/router/` (`config.proto`, `condition.go`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};
use prost::{Enumeration, Message, Oneof};
use regex::RegexSet;

use crate::cidr::{CidrError, IpCidrSet, IpPrefix};
use crate::strmatcher::{MatcherGroup, MatcherType, compile_regex_set_chunks};
use crate::trie::{DomainError, DomainSet, DomainSetBuilder};

/// Protobuf `Domain.Type` (`config.proto:12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
#[repr(i32)]
pub enum DomainType {
    /// Substring match (`Plain = 0`).
    Plain = 0,
    /// Regular expression match (`Regex = 1`).
    Regex = 1,
    /// Root/suffix domain match (`Domain = 2`).
    Domain = 2,
    /// Exact full domain match (`Full = 3`).
    Full = 3,
}

impl DomainType {
    /// Maps this protobuf enum to [`MatcherType`].
    #[must_use]
    pub const fn to_matcher_type(self) -> MatcherType {
        match self {
            Self::Plain => MatcherType::Substr,
            Self::Regex => MatcherType::Regex,
            Self::Domain => MatcherType::Domain,
            Self::Full => MatcherType::Full,
        }
    }
}

/// Protobuf `Domain.Attribute.typed_value` (`config.proto:32`).
#[derive(Clone, PartialEq, Eq, Oneof)]
pub enum TypedValue {
    /// Boolean attribute value (`field 2`).
    #[prost(bool, tag = "2")]
    BoolValue(bool),
    /// Signed 64-bit integer attribute value (`field 3`).
    #[prost(int64, tag = "3")]
    IntValue(i64),
}

/// Protobuf `Domain.Attribute` (`config.proto:29`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct DomainAttribute {
    /// Attribute key (`field 1`).
    #[prost(string, tag = "1")]
    pub key: String,
    /// Typed attribute value (`fields 2..3`).
    #[prost(oneof = "TypedValue", tags = "2, 3")]
    pub typed_value: Option<TypedValue>,
}

/// Protobuf `Domain` (`config.proto:10`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Domain {
    /// Domain matching type (`field 1`).
    #[prost(enumeration = "DomainType", tag = "1")]
    pub r#type: i32,
    /// Domain pattern value (`field 2`).
    #[prost(string, tag = "2")]
    pub value: String,
    /// Optional domain attributes used for `@attr` filtering (`field 3`).
    #[prost(message, repeated, tag = "3")]
    pub attribute: Vec<DomainAttribute>,
}

impl Domain {
    /// Decodes the enum discriminant into [`DomainType`].
    pub fn domain_type(&self) -> Result<DomainType, RouterError> {
        DomainType::try_from(self.r#type)
            .map_err(|_| RouterError::UnsupportedDomainType(self.r#type))
    }
}

/// Protobuf `CIDR` (`config.proto:43`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Cidr {
    /// Raw 4-byte IPv4 or 16-byte IPv6 address (`field 1`).
    #[prost(bytes = "vec", tag = "1")]
    pub ip: Vec<u8>,
    /// Prefix length in bits (`field 2`).
    #[prost(uint32, tag = "2")]
    pub prefix: u32,
}

/// Protobuf `GeoIP` (`config.proto:51`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct GeoIp {
    /// Country or list code (`field 1`).
    #[prost(string, tag = "1")]
    pub country_code: String,
    /// List of CIDR prefixes (`field 2`).
    #[prost(message, repeated, tag = "2")]
    pub cidr: Vec<Cidr>,
    /// Reverse match flag (`field 3`).
    #[prost(bool, tag = "3")]
    pub reverse_match: bool,
}

/// Protobuf `GeoIPList` (`config.proto:57`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct GeoIpList {
    /// Repeated `GeoIP` entries (`field 1`).
    #[prost(message, repeated, tag = "1")]
    pub entry: Vec<GeoIp>,
}

/// Protobuf `GeoSite` (`config.proto:61`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct GeoSite {
    /// Site list code (`field 1`).
    #[prost(string, tag = "1")]
    pub country_code: String,
    /// Domain rules in this site list (`field 2`).
    #[prost(message, repeated, tag = "2")]
    pub domain: Vec<Domain>,
}

/// Protobuf `GeoSiteList` (`config.proto:66`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct GeoSiteList {
    /// Repeated `GeoSite` entries (`field 1`).
    #[prost(message, repeated, tag = "1")]
    pub entry: Vec<GeoSite>,
}

/// Errors produced when building domain/IP matchers from geodata protobuf records.
#[derive(Debug)]
pub enum RouterError {
    /// Unknown `Domain.Type` discriminant.
    UnsupportedDomainType(i32),
    /// Invalid regex pattern.
    Regex(regex::Error),
    /// Invalid domain pattern for `DomainSet`.
    Domain(DomainError),
    /// Invalid IP bytes or prefix length in `CIDR`.
    InvalidCidr(String),
    /// Underlying CIDR set error.
    Cidr(CidrError),
}

impl fmt::Display for RouterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedDomainType(t) => write!(f, "unsupported domain type {t}"),
            Self::Regex(e) => write!(f, "failed to create domain matcher, base error: {e}"),
            Self::Domain(e) => write!(f, "{e}"),
            Self::InvalidCidr(msg) => write!(f, "error when loading GeoIP: {msg}"),
            Self::Cidr(e) => write!(f, "error when loading GeoIP: {e}"),
        }
    }
}

impl std::error::Error for RouterError {}

impl From<regex::Error> for RouterError {
    fn from(err: regex::Error) -> Self {
        Self::Regex(err)
    }
}

impl From<DomainError> for RouterError {
    fn from(err: DomainError) -> Self {
        Self::Domain(err)
    }
}

impl From<CidrError> for RouterError {
    fn from(err: CidrError) -> Self {
        Self::Cidr(err)
    }
}

/// Unified domain matcher interface mirroring `router.DomainMatcher`.
pub trait DomainMatcher: Send + Sync {
    /// Returns `true` if `domain` matches.
    fn apply_domain(&self, domain: &str) -> bool;
    /// Returns the original count of domain entries.
    fn count(&self) -> usize;
}

/// Streaming builder for [`SuccinctDomainMatcher`] that feeds entries directly into
/// [`DomainSetBuilder`] without materializing an intermediate `Vec<Domain>`.
#[derive(Default)]
pub(crate) struct SuccinctDomainMatcherBuilder {
    builder: DomainSetBuilder,
    plain_matchers: Vec<Box<str>>,
    regex_patterns: Vec<String>,
    suffix_buf: String,
    count: usize,
}

impl SuccinctDomainMatcherBuilder {
    pub(crate) fn push(&mut self, domain_type: DomainType, value: &str) -> Result<(), RouterError> {
        match domain_type {
            DomainType::Plain => {
                self.plain_matchers.push(value.into());
            }
            DomainType::Regex => {
                self.regex_patterns.push(value.to_owned());
            }
            DomainType::Domain => {
                self.suffix_buf.clear();
                self.suffix_buf.push_str("+.");
                self.suffix_buf.push_str(value);
                self.builder.insert(&self.suffix_buf)?;
            }
            DomainType::Full => {
                self.builder.insert(value)?;
            }
        }
        self.count += 1;
        Ok(())
    }

    pub(crate) fn build(mut self) -> Result<SuccinctDomainMatcher, RouterError> {
        let regex_refs: Vec<&str> = self.regex_patterns.iter().map(String::as_str).collect();
        let regex_sets = compile_regex_set_chunks(&regex_refs)?
            .into_iter()
            .map(|(set, _)| set)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        drop(self.regex_patterns);
        drop(self.suffix_buf);
        let plain_ac = if self.plain_matchers.is_empty() {
            None
        } else {
            const DFA_BUDGET: usize = if cfg!(feature = "low-memory") {
                4_096
            } else {
                32_768
            };
            let total_bytes: usize = self.plain_matchers.iter().map(|p| p.len()).sum();
            if total_bytes <= DFA_BUDGET
                && let Ok(dfa) = AhoCorasickBuilder::new()
                    .kind(Some(AhoCorasickKind::DFA))
                    .match_kind(MatchKind::Standard)
                    .build(self.plain_matchers.iter().map(Box::as_ref))
            {
                Some(dfa)
            } else {
                AhoCorasick::new(self.plain_matchers.iter().map(Box::as_ref)).ok()
            }
        };
        let plain_fallback = if plain_ac.is_some() {
            Box::new([])
        } else {
            self.plain_matchers.into_boxed_slice()
        };
        Ok(SuccinctDomainMatcher {
            set: self.builder.build(),
            plain_ac,
            plain_matchers: plain_fallback,
            regex_sets,
            count: self.count,
        })
    }
}

/// Succinct-trie backed domain matcher (`NewSuccinctMatcherGroup`).
#[derive(Debug)]
pub struct SuccinctDomainMatcher {
    set: Option<DomainSet>,
    plain_ac: Option<AhoCorasick>,
    plain_matchers: Box<[Box<str>]>,
    regex_sets: Box<[RegexSet]>,
    count: usize,
}

impl SuccinctDomainMatcher {
    /// Builds a succinct domain matcher from protobuf [`Domain`] entries.
    pub fn from_domains(domains: &[Domain]) -> Result<Self, RouterError> {
        let mut acc = SuccinctDomainMatcherBuilder::default();
        for d in domains {
            acc.push(d.domain_type()?, &d.value)?;
        }
        acc.build()
    }
}

impl DomainMatcher for SuccinctDomainMatcher {
    fn apply_domain(&self, domain: &str) -> bool {
        if let Some(ref set) = self.set
            && set.has(domain)
        {
            return true;
        }
        if self.plain_ac.is_none() && self.plain_matchers.is_empty() && self.regex_sets.is_empty() {
            return false;
        }
        let lowered = crate::case::go_to_lower_cow(domain);
        self.plain_ac
            .as_ref()
            .is_some_and(|ac| ac.is_match(lowered.as_ref()))
            || self
                .plain_matchers
                .iter()
                .any(|pat| lowered.contains(pat.as_ref()))
            || self.regex_sets.iter().any(|set| set.is_match(&lowered))
    }

    fn count(&self) -> usize {
        self.count
    }
}

/// Streaming builder for [`MphDomainMatcher`] without materializing `Vec<Domain>`.
#[derive(Default)]
pub(crate) struct MphDomainMatcherBuilder {
    group: MatcherGroup,
    regex_patterns: Vec<String>,
    count: usize,
}

impl MphDomainMatcherBuilder {
    pub(crate) fn push(&mut self, domain_type: DomainType, value: &str) -> Result<(), RouterError> {
        match domain_type.to_matcher_type() {
            MatcherType::Regex => self.regex_patterns.push(value.to_owned()),
            mtype => {
                self.group.add_pattern(value, mtype)?;
            }
        }
        self.count += 1;
        Ok(())
    }

    pub(crate) fn build(mut self) -> Result<MphDomainMatcher, RouterError> {
        if !self.regex_patterns.is_empty() {
            let regex_refs: Vec<&str> = self.regex_patterns.iter().map(String::as_str).collect();
            self.group.add_regex_patterns(&regex_refs)?;
        }
        Ok(MphDomainMatcher {
            group: self.group,
            count: self.count,
        })
    }
}

/// Hash-indexed matcher group (`NewMphMatcherGroup`).
#[derive(Debug)]
pub struct MphDomainMatcher {
    group: MatcherGroup,
    count: usize,
}

impl MphDomainMatcher {
    /// Builds an indexed domain matcher group from protobuf [`Domain`] entries.
    pub fn from_domains(domains: &[Domain]) -> Result<Self, RouterError> {
        let mut acc = MphDomainMatcherBuilder::default();
        for d in domains {
            acc.push(d.domain_type()?, &d.value)?;
        }
        acc.build()
    }
}

impl DomainMatcher for MphDomainMatcher {
    fn apply_domain(&self, domain: &str) -> bool {
        let lowered = crate::case::go_to_lower_cow(domain);
        self.group.is_match(&lowered)
    }

    fn count(&self) -> usize {
        self.count
    }
}

/// Negated domain matcher (`NewNotDomainMatcherGroup`).
pub struct NotDomainMatcher<M: DomainMatcher>(pub M);

impl<M: DomainMatcher> DomainMatcher for NotDomainMatcher<M> {
    fn apply_domain(&self, domain: &str) -> bool {
        !self.0.apply_domain(domain)
    }

    fn count(&self) -> usize {
        self.0.count()
    }
}

/// Unified IP matcher interface mirroring `router.IPMatcher`.
pub trait IpMatcher: Send + Sync {
    /// Returns `true` if `ip` matches.
    fn match_ip(&self, ip: IpAddr) -> bool;
    /// Returns the original CIDR entry count.
    fn count(&self) -> usize;
}

/// `IpCidrSet`-backed GeoIP matcher (`NewGeoIPMatcher`).
#[derive(Debug)]
pub struct GeoIpMatcher {
    cidr_set: IpCidrSet,
    count: usize,
}

impl GeoIpMatcher {
    /// Builds a merged [`GeoIpMatcher`] from protobuf [`Cidr`] entries.
    pub fn from_cidrs(cidrs: &[Cidr]) -> Result<Self, RouterError> {
        let mut cidr_set = IpCidrSet::new();
        for c in cidrs {
            let addr = match c.ip.len() {
                4 => IpAddr::V4(Ipv4Addr::new(c.ip[0], c.ip[1], c.ip[2], c.ip[3])),
                16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&c.ip);
                    IpAddr::V6(Ipv6Addr::from(octets))
                }
                len => {
                    return Err(RouterError::InvalidCidr(format!(
                        "invalid IP byte length: {len}"
                    )));
                }
            };
            let bits = u8::try_from(c.prefix)
                .map_err(|_| RouterError::InvalidCidr(format!("invalid prefix: {}", c.prefix)))?;
            let prefix = IpPrefix::new(addr, bits).ok_or_else(|| {
                RouterError::InvalidCidr(format!("prefix out of range: {addr}/{bits}"))
            })?;
            cidr_set.add_ip_cidr(prefix);
        }
        cidr_set.merge();
        Ok(Self {
            cidr_set,
            count: cidrs.len(),
        })
    }
}

impl IpMatcher for GeoIpMatcher {
    fn match_ip(&self, ip: IpAddr) -> bool {
        self.cidr_set.is_contain(ip)
    }

    fn count(&self) -> usize {
        self.count
    }
}

/// Negated IP matcher (`NewNotIpMatcherGroup`).
pub struct NotIpMatcher<M: IpMatcher>(pub M);

impl<M: IpMatcher> IpMatcher for NotIpMatcher<M> {
    fn match_ip(&self, ip: IpAddr) -> bool {
        !self.0.match_ip(ip)
    }

    fn count(&self) -> usize {
        self.0.count()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Cidr, Domain, DomainAttribute, DomainMatcher, DomainType, GeoIp, GeoIpList, GeoIpMatcher,
        GeoSite, GeoSiteList, IpMatcher, MphDomainMatcher, NotDomainMatcher, NotIpMatcher,
        SuccinctDomainMatcher, TypedValue,
    };
    use prost::Message;

    #[test]
    fn protobuf_roundtrip_and_matchers() {
        let site_list = GeoSiteList {
            entry: vec![GeoSite {
                country_code: "CN".to_owned(),
                domain: vec![
                    Domain {
                        r#type: DomainType::Domain as i32,
                        value: "baidu.com".to_owned(),
                        attribute: vec![DomainAttribute {
                            key: "cn".to_owned(),
                            typed_value: Some(TypedValue::BoolValue(true)),
                        }],
                    },
                    Domain {
                        r#type: DomainType::Full as i32,
                        value: "exact.cn".to_owned(),
                        attribute: vec![],
                    },
                    Domain {
                        r#type: DomainType::Plain as i32,
                        value: "qqmusic".to_owned(),
                        attribute: vec![],
                    },
                    Domain {
                        r#type: DomainType::Regex as i32,
                        value: r"^img[0-9]+\.test\.cn$".to_owned(),
                        attribute: vec![],
                    },
                ],
            }],
        };

        let encoded = site_list.encode_to_vec();
        let decoded = GeoSiteList::decode(encoded.as_slice()).unwrap();
        assert_eq!(decoded, site_list);

        let domains = &decoded.entry[0].domain;
        let succinct = SuccinctDomainMatcher::from_domains(domains).unwrap();
        let mph = MphDomainMatcher::from_domains(domains).unwrap();
        assert_eq!(succinct.count(), 4);
        assert_eq!(mph.count(), 4);

        for (host, expected) in [
            ("baidu.com", true),
            ("www.baidu.com", true),
            ("notbaidu.com", false),
            ("exact.cn", true),
            ("sub.exact.cn", false),
            ("a.qqmusic.org", true),
            ("A.QQMusic.ORG", true),
            ("img9.test.cn", true),
            ("IMG9.TEST.CN", true),
            ("imgx.test.cn", false),
        ] {
            assert_eq!(succinct.apply_domain(host), expected, "succinct {host}");
            assert_eq!(mph.apply_domain(host), expected, "mph {host}");
        }

        let negated = NotDomainMatcher(succinct);
        assert!(!negated.apply_domain("www.baidu.com"));
        assert!(negated.apply_domain("example.org"));

        let ip_list = GeoIpList {
            entry: vec![GeoIp {
                country_code: "PRIVATE".to_owned(),
                cidr: vec![
                    Cidr {
                        ip: vec![10, 0, 0, 0],
                        prefix: 8,
                    },
                    Cidr {
                        ip: vec![0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        prefix: 7,
                    },
                ],
                reverse_match: false,
            }],
        };
        let ip_bytes = ip_list.encode_to_vec();
        let ip_decoded = GeoIpList::decode(ip_bytes.as_slice()).unwrap();
        let ip_matcher = GeoIpMatcher::from_cidrs(&ip_decoded.entry[0].cidr).unwrap();
        assert_eq!(ip_matcher.count(), 2);
        assert!(ip_matcher.match_ip("10.1.2.3".parse().unwrap()));
        assert!(ip_matcher.match_ip("fd00::1".parse().unwrap()));
        assert!(!ip_matcher.match_ip("1.1.1.1".parse().unwrap()));

        let not_ip = NotIpMatcher(ip_matcher);
        assert!(not_ip.match_ip("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn merged_regex_set_matches_multiple_patterns_and_rejects_invalid() {
        let domains = vec![
            Domain {
                r#type: DomainType::Regex as i32,
                value: r"^img[0-9]+\.cdn\.example$".to_owned(),
                attribute: vec![],
            },
            Domain {
                r#type: DomainType::Regex as i32,
                value: r"^video-[a-z]+\.stream\.net$".to_owned(),
                attribute: vec![],
            },
            Domain {
                r#type: DomainType::Plain as i32,
                value: "analytics".to_owned(),
                attribute: vec![],
            },
        ];

        let succinct = SuccinctDomainMatcher::from_domains(&domains).unwrap();
        let mph = MphDomainMatcher::from_domains(&domains).unwrap();
        for (host, expected) in [
            ("img01.cdn.example", true),
            ("IMG99.CDN.EXAMPLE", true),
            ("video-hk.stream.net", true),
            ("a.analytics.org", true),
            ("imgx.cdn.example", false),
            ("video-123.stream.net", false),
        ] {
            assert_eq!(succinct.apply_domain(host), expected, "succinct {host}");
            assert_eq!(mph.apply_domain(host), expected, "mph {host}");
        }

        let invalid = [Domain {
            r#type: DomainType::Regex as i32,
            value: "[unclosed".to_owned(),
            attribute: vec![],
        }];
        assert!(SuccinctDomainMatcher::from_domains(&invalid).is_err());
        assert!(MphDomainMatcher::from_domains(&invalid).is_err());
    }
}
