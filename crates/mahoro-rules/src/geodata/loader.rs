//! Geodata (`geosite.dat` / `geoip.dat`) standard and streaming memconservative loaders,
//! `@attr` filtering, and `!` negation support.
//!
//! Ported from `reference/mihomo/component/geodata/` (`attr.go`, `utils.go`,
//! `standard/standard.go`, `memconservative/decode.go`, `memconservative/memc.go`).

use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, Cursor, Read, Seek};
use std::path::Path;

use prost::Message;
use prost::encoding::{
    DecodeContext, WireType, check_wire_type, decode_key, decode_varint, skip_field,
};

use crate::geodata::router::{
    Cidr, Domain, DomainMatcher, DomainType, GeoIp, GeoIpList, GeoIpMatcher, GeoSite, GeoSiteList,
    IpMatcher, MphDomainMatcher, MphDomainMatcherBuilder, NotDomainMatcher, NotIpMatcher,
    RouterError, SuccinctDomainMatcher, SuccinctDomainMatcherBuilder,
};

#[cfg(feature = "embed")]
mod validation;
#[cfg(feature = "embed")]
pub use validation::{validate_geoip, validate_geosite};

/// Geodata loader strategy (`geodata-loader: standard | memconservative`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LoaderKind {
    /// Unmarshals the full `.dat` protobuf into memory.
    Standard,
    /// Streams top-level entries from disk/reader and only unmarshals matching list codes.
    #[default]
    MemConservative,
}

impl LoaderKind {
    /// Parses a mihomo `geodata-loader` config string (`standard`, `memconservative`, `memc`).
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "standard" => Self::Standard,
            _ => Self::MemConservative,
        }
    }
}

/// GeoSite domain matcher strategy (`geosite-matcher: succinct | mph`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SiteMatcherKind {
    /// Compact succinct LOUDS `DomainSet` (default).
    #[default]
    Succinct,
    /// Hash-indexed `MatcherGroup` (`mph` / `hybrid`).
    Mph,
}

impl SiteMatcherKind {
    /// Parses a mihomo `geosite-matcher` config string.
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "mph" | "hybrid" => Self::Mph,
            _ => Self::Succinct,
        }
    }
}

/// Errors returned by geodata loading or query parsing.
#[derive(Debug)]
pub enum GeodataError {
    /// Empty country/list code.
    EmptyCode,
    /// Requested country/site code was not found in the `.dat` file.
    NotFound(String),
    /// Invalid or corrupt protobuf wire framing in `.dat` file.
    InvalidFile(&'static str),
    /// Protobuf decode error.
    Decode(prost::DecodeError),
    /// Matcher construction error.
    Router(RouterError),
    /// Underlying I/O error.
    Io(io::Error),
}

impl fmt::Display for GeodataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCode => f.write_str("country code could not be empty"),
            Self::NotFound(code) => write!(f, "code not found: {code}"),
            Self::InvalidFile(msg) => f.write_str(msg),
            Self::Decode(e) => write!(f, "{e}"),
            Self::Router(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for GeodataError {}

impl From<io::Error> for GeodataError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<prost::DecodeError> for GeodataError {
    fn from(err: prost::DecodeError) -> Self {
        Self::Decode(err)
    }
}

impl From<RouterError> for GeodataError {
    fn from(err: RouterError) -> Self {
        Self::Router(err)
    }
}

/// Parsed `@attr` filter list mirroring `component/geodata/attr.go`.
#[derive(Debug, Clone, Default)]
pub struct AttributeList {
    attrs: Vec<String>,
}

impl AttributeList {
    /// Parses raw `@`-split attribute tokens (trimmed and lowercased, ignoring empty entries).
    #[must_use]
    pub fn parse<'a>(raw: impl IntoIterator<Item = &'a str>) -> Self {
        let attrs = raw
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        Self { attrs }
    }

    /// Returns `true` if every attribute key in this list is present on `domain` (case-insensitive).
    #[must_use]
    pub fn matches(&self, domain: &Domain) -> bool {
        self.attrs.iter().all(|needle| {
            domain
                .attribute
                .iter()
                .any(|attr| attr.key.eq_ignore_ascii_case(needle))
        })
    }

    /// Returns `true` when no attribute filters are active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.attrs.is_empty()
    }
}

/// Loads `GeoIP` CIDRs for `country` from full `.dat` bytes using the standard loader.
pub fn load_ip_standard(bytes: &[u8], country: &str) -> Result<Vec<Cidr>, GeodataError> {
    let list = GeoIpList::decode(bytes)?;
    for entry in list.entry {
        if entry.country_code.eq_ignore_ascii_case(country) {
            return Ok(entry.cidr);
        }
    }
    Err(GeodataError::NotFound(country.to_owned()))
}

/// Loads `GeoSite` domains for `list_name` from full `.dat` bytes using the standard loader.
pub fn load_site_standard(bytes: &[u8], list_name: &str) -> Result<Vec<Domain>, GeodataError> {
    let list = GeoSiteList::decode(bytes)?;
    for entry in list.entry {
        if entry.country_code.eq_ignore_ascii_case(list_name) {
            return Ok(entry.domain);
        }
    }
    Err(GeodataError::NotFound(list_name.to_owned()))
}

/// Streaming seek-based protobuf entry extractor mirroring `memconservative/decode.go:emitBytes`.
///
/// Scans top-level repeated field 1 (wire tag `0x0a`) entries, checks sub-field 1 (`country_code`,
/// wire tag `0x0a`) without deserializing the rest of the entry, and returns the raw serialized
/// bytes of the matching entry only.
pub fn emit_entry_bytes<R: Read + Seek>(
    reader: &mut R,
    code: &str,
) -> Result<Vec<u8>, GeodataError> {
    let mut buf = BufReader::with_capacity(16 * 1024, reader);
    let mut varint_buf = Vec::with_capacity(10);
    let mut name_bytes = Vec::new();

    loop {
        let Some(tag) = read_opt_byte(&mut buf)? else {
            return Err(GeodataError::NotFound(code.to_owned()));
        };
        if tag != 0x0a {
            return Err(GeodataError::InvalidFile("invalid geodata file"));
        }

        let entry_len = read_varint(&mut buf, &mut varint_buf)?;

        let inner_tag = read_req_byte(&mut buf)?;
        if inner_tag != 0x0a {
            return Err(GeodataError::InvalidFile("invalid geodata file"));
        }

        let code_len = read_varint(&mut buf, &mut varint_buf)?;
        let code_len_usize = usize::try_from(code_len)
            .map_err(|_| GeodataError::InvalidFile("invalid geodata varint length"))?;
        name_bytes.resize(code_len_usize, 0);
        buf.read_exact(&mut name_bytes).map_err(map_eof)?;

        let prefix_len = 1u64
            .saturating_add(varint_buf.len() as u64)
            .saturating_add(code_len);

        if String::from_utf8_lossy(&name_bytes).eq_ignore_ascii_case(code) {
            let total_len = usize::try_from(entry_len)
                .map_err(|_| GeodataError::InvalidFile("invalid geodata varint length"))?;
            let mut result = vec![0u8; total_len];
            let mut pos = 0;
            if pos >= result.len() {
                return Err(GeodataError::InvalidFile("invalid geodata file"));
            }
            result[pos] = 0x0a;
            pos += 1;
            let vlen = varint_buf.len();
            if pos + vlen + name_bytes.len() > result.len() {
                return Err(GeodataError::InvalidFile(
                    "failed to read expected length of bytes",
                ));
            }
            result[pos..pos + vlen].copy_from_slice(&varint_buf);
            pos += vlen;
            result[pos..pos + name_bytes.len()].copy_from_slice(&name_bytes);
            pos += name_bytes.len();
            buf.read_exact(&mut result[pos..]).map_err(map_eof)?;
            return Ok(result);
        }

        let skip = i64::try_from(entry_len)
            .map_err(|_| GeodataError::InvalidFile("invalid geodata varint length"))?
            - i64::try_from(prefix_len)
                .map_err(|_| GeodataError::InvalidFile("invalid geodata varint length"))?;
        // 小列表通常已在预读缓冲中，普通 seek 会丢弃后续列表并重复读盘。
        buf.seek_relative(skip)?;
    }
}

/// Loads `GeoIP` CIDRs for `country` from a file path using the selected [`LoaderKind`].
pub fn load_ip_from_path(
    path: impl AsRef<Path>,
    country: &str,
    loader: LoaderKind,
) -> Result<Vec<Cidr>, GeodataError> {
    match loader {
        LoaderKind::Standard => {
            let bytes = std::fs::read(path)?;
            load_ip_standard(&bytes, country)
        }
        LoaderKind::MemConservative => {
            let mut file = File::open(path)?;
            let raw = emit_entry_bytes(&mut file, country)?;
            let entry = GeoIp::decode(raw.as_slice())?;
            Ok(entry.cidr)
        }
    }
}

/// Loads `GeoSite` domains for `list_name` from a file path using the selected [`LoaderKind`].
pub fn load_site_from_path(
    path: impl AsRef<Path>,
    list_name: &str,
    loader: LoaderKind,
) -> Result<Vec<Domain>, GeodataError> {
    match loader {
        LoaderKind::Standard => {
            let bytes = std::fs::read(path)?;
            load_site_standard(&bytes, list_name)
        }
        LoaderKind::MemConservative => {
            let mut file = File::open(path)?;
            let raw = emit_entry_bytes(&mut file, list_name)?;
            let entry = GeoSite::decode(raw.as_slice())?;
            Ok(entry.domain)
        }
    }
}

/// Loads a [`DomainMatcher`] from `geosite.dat` bytes, honoring `!` negation and `@attr` filters
/// (mirroring `geodata.LoadGeoSiteMatcher` in `utils.go:69`).
pub fn build_geosite_matcher_from_bytes(
    geosite_bytes: &[u8],
    query: &str,
    loader: LoaderKind,
    matcher_kind: SiteMatcherKind,
) -> Result<Box<dyn DomainMatcher>, GeodataError> {
    let (negated, list_name, attrs) = parse_geosite_query(query)?;
    match loader {
        LoaderKind::Standard => {
            let mut domains = load_site_standard(geosite_bytes, &list_name)?;
            if !attrs.is_empty() {
                domains.retain(|d| attrs.matches(d));
            }
            finish_geosite_domains(&domains, matcher_kind, negated)
        }
        LoaderKind::MemConservative => {
            let mut cursor = Cursor::new(geosite_bytes);
            let raw = emit_entry_bytes(&mut cursor, &list_name)?;
            build_geosite_matcher_streaming(raw, &attrs, matcher_kind, negated)
        }
    }
}

/// Loads and compiles a GeoSite list using the configured file loader.
pub fn build_geosite_matcher_from_path(
    path: &Path,
    query: &str,
    loader: LoaderKind,
    matcher_kind: SiteMatcherKind,
) -> Result<Box<dyn DomainMatcher>, GeodataError> {
    let (negated, list_name, attrs) = parse_geosite_query(query)?;
    match loader {
        LoaderKind::Standard => {
            let mut domains = load_site_from_path(path, &list_name, LoaderKind::Standard)?;
            if !attrs.is_empty() {
                domains.retain(|d| attrs.matches(d));
            }
            finish_geosite_domains(&domains, matcher_kind, negated)
        }
        LoaderKind::MemConservative => {
            let mut file = File::open(path)?;
            let raw = emit_entry_bytes(&mut file, &list_name)?;
            build_geosite_matcher_streaming(raw, &attrs, matcher_kind, negated)
        }
    }
}

fn parse_geosite_query(query: &str) -> Result<(bool, String, AttributeList), GeodataError> {
    if query.is_empty() {
        return Err(GeodataError::EmptyCode);
    }
    let (negated, rest) = match query.strip_prefix('!') {
        Some(r) => (true, r),
        None => (false, query),
    };
    if rest.is_empty() {
        return Err(GeodataError::EmptyCode);
    }

    let lowered = rest.to_ascii_lowercase();
    let mut parts = lowered.split('@');
    let list_name = parts.next().unwrap_or("").trim();
    if list_name.is_empty() {
        return Err(GeodataError::EmptyCode);
    }
    let attrs = AttributeList::parse(parts);
    Ok((negated, list_name.to_owned(), attrs))
}

fn finish_geosite_domains(
    domains: &[Domain],
    matcher_kind: SiteMatcherKind,
    negated: bool,
) -> Result<Box<dyn DomainMatcher>, GeodataError> {
    match matcher_kind {
        SiteMatcherKind::Succinct => {
            let m = SuccinctDomainMatcher::from_domains(domains)?;
            if negated {
                Ok(Box::new(NotDomainMatcher(m)))
            } else {
                Ok(Box::new(m))
            }
        }
        SiteMatcherKind::Mph => {
            let m = MphDomainMatcher::from_domains(domains)?;
            if negated {
                Ok(Box::new(NotDomainMatcher(m)))
            } else {
                Ok(Box::new(m))
            }
        }
    }
}

/// Streams protobuf `Domain` records directly from `raw` into the target matcher builder,
/// dropping `raw` before BFS/regex compilation so raw wire bytes and build buffers never coexist.
fn build_geosite_matcher_streaming(
    raw: Vec<u8>,
    attrs: &AttributeList,
    matcher_kind: SiteMatcherKind,
    negated: bool,
) -> Result<Box<dyn DomainMatcher>, GeodataError> {
    match matcher_kind {
        SiteMatcherKind::Succinct => {
            let mut acc = SuccinctDomainMatcherBuilder::default();
            visit_geosite_entry_domains(&raw, attrs, |kind, value| acc.push(kind, value))?;
            drop(raw);
            let m = acc.build()?;
            if negated {
                Ok(Box::new(NotDomainMatcher(m)))
            } else {
                Ok(Box::new(m))
            }
        }
        SiteMatcherKind::Mph => {
            let mut acc = MphDomainMatcherBuilder::default();
            visit_geosite_entry_domains(&raw, attrs, |kind, value| acc.push(kind, value))?;
            drop(raw);
            let m = acc.build()?;
            if negated {
                Ok(Box::new(NotDomainMatcher(m)))
            } else {
                Ok(Box::new(m))
            }
        }
    }
}

fn proto_delimited<'a>(bytes: &mut &'a [u8], wire: WireType) -> Result<&'a [u8], GeodataError> {
    check_wire_type(WireType::LengthDelimited, wire)?;
    let len = prost::decode_length_delimiter(&mut *bytes)?;
    bytes
        .split_off(..len)
        .ok_or(GeodataError::InvalidFile("truncated geodata field"))
}

fn visit_geosite_entry_domains(
    mut entry: &[u8],
    attrs: &AttributeList,
    mut visit: impl FnMut(DomainType, &str) -> Result<(), RouterError>,
) -> Result<(), GeodataError> {
    let mut matched_attrs = vec![false; attrs.attrs.len()];
    while !entry.is_empty() {
        let (tag, wire) = decode_key(&mut entry)?;
        match tag {
            2 => {
                let mut domain = proto_delimited(&mut entry, wire)?;
                let mut kind: i32 = 0;
                let mut value: &str = "";
                if !matched_attrs.is_empty() {
                    matched_attrs.fill(false);
                }
                while !domain.is_empty() {
                    let (dtag, dwire) = decode_key(&mut domain)?;
                    match dtag {
                        1 => {
                            check_wire_type(WireType::Varint, dwire)?;
                            kind = decode_varint(&mut domain)? as i32;
                        }
                        2 => {
                            let raw_value = proto_delimited(&mut domain, dwire)?;
                            value = std::str::from_utf8(raw_value)
                                .map_err(|_| GeodataError::InvalidFile("invalid geodata UTF-8"))?;
                        }
                        3 if !matched_attrs.is_empty() => {
                            let mut attr = proto_delimited(&mut domain, dwire)?;
                            while !attr.is_empty() {
                                let (atag, awire) = decode_key(&mut attr)?;
                                if atag == 1 {
                                    let raw_key = proto_delimited(&mut attr, awire)?;
                                    let key = std::str::from_utf8(raw_key).map_err(|_| {
                                        GeodataError::InvalidFile("invalid geodata UTF-8")
                                    })?;
                                    for (slot, needle) in matched_attrs.iter_mut().zip(&attrs.attrs)
                                    {
                                        if key.eq_ignore_ascii_case(needle) {
                                            *slot = true;
                                        }
                                    }
                                } else {
                                    skip_field(awire, atag, &mut attr, DecodeContext::default())?;
                                }
                            }
                        }
                        _ => skip_field(dwire, dtag, &mut domain, DecodeContext::default())?,
                    }
                }
                if matched_attrs.iter().all(|&hit| hit) {
                    let domain_type = DomainType::try_from(kind)
                        .map_err(|_| RouterError::UnsupportedDomainType(kind))?;
                    visit(domain_type, value)?;
                }
            }
            _ => skip_field(wire, tag, &mut entry, DecodeContext::default())?,
        }
    }
    Ok(())
}

/// Loads an [`IpMatcher`] from `geoip.dat` bytes, honoring `!` negation
/// (mirroring `geodata.LoadGeoIPMatcher` in `utils.go:158`).
pub fn build_geoip_matcher_from_bytes(
    geoip_bytes: &[u8],
    query: &str,
    loader: LoaderKind,
) -> Result<Box<dyn IpMatcher>, GeodataError> {
    build_geoip_matcher(query, |country| match loader {
        LoaderKind::Standard => load_ip_standard(geoip_bytes, country),
        LoaderKind::MemConservative => {
            let mut cursor = Cursor::new(geoip_bytes);
            let raw = emit_entry_bytes(&mut cursor, country)?;
            Ok(GeoIp::decode(raw.as_slice())?.cidr)
        }
    })
}

/// Loads a GeoIP matcher using the configured database loader.
pub fn build_geoip_matcher_from_path(
    path: &Path,
    query: &str,
    loader: LoaderKind,
) -> Result<Box<dyn IpMatcher>, GeodataError> {
    build_geoip_matcher(query, |country| load_ip_from_path(path, country, loader))
}

fn build_geoip_matcher(
    query: &str,
    load: impl FnOnce(&str) -> Result<Vec<Cidr>, GeodataError>,
) -> Result<Box<dyn IpMatcher>, GeodataError> {
    if query.is_empty() {
        return Err(GeodataError::EmptyCode);
    }
    let (negated, rest) = match query.strip_prefix('!') {
        Some(r) => (true, r),
        None => (false, query),
    };
    if rest.is_empty() {
        return Err(GeodataError::EmptyCode);
    }

    let m = GeoIpMatcher::from_cidrs(&load(rest)?)?;
    if negated {
        Ok(Box::new(NotIpMatcher(m)))
    } else {
        Ok(Box::new(m))
    }
}

fn read_opt_byte<R: Read>(r: &mut R) -> Result<Option<u8>, GeodataError> {
    let mut b = [0u8; 1];
    match r.read(&mut b)? {
        0 => Ok(None),
        _ => Ok(Some(b[0])),
    }
}

fn read_req_byte<R: Read>(r: &mut R) -> Result<u8, GeodataError> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b).map_err(map_eof)?;
    Ok(b[0])
}

fn read_varint<R: Read>(r: &mut R, raw_out: &mut Vec<u8>) -> Result<u64, GeodataError> {
    raw_out.clear();
    let mut value: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        let b = read_req_byte(r)?;
        raw_out.push(b);
        if shift >= 64 {
            return Err(GeodataError::InvalidFile("invalid geodata varint length"));
        }
        value |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
    }
}

fn map_eof(err: io::Error) -> GeodataError {
    if err.kind() == io::ErrorKind::UnexpectedEof {
        GeodataError::InvalidFile("failed to read expected length of bytes")
    } else {
        GeodataError::Io(err)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        LoaderKind, SiteMatcherKind, build_geoip_matcher_from_bytes,
        build_geosite_matcher_from_bytes,
    };
    use crate::geodata::router::{
        Cidr, Domain, DomainAttribute, DomainType, GeoIp, GeoIpList, GeoSite, GeoSiteList,
        TypedValue,
    };
    use prost::Message;

    fn sample_geosite_bytes() -> Vec<u8> {
        let list = GeoSiteList {
            entry: vec![
                GeoSite {
                    country_code: "US".to_owned(),
                    domain: vec![Domain {
                        r#type: DomainType::Domain as i32,
                        value: "example.us".to_owned(),
                        attribute: vec![],
                    }],
                },
                GeoSite {
                    country_code: "GOOGLE".to_owned(),
                    domain: vec![
                        Domain {
                            r#type: DomainType::Domain as i32,
                            value: "google.com".to_owned(),
                            attribute: vec![],
                        },
                        Domain {
                            r#type: DomainType::Domain as i32,
                            value: "google.cn".to_owned(),
                            attribute: vec![DomainAttribute {
                                key: "cn".to_owned(),
                                typed_value: Some(TypedValue::BoolValue(true)),
                            }],
                        },
                    ],
                },
            ],
        };
        list.encode_to_vec()
    }

    fn sample_geoip_bytes() -> Vec<u8> {
        let list = GeoIpList {
            entry: vec![
                GeoIp {
                    country_code: "US".to_owned(),
                    cidr: vec![Cidr {
                        ip: vec![8, 8, 8, 0],
                        prefix: 24,
                    }],
                    reverse_match: false,
                },
                GeoIp {
                    country_code: "CN".to_owned(),
                    cidr: vec![Cidr {
                        ip: vec![114, 114, 114, 0],
                        prefix: 24,
                    }],
                    reverse_match: false,
                },
            ],
        };
        list.encode_to_vec()
    }

    #[test]
    fn streaming_scan_skips_large_and_buffered_lists_and_keeps_the_first_match() {
        let mut list = GeoSiteList::decode(sample_geosite_bytes().as_slice()).unwrap();
        let expected = list.entry[1].encode_to_vec();
        let mut large = list.entry[0].clone();
        large.country_code = "LONGER-NAME".to_owned();
        large.domain[0].value = "x".repeat(32 * 1024);
        list.entry.insert(0, large);
        list.entry.push(GeoSite {
            country_code: "google".to_owned(),
            domain: vec![],
        });

        let mut reader = std::io::Cursor::new(list.encode_to_vec());
        assert_eq!(
            super::emit_entry_bytes(&mut reader, "Google").unwrap(),
            expected
        );
    }

    #[test]
    fn standard_and_memconservative_loaders_agree_with_attrs_and_negation() {
        let gs = sample_geosite_bytes();
        let gi = sample_geoip_bytes();

        for loader in [LoaderKind::Standard, LoaderKind::MemConservative] {
            for kind in [SiteMatcherKind::Succinct, SiteMatcherKind::Mph] {
                let m = build_geosite_matcher_from_bytes(&gs, "google", loader, kind).unwrap();
                assert!(m.apply_domain("www.google.com"));
                assert!(m.apply_domain("maps.google.cn"));
                assert!(!m.apply_domain("example.us"));

                let m_cn =
                    build_geosite_matcher_from_bytes(&gs, "google@cn", loader, kind).unwrap();
                assert!(m_cn.apply_domain("maps.google.cn"));
                assert!(!m_cn.apply_domain("www.google.com"));

                let m_not =
                    build_geosite_matcher_from_bytes(&gs, "!google@cn", loader, kind).unwrap();
                assert!(!m_not.apply_domain("maps.google.cn"));
                assert!(m_not.apply_domain("www.google.com"));
            }

            let ip_cn = build_geoip_matcher_from_bytes(&gi, "cn", loader).unwrap();
            assert!(ip_cn.match_ip("114.114.114.114".parse().unwrap()));
            assert!(!ip_cn.match_ip("8.8.8.8".parse().unwrap()));

            let ip_not_cn = build_geoip_matcher_from_bytes(&gi, "!cn", loader).unwrap();
            assert!(!ip_not_cn.match_ip("114.114.114.114".parse().unwrap()));
            assert!(ip_not_cn.match_ip("8.8.8.8".parse().unwrap()));
        }
    }

    #[test]
    fn streaming_geosite_matches_standard_across_all_types_and_multi_attrs() {
        let list = GeoSiteList {
            entry: vec![GeoSite {
                country_code: "MIXED".to_owned(),
                domain: vec![
                    Domain {
                        r#type: DomainType::Plain as i32,
                        value: "keyword-hit".to_owned(),
                        attribute: vec![
                            DomainAttribute {
                                key: "cn".to_owned(),
                                typed_value: Some(TypedValue::BoolValue(true)),
                            },
                            DomainAttribute {
                                key: "ads".to_owned(),
                                typed_value: Some(TypedValue::IntValue(1)),
                            },
                        ],
                    },
                    Domain {
                        r#type: DomainType::Regex as i32,
                        value: r"^cdn[0-9]+\.stream\.test$".to_owned(),
                        attribute: vec![DomainAttribute {
                            key: "cn".to_owned(),
                            typed_value: None,
                        }],
                    },
                    Domain {
                        r#type: DomainType::Domain as i32,
                        value: "suffix.test".to_owned(),
                        attribute: vec![],
                    },
                    Domain {
                        r#type: DomainType::Full as i32,
                        value: "exact.test".to_owned(),
                        attribute: vec![DomainAttribute {
                            key: "CN".to_owned(),
                            typed_value: Some(TypedValue::BoolValue(true)),
                        }],
                    },
                ],
            }],
        };
        let bytes = list.encode_to_vec();

        for query in ["mixed", "mixed@cn", "mixed@cn@ads", "!mixed@cn"] {
            for kind in [SiteMatcherKind::Succinct, SiteMatcherKind::Mph] {
                let std_m =
                    build_geosite_matcher_from_bytes(&bytes, query, LoaderKind::Standard, kind)
                        .unwrap();
                let memc_m = build_geosite_matcher_from_bytes(
                    &bytes,
                    query,
                    LoaderKind::MemConservative,
                    kind,
                )
                .unwrap();
                assert_eq!(std_m.count(), memc_m.count(), "{query} {kind:?}");
                for host in [
                    "a.keyword-hit.org",
                    "cdn42.stream.test",
                    "cdnx.stream.test",
                    "a.suffix.test",
                    "suffix.test",
                    "exact.test",
                    "sub.exact.test",
                    "other.org",
                ] {
                    assert_eq!(
                        std_m.apply_domain(host),
                        memc_m.apply_domain(host),
                        "{query} {kind:?} {host}"
                    );
                }
            }
        }
    }
}
