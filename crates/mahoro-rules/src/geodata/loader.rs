//! Geodata (`geosite.dat` / `geoip.dat`) standard and streaming memconservative loaders,
//! `@attr` filtering, and `!` negation support.
//!
//! Ported from `reference/mihomo/component/geodata/` (`attr.go`, `utils.go`,
//! `standard/standard.go`, `memconservative/decode.go`, `memconservative/memc.go`).

use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::Path;

use prost::Message;

use crate::geodata::router::{
    Cidr, Domain, DomainMatcher, GeoIp, GeoIpList, GeoIpMatcher, GeoSite, GeoSiteList, IpMatcher,
    MphDomainMatcher, NotDomainMatcher, NotIpMatcher, RouterError, SuccinctDomainMatcher,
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
        let mut name_bytes = vec![0u8; code_len_usize];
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
        if skip != 0 {
            buf.seek(SeekFrom::Current(skip))?;
        }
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
    build_geosite_matcher(query, matcher_kind, |list_name| match loader {
        LoaderKind::Standard => load_site_standard(geosite_bytes, list_name),
        LoaderKind::MemConservative => {
            let mut cursor = Cursor::new(geosite_bytes);
            let raw = emit_entry_bytes(&mut cursor, list_name)?;
            Ok(GeoSite::decode(raw.as_slice())?.domain)
        }
    })
}

/// Loads and compiles a GeoSite list using the configured file loader.
pub fn build_geosite_matcher_from_path(
    path: &Path,
    query: &str,
    loader: LoaderKind,
    matcher_kind: SiteMatcherKind,
) -> Result<Box<dyn DomainMatcher>, GeodataError> {
    build_geosite_matcher(query, matcher_kind, |list_name| {
        load_site_from_path(path, list_name, loader)
    })
}

fn build_geosite_matcher(
    query: &str,
    matcher_kind: SiteMatcherKind,
    load: impl FnOnce(&str) -> Result<Vec<Domain>, GeodataError>,
) -> Result<Box<dyn DomainMatcher>, GeodataError> {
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

    let mut domains = load(list_name)?;

    if !attrs.is_empty() {
        domains.retain(|d| attrs.matches(d));
    }

    match matcher_kind {
        SiteMatcherKind::Succinct => {
            let m = SuccinctDomainMatcher::from_domains(&domains)?;
            if negated {
                Ok(Box::new(NotDomainMatcher(m)))
            } else {
                Ok(Box::new(m))
            }
        }
        SiteMatcherKind::Mph => {
            let m = MphDomainMatcher::from_domains(&domains)?;
            if negated {
                Ok(Box::new(NotDomainMatcher(m)))
            } else {
                Ok(Box::new(m))
            }
        }
    }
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
}
