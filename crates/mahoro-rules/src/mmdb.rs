//! Multi-schema MaxMind DB (`Country.mmdb` & `GeoLite2-ASN.mmdb`) reader.
//!
//! Ported from `reference/mihomo/component/mmdb/` (`mmdb.go`, `reader.go`).
//! Supports GeoIP2/GeoLite2, `sing-geoip`, `Meta-geoip0`, `GeoLite2-ASN`,
//! `DBIP-ASN-Lite (compat=GeoLite2-ASN)`, and `ipinfo generic_asn_free.mmdb`.

use std::net::IpAddr;
use std::path::Path;

use maxminddb::{MaxMindDbError, Reader};
use serde::Deserialize;
use serde::de::DeserializeOwned;

/// Detected GeoIP MMDB schema kind (`mmdb.go:15-19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoIpDatabaseKind {
    /// Standard MaxMind GeoIP2 / GeoLite2 (`country.iso_code`).
    MaxMind,
    /// `sing-geoip` (top-level string country code).
    Sing,
    /// `Meta-geoip0` (top-level string or array of strings).
    MetaV0,
}

impl GeoIpDatabaseKind {
    /// Classifies an MMDB `database_type` metadata string into its lookup schema.
    #[must_use]
    pub fn from_database_type(db_type: &str) -> Self {
        match db_type {
            "sing-geoip" => Self::Sing,
            "Meta-geoip0" => Self::MetaV0,
            _ => Self::MaxMind,
        }
    }
}

#[derive(Deserialize)]
struct GeoIp2Country {
    #[serde(default)]
    country: CountryIso,
}

#[derive(Default, Deserialize)]
struct CountryIso {
    #[serde(default)]
    iso_code: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MetaV0Record {
    Single(String),
    List(Vec<String>),
}

#[derive(Default, Deserialize)]
struct GeoLite2Asn {
    #[serde(default)]
    autonomous_system_number: u32,
    #[serde(default)]
    autonomous_system_organization: String,
}

#[derive(Default, Deserialize)]
struct IpInfoAsn {
    #[serde(default)]
    asn: String,
    #[serde(default)]
    name: String,
}

#[derive(Debug)]
enum MmdbReader {
    Owned(Reader<Vec<u8>>),
    #[cfg(all(unix, feature = "mmap"))]
    Mapped(Reader<maxminddb::Mmap>),
}

impl MmdbReader {
    fn open(path: &Path) -> Result<Self, MaxMindDbError> {
        #[cfg(all(unix, feature = "mmap"))]
        {
            // SAFETY: Mahoro and its embed host only replace MMDB files atomically via
            // rename/exchange and never truncate or modify a mapped database file in place.
            #[expect(
                unsafe_code,
                reason = "maxminddb::Reader::open_mmap maps immutable geodata files read-only on Unix"
            )]
            match unsafe { Reader::open_mmap(path) } {
                Ok(reader) => return Ok(Self::Mapped(reader)),
                Err(MaxMindDbError::Mmap(_)) => {}
                Err(err) => return Err(err),
            }
        }
        Reader::open_readfile(path).map(Self::Owned)
    }

    fn from_bytes(bytes: Vec<u8>) -> Result<Self, MaxMindDbError> {
        Reader::from_source(bytes).map(Self::Owned)
    }

    fn metadata(&self) -> &maxminddb::Metadata {
        match self {
            Self::Owned(reader) => reader.metadata(),
            #[cfg(all(unix, feature = "mmap"))]
            Self::Mapped(reader) => reader.metadata(),
        }
    }

    fn lookup_decode<T: DeserializeOwned>(&self, ip: IpAddr) -> Option<T> {
        match self {
            Self::Owned(reader) => reader.lookup(ip).ok()?.decode::<T>().ok().flatten(),
            #[cfg(all(unix, feature = "mmap"))]
            Self::Mapped(reader) => reader.lookup(ip).ok()?.decode::<T>().ok().flatten(),
        }
    }

    #[cfg(feature = "embed")]
    fn verify_candidate(&self) -> Result<(), String> {
        match self {
            Self::Owned(reader) => verify_candidate(reader),
            #[cfg(all(unix, feature = "mmap"))]
            Self::Mapped(reader) => verify_candidate(reader),
        }
    }
}

/// GeoIP country-code MMDB reader mirroring `component/mmdb.IPReader`.
#[derive(Debug)]
pub struct IpReader {
    reader: MmdbReader,
    kind: GeoIpDatabaseKind,
}

impl IpReader {
    /// Opens an MMDB file from disk.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, MaxMindDbError> {
        let reader = MmdbReader::open(path.as_ref())?;
        let kind = GeoIpDatabaseKind::from_database_type(&reader.metadata().database_type);
        Ok(Self { reader, kind })
    }

    /// Loads an MMDB database from an in-memory byte buffer.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, MaxMindDbError> {
        let reader = MmdbReader::from_bytes(bytes)?;
        let kind = GeoIpDatabaseKind::from_database_type(&reader.metadata().database_type);
        Ok(Self { reader, kind })
    }

    /// 校验待安装的国家库，成功后直接复用这个 reader。
    #[cfg(feature = "embed")]
    pub fn from_candidate(bytes: Vec<u8>) -> Result<Self, String> {
        let candidate = Self::from_bytes(bytes).map_err(|e| e.to_string())?;
        candidate.reader.verify_candidate()?;
        Ok(candidate)
    }

    /// 校验已暂存到磁盘的国家库，成功后直接复用这个 reader。
    #[cfg(feature = "embed")]
    pub fn open_candidate(path: impl AsRef<Path>) -> Result<Self, String> {
        let candidate = Self::open(path).map_err(|e| e.to_string())?;
        candidate.reader.verify_candidate()?;
        Ok(candidate)
    }

    /// Returns the detected MMDB schema kind.
    #[must_use]
    pub const fn database_kind(&self) -> GeoIpDatabaseKind {
        self.kind
    }

    /// Looks up all country/tag codes associated with `ip` (`IPReader.LookupCode`).
    #[must_use]
    pub fn lookup_code(&self, ip: IpAddr) -> Vec<String> {
        match self.kind {
            GeoIpDatabaseKind::MaxMind => {
                let Some(record) = self.reader.lookup_decode::<GeoIp2Country>(ip) else {
                    return Vec::new();
                };
                if record.country.iso_code.is_empty() {
                    Vec::new()
                } else {
                    vec![record.country.iso_code.to_ascii_lowercase()]
                }
            }
            GeoIpDatabaseKind::Sing => {
                let Some(code) = self.reader.lookup_decode::<String>(ip) else {
                    return Vec::new();
                };
                if code.is_empty() {
                    Vec::new()
                } else {
                    vec![code]
                }
            }
            GeoIpDatabaseKind::MetaV0 => match self.reader.lookup_decode::<MetaV0Record>(ip) {
                Some(MetaV0Record::Single(s)) => vec![s],
                Some(MetaV0Record::List(list)) => list,
                None => Vec::new(),
            },
        }
    }
}

/// ASN MMDB reader mirroring `component/mmdb.ASNReader`.
#[derive(Debug)]
pub struct AsnReader {
    reader: MmdbReader,
}

impl AsnReader {
    /// Opens an ASN MMDB file from disk.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, MaxMindDbError> {
        let reader = MmdbReader::open(path.as_ref())?;
        Ok(Self { reader })
    }

    /// Loads an ASN MMDB database from an in-memory byte buffer.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, MaxMindDbError> {
        let reader = MmdbReader::from_bytes(bytes)?;
        Ok(Self { reader })
    }

    /// 只接受查询路径能识别的 ASN 数据库。
    #[cfg(feature = "embed")]
    pub fn from_candidate(bytes: Vec<u8>) -> Result<Self, String> {
        let candidate = Self::from_bytes(bytes).map_err(|e| e.to_string())?;
        candidate.validate_candidate()?;
        Ok(candidate)
    }

    /// 只接受查询路径能识别的已暂存 ASN 数据库，成功后直接复用这个 reader。
    #[cfg(feature = "embed")]
    pub fn open_candidate(path: impl AsRef<Path>) -> Result<Self, String> {
        let candidate = Self::open(path).map_err(|e| e.to_string())?;
        candidate.validate_candidate()?;
        Ok(candidate)
    }

    #[cfg(feature = "embed")]
    fn validate_candidate(&self) -> Result<(), String> {
        if !matches!(
            self.reader.metadata().database_type.as_str(),
            "GeoLite2-ASN" | "DBIP-ASN-Lite (compat=GeoLite2-ASN)" | "ipinfo generic_asn_free.mmdb"
        ) {
            return Err("unsupported ASN database type".into());
        }
        self.reader.verify_candidate()
    }

    /// Looks up `(asn_number, organization_name)` for `ip` (`ASNReader.LookupASN`).
    #[must_use]
    pub fn lookup_asn(&self, ip: IpAddr) -> (String, String) {
        let db_type = self.reader.metadata().database_type.as_str();
        match db_type {
            "GeoLite2-ASN" | "DBIP-ASN-Lite (compat=GeoLite2-ASN)" => {
                let record = self
                    .reader
                    .lookup_decode::<GeoLite2Asn>(ip)
                    .unwrap_or_default();
                (
                    record.autonomous_system_number.to_string(),
                    record.autonomous_system_organization,
                )
            }
            "ipinfo generic_asn_free.mmdb" => {
                let record = self
                    .reader
                    .lookup_decode::<IpInfoAsn>(ip)
                    .unwrap_or_default();
                let asn = strip_ipinfo_as_prefix(&record.asn);
                (asn.to_owned(), record.name)
            }
            _ => (String::new(), String::new()),
        }
    }
}

#[cfg(feature = "embed")]
fn verify_candidate<S: AsRef<[u8]>>(reader: &Reader<S>) -> Result<(), String> {
    let meta = reader.metadata();
    // Reader 已检查主版本、节点数、地址族、记录宽度和搜索树边界。
    if meta.binary_format_minor_version != 0 || meta.database_type.trim().is_empty() {
        return Err("invalid MMDB metadata".into());
    }
    if !meta.description.is_empty() {
        return reader.verify().map_err(|e| e.to_string());
    }

    // Meta-geoip0 等社区库的 description 为空，verify 会在遍历搜索树之前拒绝。
    // 沿用 verify 的遍历上限和跳过别名策略，逐项检查非空记录，不展开成对象树。
    let options = maxminddb::WithinOptions::default().include_networks_without_data();
    let networks = reader.networks(options).map_err(|e| e.to_string())?;
    let limit = (meta.node_count as usize).saturating_mul(3);
    let mut last = None;
    for (index, result) in networks.enumerate() {
        if index >= limit {
            return Err("invalid MMDB search tree".into());
        }
        let lookup = result.map_err(|e| e.to_string())?;
        if let Some(offset) = lookup.offset()
            && last != Some(offset)
        {
            lookup
                .decode::<serde::de::IgnoredAny>()
                .map_err(|e| e.to_string())?;
            last = Some(offset);
        }
    }
    if last.is_none() {
        return Err("empty MMDB database".into());
    }
    Ok(())
}

/// Validates whether `path` points to a readable MaxMind DB file (`mmdb.Verify`).
#[must_use]
pub fn verify(path: impl AsRef<Path>) -> bool {
    MmdbReader::open(path.as_ref()).is_ok()
}

/// Safely strips `"AS"` (or any 2-byte prefix if longer) matching mihomo's `result.ASN[2:]`
/// without panicking on empty or short strings.
fn strip_ipinfo_as_prefix(asn: &str) -> &str {
    if let Some(rest) = asn.strip_prefix("AS").or_else(|| asn.strip_prefix("as")) {
        rest
    } else if asn.len() >= 2 && asn.is_char_boundary(2) {
        &asn[2..]
    } else {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::{GeoIpDatabaseKind, IpReader, strip_ipinfo_as_prefix, verify};

    #[test]
    fn database_kind_dispatch_and_ipinfo_prefix_safety() {
        assert_eq!(
            GeoIpDatabaseKind::from_database_type("sing-geoip"),
            GeoIpDatabaseKind::Sing
        );
        assert_eq!(
            GeoIpDatabaseKind::from_database_type("Meta-geoip0"),
            GeoIpDatabaseKind::MetaV0
        );
        assert_eq!(
            GeoIpDatabaseKind::from_database_type("GeoLite2-Country"),
            GeoIpDatabaseKind::MaxMind
        );

        assert_eq!(strip_ipinfo_as_prefix("AS13335"), "13335");
        assert_eq!(strip_ipinfo_as_prefix("as15169"), "15169");
        assert_eq!(strip_ipinfo_as_prefix(""), "");
        assert_eq!(strip_ipinfo_as_prefix("A"), "");
    }

    #[test]
    fn invalid_mmdb_bytes_and_missing_path_rejected() {
        assert!(IpReader::from_bytes(b"not-a-valid-mmdb".to_vec()).is_err());
        assert!(!verify("/nonexistent/mahoro-missing.mmdb"));
    }

    #[cfg(unix)]
    #[test]
    fn open_survives_atomic_rename_replacement() {
        fn encode_str(value: &str) -> Vec<u8> {
            let mut out = vec![0x40 + value.len() as u8];
            out.extend_from_slice(value.as_bytes());
            out
        }
        fn encode_map(fields: &[(&str, Vec<u8>)]) -> Vec<u8> {
            let mut out = vec![0xe0 + fields.len() as u8];
            for (k, v) in fields {
                out.extend(encode_str(k));
                out.extend(v);
            }
            out
        }
        fn country_mmdb(code: &str) -> Vec<u8> {
            let mut bytes = vec![0, 0, 1, 0, 0, 17];
            bytes.extend([0; 16]);
            bytes.extend(encode_str(code));
            bytes.extend(b"\xab\xcd\xefMaxMind.com");
            bytes.extend(encode_map(&[
                ("binary_format_major_version", vec![0xa1, 2]),
                ("binary_format_minor_version", vec![0xa1, 0]),
                ("build_epoch", vec![1, 2, 1]),
                ("database_type", encode_str("Meta-geoip0")),
                ("description", encode_map(&[])),
                ("ip_version", vec![0xa1, 4]),
                ("languages", vec![0, 4]),
                ("node_count", vec![0xc1, 1]),
                ("record_size", vec![0xa1, 24]),
            ]));
            bytes
        }

        let dir = std::env::temp_dir().join(format!("mahoro-mmdb-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let active = dir.join("geoip.metadb");
        let staged = dir.join("geoip.metadb.new");
        std::fs::write(&active, country_mmdb("cn")).unwrap();

        let old_reader = IpReader::open(&active).unwrap();
        #[cfg(feature = "mmap")]
        assert!(matches!(old_reader.reader, super::MmdbReader::Mapped(_)));
        assert!(verify(&active));

        // Atomically replace the active path with a new inode while `old_reader` stays alive.
        std::fs::write(&staged, country_mmdb("us")).unwrap();
        std::fs::rename(&staged, &active).unwrap();

        let ip = "192.0.2.1".parse().unwrap();
        assert_eq!(old_reader.lookup_code(ip), vec!["cn"]);
        let new_reader = IpReader::open(&active).unwrap();
        assert_eq!(new_reader.lookup_code(ip), vec!["us"]);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
