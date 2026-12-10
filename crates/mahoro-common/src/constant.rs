//! Core domain enumerations and constants mirroring `reference/mihomo/constant/`.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Default name used for internal/inner connections.
pub const MAHORO_NAME: &str = "Mahoro";

/// Release version, equal to the tag of the pinned Mihomo baseline (ADR-011).
pub const VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));

/// Tunnel routing mode (`mode: rule | global | direct`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TunnelMode {
    /// Route every connection through the GLOBAL proxy group.
    Global,
    /// Evaluate routing rules (default).
    #[default]
    Rule,
    /// Send every connection directly without proxy.
    Direct,
}

impl TunnelMode {
    /// Parses a case-insensitive mode string (`global`, `rule`, `direct`).
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "global" => Ok(Self::Global),
            "rule" => Ok(Self::Rule),
            "direct" => Ok(Self::Direct),
            _ => Err(format!("invalid mode: {s}")),
        }
    }

    /// Returns the canonical lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Rule => "rule",
            Self::Direct => "direct",
        }
    }
}

impl fmt::Display for TunnelMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for TunnelMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for TunnelMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// DNS resolution mode associated with connection [`crate::metadata::Metadata`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsMode {
    /// Normal DNS resolution.
    #[default]
    Normal,
    /// Fake-IP mode (`enhanced-mode: fake-ip`).
    FakeIp,
    /// Redir-host / DNS mapping mode (`enhanced-mode: redir-host`).
    Mapping,
    /// Static hosts override.
    Hosts,
}

impl DnsMode {
    /// Returns the JSON string matching mihomo's `constant.DNSMode.String()`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::FakeIp => "fake-ip",
            Self::Mapping => "redir-host",
            Self::Hosts => "hosts",
        }
    }

    /// Parses a DNS enhanced-mode string.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "normal" | "" => Ok(Self::Normal),
            "fake-ip" => Ok(Self::FakeIp),
            "redir-host" => Ok(Self::Mapping),
            "hosts" => Ok(Self::Hosts),
            _ => Err(format!("invalid dns mode: {s}")),
        }
    }
}

impl fmt::Display for DnsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for DnsMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for DnsMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Process lookup policy (`find-process-mode: always | strict | off`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FindProcessMode {
    /// Always resolve owning process for all connections.
    Always,
    /// Resolve owning process only when rules require it (default).
    #[default]
    Strict,
    /// Disable process lookup.
    Off,
}

impl FindProcessMode {
    /// Parses a `find-process-mode` config string.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "always" => Ok(Self::Always),
            "strict" => Ok(Self::Strict),
            "off" => Ok(Self::Off),
            _ => Err(format!("invalid find-process-mode: {s}")),
        }
    }

    /// Returns the canonical lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::Strict => "strict",
            Self::Off => "off",
        }
    }
}

impl Serialize for FindProcessMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for FindProcessMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Log verbosity level (`log-level: debug | info | warning | error | silent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogLevel {
    /// Verbose debug logging.
    Debug,
    /// Standard informational logging (default).
    #[default]
    Info,
    /// Warnings and errors only.
    Warning,
    /// Errors only.
    Error,
    /// Suppress all logs.
    Silent,
}

impl LogLevel {
    /// Parses a `log-level` config string.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            "warning" | "warn" => Ok(Self::Warning),
            "error" => Ok(Self::Error),
            "silent" => Ok(Self::Silent),
            _ => Err(format!("invalid log-level: {s}")),
        }
    }

    /// Returns the canonical string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Silent => "silent",
        }
    }
}

impl Serialize for LogLevel {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for LogLevel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Routing rule kind mirroring `constant.RuleType` (`constant/rule.go:6-43`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleType {
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex,
    DomainWildcard,
    GeoSite,
    GeoIp,
    SrcGeoIp,
    IpAsn,
    SrcIpAsn,
    IpCidr,
    SrcIpCidr,
    IpSuffix,
    SrcIpSuffix,
    SrcPort,
    DstPort,
    InPort,
    Dscp,
    InUser,
    InName,
    InType,
    ProcessName,
    ProcessPath,
    ProcessNameRegex,
    ProcessPathRegex,
    ProcessNameWildcard,
    ProcessPathWildcard,
    RematchName,
    RuleSet,
    Network,
    Uid,
    SubRules,
    Match,
    And,
    Or,
    Not,
}

impl RuleType {
    /// Returns the exact API display string matching `constant.RuleType.String()`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "Domain",
            Self::DomainSuffix => "DomainSuffix",
            Self::DomainKeyword => "DomainKeyword",
            Self::DomainRegex => "DomainRegex",
            Self::DomainWildcard => "DomainWildcard",
            Self::GeoSite => "GeoSite",
            Self::GeoIp => "GeoIP",
            Self::SrcGeoIp => "SrcGeoIP",
            Self::IpAsn => "IPASN",
            Self::SrcIpAsn => "SrcIPASN",
            Self::IpCidr => "IPCIDR",
            Self::SrcIpCidr => "SrcIPCIDR",
            Self::IpSuffix => "IPSuffix",
            Self::SrcIpSuffix => "SrcIPSuffix",
            Self::SrcPort => "SrcPort",
            Self::DstPort => "DstPort",
            Self::InPort => "InPort",
            Self::InUser => "InUser",
            Self::InName => "InName",
            Self::InType => "InType",
            Self::ProcessName => "ProcessName",
            Self::ProcessPath => "ProcessPath",
            Self::ProcessNameRegex => "ProcessNameRegex",
            Self::ProcessPathRegex => "ProcessPathRegex",
            Self::ProcessNameWildcard => "ProcessNameWildcard",
            Self::ProcessPathWildcard => "ProcessPathWildcard",
            Self::RematchName => "RematchName",
            Self::Match => "Match",
            Self::RuleSet => "RuleSet",
            Self::Network => "Network",
            Self::Dscp => "DSCP",
            Self::Uid => "Uid",
            Self::SubRules => "SubRules",
            Self::And => "AND",
            Self::Or => "OR",
            Self::Not => "NOT",
        }
    }
}

impl fmt::Display for RuleType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
