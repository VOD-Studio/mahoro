//! Per-connection routing metadata mirroring `reference/mihomo/constant/metadata.go`.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use serde::{Serialize, Serializer};

use crate::constant::{DnsMode, MAHORO_NAME};

/// SOCKS5 RFC 1928 address type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AddrType {
    /// IPv4 address (`0x01`).
    IPv4 = 1,
    /// Domain name (`0x03`).
    DomainName = 3,
    /// IPv6 address (`0x04`).
    IPv6 = 4,
}

impl fmt::Display for AddrType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IPv4 => f.write_str("IPv4"),
            Self::DomainName => f.write_str("DomainName"),
            Self::IPv6 => f.write_str("IPv6"),
        }
    }
}

/// Transport protocol network type (`constant.NetWork`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Network {
    /// TCP stream.
    #[default]
    Tcp,
    /// UDP datagram.
    Udp,
    /// Both TCP and UDP.
    All,
    /// Invalid/unrecognized network.
    Invalid,
}

impl Network {
    /// Returns the lowercase wire/JSON string (`tcp`, `udp`, `all`, `invalid`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::All => "all",
            Self::Invalid => "invalid",
        }
    }

    /// Parses a case-insensitive network string (`tcp`, `udp`).
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "all" => Ok(Self::All),
            _ => Err(format!("invalid network type: {s}")),
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Network {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Inbound listener type mirroring `constant.Type` (`constant/metadata.go:26-47`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InboundType {
    #[default]
    Http,
    Https,
    Socks4,
    Socks5,
    Shadowsocks,
    Snell,
    Vmess,
    Vless,
    Redir,
    TProxy,
    Trojan,
    Tunnel,
    Tun,
    Tuic,
    Hysteria2,
    AnyTls,
    Mieru,
    Sudoku,
    TrustTunnel,
    Naive,
    ShadowQuic,
    Inner,
}

impl InboundType {
    /// Returns the exact API/JSON string matching `constant.Type.String()`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
            Self::Socks4 => "Socks4",
            Self::Socks5 => "Socks5",
            Self::Shadowsocks => "ShadowSocks",
            Self::Snell => "Snell",
            Self::Vmess => "Vmess",
            Self::Vless => "Vless",
            Self::Redir => "Redir",
            Self::TProxy => "TProxy",
            Self::Trojan => "Trojan",
            Self::Tunnel => "Tunnel",
            Self::Tun => "Tun",
            Self::Tuic => "Tuic",
            Self::Hysteria2 => "Hysteria2",
            Self::AnyTls => "AnyTLS",
            Self::Mieru => "Mieru",
            Self::Sudoku => "Sudoku",
            Self::TrustTunnel => "TrustTunnel",
            Self::Naive => "Naive",
            Self::ShadowQuic => "ShadowQuic",
            Self::Inner => "Inner",
        }
    }

    /// Parses an uppercase `IN-TYPE` string matching `constant.ParseType` (`metadata.go:134`).
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_uppercase().as_str() {
            "HTTP" => Ok(Self::Http),
            "HTTPS" => Ok(Self::Https),
            "SOCKS4" => Ok(Self::Socks4),
            "SOCKS5" => Ok(Self::Socks5),
            "SHADOWSOCKS" => Ok(Self::Shadowsocks),
            "SNELL" => Ok(Self::Snell),
            "VMESS" => Ok(Self::Vmess),
            "VLESS" => Ok(Self::Vless),
            "REDIR" => Ok(Self::Redir),
            "TPROXY" => Ok(Self::TProxy),
            "TROJAN" => Ok(Self::Trojan),
            "TUNNEL" => Ok(Self::Tunnel),
            "TUN" => Ok(Self::Tun),
            "TUIC" => Ok(Self::Tuic),
            "HYSTERIA2" => Ok(Self::Hysteria2),
            "ANYTLS" => Ok(Self::AnyTls),
            "MIERU" => Ok(Self::Mieru),
            "SUDOKU" => Ok(Self::Sudoku),
            "TRUSTTUNNEL" => Ok(Self::TrustTunnel),
            "NAIVE" => Ok(Self::Naive),
            "SHADOWQUIC" => Ok(Self::ShadowQuic),
            "INNER" => Ok(Self::Inner),
            _ => Err(format!("unknown type: {s}")),
        }
    }
}

impl fmt::Display for InboundType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for InboundType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

fn serialize_u16_as_string<S: Serializer>(val: &u16, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(val)
}

fn serialize_opt_ip<S: Serializer>(val: &Option<IpAddr>, serializer: S) -> Result<S::Ok, S::Error> {
    match val {
        Some(ip) => serializer.collect_str(ip),
        None => serializer.serialize_str(""),
    }
}

/// A configured IPv6 destination and its interface name or index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedIpv6 {
    pub address: Ipv6Addr,
    pub zone: String,
}

/// Connection routing metadata mirroring `constant.Metadata` (`constant/metadata.go:190`).
///
/// JSON field names and string-encoded ports match mihomo's External Controller `/connections`
/// payload verbatim.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Metadata {
    /// Transport network (`tcp` / `udp`).
    pub network: Network,
    /// Inbound listener type.
    #[serde(rename = "type")]
    pub inbound_type: InboundType,
    /// Source IP address.
    #[serde(rename = "sourceIP", serialize_with = "serialize_opt_ip")]
    pub src_ip: Option<IpAddr>,
    /// Destination IP address.
    #[serde(rename = "destinationIP", serialize_with = "serialize_opt_ip")]
    pub dst_ip: Option<IpAddr>,
    /// Local zone associated with a selected Hosts destination.
    #[serde(skip)]
    pub dst_ip_scope: Option<ScopedIpv6>,
    /// Source GeoIP lookup codes (`None` = never queried -> JSON `null`; `Some([])` -> JSON `[]`).
    #[serde(rename = "sourceGeoIP")]
    pub src_geo_ip: Option<Vec<String>>,
    /// Destination GeoIP lookup codes.
    #[serde(rename = "destinationGeoIP")]
    pub dst_geo_ip: Option<Vec<String>>,
    /// Source IP ASN string.
    #[serde(rename = "sourceIPASN")]
    pub src_ip_asn: String,
    /// Destination IP ASN string.
    #[serde(rename = "destinationIPASN")]
    pub dst_ip_asn: String,
    /// Source port (JSON string for Clash API compatibility).
    #[serde(rename = "sourcePort", serialize_with = "serialize_u16_as_string")]
    pub src_port: u16,
    /// Destination port (JSON string for Clash API compatibility).
    #[serde(rename = "destinationPort", serialize_with = "serialize_u16_as_string")]
    pub dst_port: u16,
    /// Inbound listener IP.
    #[serde(rename = "inboundIP", serialize_with = "serialize_opt_ip")]
    pub in_ip: Option<IpAddr>,
    /// Inbound listener port (JSON string for Clash API compatibility).
    #[serde(rename = "inboundPort", serialize_with = "serialize_u16_as_string")]
    pub in_port: u16,
    /// Inbound listener name.
    #[serde(rename = "inboundName")]
    pub in_name: String,
    /// Authenticated inbound username.
    #[serde(rename = "inboundUser")]
    pub in_user: String,
    /// Rematch target name.
    pub rematch_name: String,
    /// Requested destination host/domain.
    pub host: String,
    /// DNS resolution mode.
    pub dns_mode: DnsMode,
    /// Owning OS process UID.
    pub uid: u32,
    /// Owning OS process name (basename).
    pub process: String,
    /// Owning OS process full path.
    pub process_path: String,
    /// Special proxy override (e.g. from inbound config).
    pub special_proxy: String,
    /// Special sub-rule name override.
    pub special_rules: String,
    /// Resolved remote destination string.
    #[serde(rename = "remoteDestination")]
    pub remote_dst: String,
    /// IP DSCP supplied by the inbound. Callers must extract the six DSCP bits
    /// (0..=63); this field is not the full traffic-class byte.
    pub dscp: u8,
    /// Protocol-sniffed host (takes precedence in domain rules when non-empty).
    pub sniff_host: String,
    /// Original local endpoint supplied by the inbound for package resolution.
    #[serde(skip)]
    pub raw_src_addr: Option<SocketAddr>,
    /// Original remote endpoint supplied by the inbound for package resolution.
    #[serde(skip)]
    pub raw_dst_addr: Option<SocketAddr>,
    /// Internal anti-recursion flag preventing MITM Interception on upstream sub-connections (ADR-017).
    #[serde(skip)]
    pub skip_mitm: bool,
}

impl Metadata {
    /// Returns the destination scope while it still corresponds to the selected IP.
    #[must_use]
    pub fn scoped_destination(&self) -> Option<&ScopedIpv6> {
        self.dst_ip_scope
            .as_ref()
            .filter(|scope| self.dst_ip == Some(scope.address.into()))
    }

    /// Returns the host used by domain rules (`SniffHost` if non-empty, else `Host`).
    #[must_use]
    pub fn rule_host(&self) -> &str {
        if self.sniff_host.is_empty() {
            &self.host
        } else {
            &self.sniff_host
        }
    }

    /// Returns `true` if `dst_ip` has been resolved.
    #[must_use]
    pub const fn resolved(&self) -> bool {
        self.dst_ip.is_some()
    }

    /// Returns `true` if either `host` or `dst_ip` is set.
    #[must_use]
    pub fn valid(&self) -> bool {
        !self.host.is_empty() || self.dst_ip.is_some()
    }

    /// Returns `true` if both `src_ip` and non-zero `src_port` are present.
    #[must_use]
    pub const fn source_valid(&self) -> bool {
        self.src_port != 0 && self.src_ip.is_some()
    }

    /// Computes the SOCKS5 [`AddrType`] matching `Metadata.AddrType()`.
    #[must_use]
    pub fn addr_type(&self) -> AddrType {
        if !self.host.is_empty() {
            return AddrType::DomainName;
        }
        match self.dst_ip {
            Some(IpAddr::V4(_)) => AddrType::IPv4,
            Some(IpAddr::V6(_)) => AddrType::IPv6,
            None => AddrType::DomainName,
        }
    }

    /// Returns `host` if non-empty, else `dst_ip`, else `"<nil>"`.
    #[must_use]
    pub fn host_or_ip(&self) -> String {
        if !self.host.is_empty() {
            self.host.clone()
        } else if let Some(ip) = self.dst_ip {
            ip.to_string()
        } else {
            "<nil>".to_owned()
        }
    }

    /// Formats the remote `host:port` (bracketed for IPv6).
    #[must_use]
    pub fn remote_address(&self) -> String {
        join_host_port(&self.host_or_ip(), self.dst_port)
    }

    /// Formats the source `ip:port`.
    #[must_use]
    pub fn source_address(&self) -> String {
        match self.src_ip {
            Some(ip) => SocketAddr::new(ip, self.src_port).to_string(),
            None => format!(":{}", self.src_port),
        }
    }

    /// Formats a human-readable source detail string matching `Metadata.SourceDetail()`.
    #[must_use]
    pub fn source_detail(&self) -> String {
        if self.inbound_type == InboundType::Inner {
            return MAHORO_NAME.to_owned();
        }
        let src = self.source_address();
        match (!self.process.is_empty(), self.uid != 0) {
            (true, true) => format!("{src}({}, uid={})", self.process, self.uid),
            (false, true) => format!("{src}(uid={})", self.uid),
            (true, false) => format!("{src}({})", self.process),
            (false, false) => src,
        }
    }

    /// Returns a cloned metadata with `host` cleared when in `Mapping`/`Hosts` DNS mode.
    #[must_use]
    pub fn pure(&self) -> Self {
        let mut copy = self.clone();
        if matches!(copy.dns_mode, DnsMode::Mapping | DnsMode::Hosts) && copy.dst_ip.is_some() {
            copy.host.clear();
        }
        copy
    }

    /// Swaps source and destination IP, port, ASN, and GeoIP fields.
    pub fn swap_src_dst(&mut self) {
        std::mem::swap(&mut self.src_ip, &mut self.dst_ip);
        std::mem::swap(&mut self.src_port, &mut self.dst_port);
        std::mem::swap(&mut self.src_ip_asn, &mut self.dst_ip_asn);
        std::mem::swap(&mut self.src_geo_ip, &mut self.dst_geo_ip);
    }
}

fn join_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::{AddrType, InboundType, Metadata, Network};
    use crate::constant::DnsMode;

    #[test]
    fn metadata_json_matches_mihomo_schema() {
        let meta = Metadata {
            network: Network::Tcp,
            inbound_type: InboundType::Socks5,
            src_ip: Some("127.0.0.1".parse().unwrap()),
            dst_ip: Some("1.1.1.1".parse().unwrap()),
            src_port: 54321,
            dst_port: 443,
            host: "example.com".to_owned(),
            sniff_host: "sniffed.example.com".to_owned(),
            dns_mode: DnsMode::FakeIp,
            ..Metadata::default()
        };

        assert_eq!(meta.rule_host(), "sniffed.example.com");
        assert_eq!(meta.addr_type(), AddrType::DomainName);
        assert_eq!(meta.remote_address(), "example.com:443");

        let json: serde_json::Value = serde_json::to_value(&meta).unwrap();
        assert_eq!(json["network"], "tcp");
        assert_eq!(json["sourcePort"], "54321");
        assert_eq!(json["destinationPort"], "443");
        assert_eq!(json["sourceGeoIP"], serde_json::Value::Null);
        assert_eq!(json["dnsMode"], "fake-ip");
        assert!(json.get("skipMitm").is_none());
    }

    #[test]
    fn skip_mitm_defaults_false_is_skipped_in_json_and_preserved_by_pure() {
        let mut meta = Metadata {
            host: "example.com".to_owned(),
            dst_ip: Some("127.0.0.1".parse().unwrap()),
            dns_mode: DnsMode::Hosts,
            ..Metadata::default()
        };
        assert!(!meta.skip_mitm);

        meta.skip_mitm = true;
        let json: serde_json::Value = serde_json::to_value(&meta).unwrap();
        assert!(json.get("skipMitm").is_none());

        let pure = meta.pure();
        assert!(pure.skip_mitm);
        assert!(pure.host.is_empty());
    }
}
