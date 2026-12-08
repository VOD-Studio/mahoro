//! IPv4/IPv6 CIDR range set with merging, binary search, and MRSv1 binary serialization.
//!
//! Ported from `reference/mihomo/component/cidr/` (`ipcidr_set.go`, `ipcidr_set_bin.go`).
//! Maintains Go `netip.Addr` ordering (IPv4 before IPv6) and `As16`/`Unmap` 16-byte wire
//! encoding for 100% interoperability with mihomo `.mrs` rulesets.

use std::cmp::Ordering;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Tests Mihomo's LAN pseudo-country for a GeoIP rule or DNS fallback filter.
pub fn is_lan(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
        }
}

/// Error returned by [`IpCidrSet`] parsing or binary serialization/deserialization.
#[derive(Debug)]
pub enum CidrError {
    /// Invalid CIDR string (missing `/`, bad IP, or prefix length out of range).
    InvalidPrefix(String),
    /// Unsupported binary schema version (only version `1` is valid).
    InvalidVersion(u8),
    /// Invalid range length (`< 1` or negative).
    InvalidLength(i64),
    /// Invalid range bounds (`from > to` or mixed address families).
    InvalidRange,
    /// Underlying I/O error.
    Io(io::Error),
}

impl fmt::Display for CidrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPrefix(s) => write!(f, "not valid ipcidr range: {s}"),
            Self::InvalidVersion(v) => write!(f, "version is invalid: {v}"),
            Self::InvalidLength(n) => write!(f, "length is invalid: {n}"),
            Self::InvalidRange => write!(f, "ip range bounds are invalid"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for CidrError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for CidrError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// A parsed IPv4 or IPv6 CIDR prefix (`addr/prefix_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpPrefix {
    addr: IpAddr,
    bits: u8,
}

impl IpPrefix {
    /// Creates a validated [`IpPrefix`]. Returns `None` if `bits` exceeds 32 (v4) or 128 (v6).
    #[must_use]
    pub fn new(addr: IpAddr, bits: u8) -> Option<Self> {
        let max_bits = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if bits > max_bits {
            return None;
        }
        Some(Self { addr, bits })
    }

    /// Returns the prefix's IP address (as originally parsed or masked).
    #[must_use]
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    /// Returns the prefix length in bits.
    #[must_use]
    pub fn bits(&self) -> u8 {
        self.bits
    }

    /// Converts this prefix into its inclusive `[from, to]` [`IpRange`].
    #[must_use]
    pub fn to_range(&self) -> IpRange {
        match self.addr {
            IpAddr::V4(v4) => {
                let raw = u32::from(v4);
                let mask = if self.bits == 0 {
                    0
                } else {
                    !0u32 << (32 - self.bits)
                };
                let from = raw & mask;
                let to = from | !mask;
                IpRange::V4(from, to)
            }
            IpAddr::V6(v6) => {
                let raw = u128::from(v6);
                let mask = if self.bits == 0 {
                    0
                } else {
                    !0u128 << (128 - self.bits)
                };
                let from = raw & mask;
                let to = from | !mask;
                IpRange::V6(from, to)
            }
        }
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

impl FromStr for IpPrefix {
    type Err = CidrError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr_str, bits_str) = s
            .split_once('/')
            .ok_or_else(|| CidrError::InvalidPrefix(s.to_owned()))?;
        let addr: IpAddr = addr_str
            .parse()
            .map_err(|_| CidrError::InvalidPrefix(s.to_owned()))?;
        // Go netip.ParsePrefix rejects leading '+' or leading zeros in prefix length (except "0").
        if bits_str.is_empty()
            || !bits_str.bytes().all(|b| b.is_ascii_digit())
            || (bits_str.len() > 1 && bits_str.starts_with('0'))
        {
            return Err(CidrError::InvalidPrefix(s.to_owned()));
        }
        let bits: u8 = bits_str
            .parse()
            .map_err(|_| CidrError::InvalidPrefix(s.to_owned()))?;
        Self::new(addr, bits).ok_or_else(|| CidrError::InvalidPrefix(s.to_owned()))
    }
}

/// Inclusive IP range `[from, to]` within a single address family.
///
/// Ordered strictly IPv4 before IPv6 (matching Go's `netip.Addr.Compare`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpRange {
    /// Inclusive IPv4 range `[from, to]` in host-order `u32`.
    V4(u32, u32),
    /// Inclusive IPv6 range `[from, to]` in host-order `u128`.
    V6(u128, u128),
}

impl IpRange {
    /// Returns the lower bound as an [`IpAddr`].
    #[must_use]
    pub fn from_addr(&self) -> IpAddr {
        match *self {
            Self::V4(from, _) => IpAddr::V4(Ipv4Addr::from(from)),
            Self::V6(from, _) => IpAddr::V6(Ipv6Addr::from(from)),
        }
    }

    /// Returns the upper bound as an [`IpAddr`].
    #[must_use]
    pub fn to_addr(&self) -> IpAddr {
        match *self {
            Self::V4(_, to) => IpAddr::V4(Ipv4Addr::from(to)),
            Self::V6(_, to) => IpAddr::V6(Ipv6Addr::from(to)),
        }
    }

    /// Returns `true` if `ip` lies within `[from, to]` (inclusive).
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4(from, to), IpAddr::V4(v4)) => {
                let v = u32::from(v4);
                v >= from && v <= to
            }
            (Self::V6(from, to), IpAddr::V6(v6)) => {
                let v = u128::from(v6);
                v >= from && v <= to
            }
            _ => false,
        }
    }

    /// Decomposes this inclusive range into the minimal list of canonical CIDR prefixes.
    #[must_use]
    pub fn prefixes(&self) -> Vec<IpPrefix> {
        let mut out = Vec::new();
        match *self {
            Self::V4(mut from, to) => loop {
                let max_align = if from == 0 { 32 } else { from.trailing_zeros() };
                let rem = to - from;
                let max_span = if rem == u32::MAX {
                    32
                } else {
                    31 - (rem + 1).leading_zeros()
                };
                let host_bits = max_align.min(max_span);
                let prefix_bits = (32 - host_bits) as u8;
                out.push(IpPrefix {
                    addr: IpAddr::V4(Ipv4Addr::from(from)),
                    bits: prefix_bits,
                });
                let span_end = if host_bits == 32 {
                    u32::MAX
                } else {
                    from + ((1u32 << host_bits) - 1)
                };
                if span_end == to {
                    break;
                }
                from = span_end + 1;
            },
            Self::V6(mut from, to) => loop {
                let max_align = if from == 0 {
                    128
                } else {
                    from.trailing_zeros()
                };
                let rem = to - from;
                let max_span = if rem == u128::MAX {
                    128
                } else {
                    127 - (rem + 1).leading_zeros()
                };
                let host_bits = max_align.min(max_span);
                let prefix_bits = (128 - host_bits) as u8;
                out.push(IpPrefix {
                    addr: IpAddr::V6(Ipv6Addr::from(from)),
                    bits: prefix_bits,
                });
                let span_end = if host_bits == 128 {
                    u128::MAX
                } else {
                    from + ((1u128 << host_bits) - 1)
                };
                if span_end == to {
                    break;
                }
                from = span_end + 1;
            },
        }
        out
    }

    fn from_wire_pair(from_bytes: [u8; 16], to_bytes: [u8; 16]) -> Result<Self, CidrError> {
        let from = unmap_v6_bytes(from_bytes);
        let to = unmap_v6_bytes(to_bytes);
        match (from, to) {
            (IpAddr::V4(f), IpAddr::V4(t)) => {
                let f = u32::from(f);
                let t = u32::from(t);
                if f > t {
                    return Err(CidrError::InvalidRange);
                }
                Ok(Self::V4(f, t))
            }
            (IpAddr::V6(f), IpAddr::V6(t)) => {
                let f = u128::from(f);
                let t = u128::from(t);
                if f > t {
                    return Err(CidrError::InvalidRange);
                }
                Ok(Self::V6(f, t))
            }
            _ => Err(CidrError::InvalidRange),
        }
    }
}

impl Ord for IpRange {
    fn cmp(&self, other: &Self) -> Ordering {
        match (*self, *other) {
            (Self::V4(f1, t1), Self::V4(f2, t2)) => f1.cmp(&f2).then_with(|| t1.cmp(&t2)),
            (Self::V4(..), Self::V6(..)) => Ordering::Less,
            (Self::V6(..), Self::V4(..)) => Ordering::Greater,
            (Self::V6(f1, t1), Self::V6(f2, t2)) => f1.cmp(&f2).then_with(|| t1.cmp(&t2)),
        }
    }
}

impl PartialOrd for IpRange {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Compact, sorted, merged IPv4/IPv6 CIDR set matching `component/cidr.IpCidrSet`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpCidrSet {
    ranges: Vec<IpRange>,
    merged: bool,
}

impl IpCidrSet {
    /// Creates an empty [`IpCidrSet`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            ranges: Vec::new(),
            merged: true,
        }
    }

    /// Parses `ip_cidr` and appends its range (call [`Self::merge`] before bulk lookups or serialization).
    pub fn add_ip_cidr_str(&mut self, ip_cidr: &str) -> Result<(), CidrError> {
        let prefix: IpPrefix = ip_cidr.parse()?;
        self.add_ip_cidr(prefix);
        Ok(())
    }

    /// Appends a validated [`IpPrefix`] range.
    pub fn add_ip_cidr(&mut self, prefix: IpPrefix) {
        self.ranges.push(prefix.to_range());
        self.merged = self.ranges.len() <= 1;
    }

    /// Sorts ranges (IPv4 before IPv6) and coalesces overlapping or adjacent ranges.
    pub fn merge(&mut self) {
        if self.ranges.len() <= 1 {
            self.merged = true;
            return;
        }
        self.ranges.sort_unstable();

        let mut merged: Vec<IpRange> = Vec::with_capacity(self.ranges.len());
        for range in self.ranges.drain(..) {
            match (merged.last_mut(), range) {
                (Some(IpRange::V4(_, prev_to)), IpRange::V4(cur_from, cur_to))
                    if cur_from <= prev_to.saturating_add(1) =>
                {
                    if cur_to > *prev_to {
                        *prev_to = cur_to;
                    }
                }
                (Some(IpRange::V6(_, prev_to)), IpRange::V6(cur_from, cur_to))
                    if cur_from <= prev_to.saturating_add(1) =>
                {
                    if cur_to > *prev_to {
                        *prev_to = cur_to;
                    }
                }
                _ => merged.push(range),
            }
        }
        self.ranges = merged;
        self.merged = true;
    }

    /// Returns `true` if `ip_string` parses as an IP (stripping any `%zone` suffix) and is contained.
    #[must_use]
    pub fn is_contain_str(&self, ip_string: &str) -> bool {
        let stripped = ip_string.split('%').next().unwrap_or(ip_string);
        match stripped.parse::<IpAddr>() {
            Ok(ip) => self.is_contain(ip),
            Err(_) => false,
        }
    }

    /// Returns `true` if `ip` is contained in this set.
    #[must_use]
    pub fn is_contain(&self, ip: IpAddr) -> bool {
        if self.ranges.is_empty() {
            return false;
        }
        if !self.merged {
            return self.ranges.iter().any(|r| r.contains(ip));
        }
        let key = match ip {
            IpAddr::V4(v4) => {
                let v = u32::from(v4);
                IpRange::V4(v, v)
            }
            IpAddr::V6(v6) => {
                let v = u128::from(v6);
                IpRange::V6(v, v)
            }
        };
        // Find the first range whose `from` > `ip`; the candidate is the preceding range.
        let idx = self
            .ranges
            .partition_point(|r| cmp_range_start(*r, key) != Ordering::Greater);
        idx > 0 && self.ranges[idx - 1].contains(ip)
    }

    /// Alias matching `C.IpMatcher.MatchIp`.
    #[must_use]
    pub fn match_ip(&self, ip: IpAddr) -> bool {
        self.is_contain(ip)
    }

    /// Returns `true` when no ranges are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Returns the number of stored ranges.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    /// Returns the underlying slice of ranges.
    #[must_use]
    pub fn ranges(&self) -> &[IpRange] {
        &self.ranges
    }

    /// Iterates over all decomposed CIDR prefixes until `f` returns `false`.
    pub fn foreach<F>(&self, mut f: F)
    where
        F: FnMut(IpPrefix) -> bool,
    {
        for r in &self.ranges {
            for prefix in r.prefixes() {
                if !f(prefix) {
                    return;
                }
            }
        }
    }

    /// Serializes this set in mihomo's MRSv1 `IpCidrSet` binary format (`ipcidr_set_bin.go`).
    pub fn write_bin<W: Write>(&self, w: &mut W) -> Result<(), CidrError> {
        // version = 1
        w.write_all(&[1u8])?;
        // range count as big-endian i64
        let len = i64::try_from(self.ranges.len()).map_err(|_| CidrError::InvalidRange)?;
        w.write_all(&len.to_be_bytes())?;
        for r in &self.ranges {
            w.write_all(&addr_as_16(r.from_addr()))?;
            w.write_all(&addr_as_16(r.to_addr()))?;
        }
        Ok(())
    }

    /// Deserializes mihomo's MRSv1 `IpCidrSet` binary format (`ipcidr_set_bin.go`).
    pub fn read_bin<R: Read>(r: &mut R) -> Result<Self, CidrError> {
        let mut version = [0u8; 1];
        r.read_exact(&mut version)?;
        if version[0] != 1 {
            return Err(CidrError::InvalidVersion(version[0]));
        }

        let mut len_buf = [0u8; 8];
        r.read_exact(&mut len_buf)?;
        let length = i64::from_be_bytes(len_buf);
        if length < 1 {
            return Err(CidrError::InvalidLength(length));
        }
        let count = usize::try_from(length).map_err(|_| CidrError::InvalidLength(length))?;

        let mut ranges = Vec::with_capacity(count.min(65_536));
        for _ in 0..count {
            let mut from_buf = [0u8; 16];
            let mut to_buf = [0u8; 16];
            r.read_exact(&mut from_buf)?;
            r.read_exact(&mut to_buf)?;
            ranges.push(IpRange::from_wire_pair(from_buf, to_buf)?);
        }

        let is_sorted = ranges.windows(2).all(|w| w[0] <= w[1]);
        Ok(Self {
            ranges,
            merged: is_sorted,
        })
    }
}

#[inline]
fn cmp_range_start(a: IpRange, b: IpRange) -> Ordering {
    match (a, b) {
        (IpRange::V4(f1, _), IpRange::V4(f2, _)) => f1.cmp(&f2),
        (IpRange::V4(..), IpRange::V6(..)) => Ordering::Less,
        (IpRange::V6(..), IpRange::V4(..)) => Ordering::Greater,
        (IpRange::V6(f1, _), IpRange::V6(f2, _)) => f1.cmp(&f2),
    }
}

/// Encodes an [`IpAddr`] as Go's `netip.Addr.As16()` (IPv4 as `::ffff:a.b.c.d`).
#[inline]
fn addr_as_16(addr: IpAddr) -> [u8; 16] {
    match addr {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// Decodes a 16-byte address via Go's `netip.AddrFrom16(a16).Unmap()`.
#[inline]
fn unmap_v6_bytes(bytes: [u8; 16]) -> IpAddr {
    let v6 = Ipv6Addr::from(bytes);
    match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    }
}

#[cfg(test)]
mod tests {
    use super::{IpCidrSet, IpRange};
    use std::io::Cursor;

    #[test]
    fn upstream_ipv4_and_ipv6_cases() {
        let mut s1 = IpCidrSet::new();
        s1.add_ip_cidr_str("149.154.160.0/20").unwrap();
        assert!(s1.is_contain_str("149.154.160.0"));
        assert!(s1.is_contain_str("149.154.175.255"));
        assert!(!s1.is_contain_str("149.154.176.0"));

        let mut s2 = IpCidrSet::new();
        s2.add_ip_cidr_str("192.168.0.0/16").unwrap();
        assert!(!s2.is_contain_str("10.0.0.1"));

        let mut s3 = IpCidrSet::new();
        s3.add_ip_cidr_str("2409:8000::/20").unwrap();
        assert!(s3.is_contain_str("2409:8087:1e03:21::27"));

        let mut s4 = IpCidrSet::new();
        s4.add_ip_cidr_str("240e::/16").unwrap();
        assert!(s4.is_contain_str("240e:964:ea02:100:1800::71"));
    }

    #[test]
    fn merge_overlapping_and_adjacent_ranges() {
        let mut s = IpCidrSet::new();
        s.add_ip_cidr_str("2409:8000::/20").unwrap();
        s.add_ip_cidr_str("2409:8000::/21").unwrap();
        s.add_ip_cidr_str("2409:8000::/48").unwrap();
        s.add_ip_cidr_str("192.168.0.0/24").unwrap();
        s.add_ip_cidr_str("192.168.1.0/24").unwrap();
        s.merge();

        assert_eq!(s.len(), 2);
        // IPv4 MUST sort before IPv6 (Go netip.Addr.Compare invariant)
        assert!(matches!(s.ranges()[0], IpRange::V4(..)));
        assert!(matches!(s.ranges()[1], IpRange::V6(..)));
        assert!(s.is_contain_str("192.168.0.1"));
        assert!(s.is_contain_str("192.168.1.255"));
        assert!(!s.is_contain_str("192.168.2.0"));
        assert!(s.is_contain_str("2409:8000::1"));

        let mut prefixes = Vec::new();
        s.foreach(|p| {
            prefixes.push(p.to_string());
            true
        });
        assert_eq!(prefixes, vec!["192.168.0.0/23", "2409:8000::/20"]);
    }

    #[test]
    fn edge_full_space_and_binary_roundtrip() {
        let mut s = IpCidrSet::new();
        s.add_ip_cidr_str("10.0.0.0/8").unwrap();
        s.add_ip_cidr_str("192.168.0.0/16").unwrap();
        s.add_ip_cidr_str("2001:db8::/32").unwrap();
        s.merge();

        let mut buf = Vec::new();
        s.write_bin(&mut buf).unwrap();
        // 1 (version) + 8 (len=3) + 3 * 32 = 105 bytes
        assert_eq!(buf.len(), 105);
        assert_eq!(buf[0], 1);
        assert_eq!(&buf[1..9], &3_i64.to_be_bytes());

        let decoded = IpCidrSet::read_bin(&mut Cursor::new(&buf)).unwrap();
        assert_eq!(decoded, s);
        assert!(decoded.is_contain_str("10.255.255.255"));
        assert!(decoded.is_contain_str("192.168.42.1"));
        assert!(decoded.is_contain_str("2001:db8::dead:beef"));
        assert!(!decoded.is_contain_str("8.8.8.8"));

        // Full IPv4 /0 and IPv6 /0 boundary overflow safety
        let mut full = IpCidrSet::new();
        full.add_ip_cidr_str("0.0.0.0/0").unwrap();
        full.add_ip_cidr_str("::/0").unwrap();
        full.merge();
        let mut p = Vec::new();
        full.foreach(|x| {
            p.push(x.to_string());
            true
        });
        assert_eq!(p, vec!["0.0.0.0/0", "::/0"]);
    }
}
