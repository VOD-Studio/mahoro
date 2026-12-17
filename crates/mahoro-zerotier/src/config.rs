// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Controller-issued network policy and controllerless ad-hoc networks.

use crate::{
    Identity, PROTOCOL_VERSION, Result, VERSION,
    address::MASK,
    controller,
    credential::{CAPABILITY, Credential, Membership, OWNERSHIP, Rule, TAG},
    dictionary::{Dictionary, INVALID, Writer},
    iplink::{
        DEFAULT_MTU, ENABLE_BROADCAST, ENABLE_NDP_EMULATION, LinkConfig, MAX_MTU, MIN_MTU,
        NetworkRoute, six_plane_address,
    },
    is_ad_hoc, is_reserved,
    wire::Reader,
};
use ipnet::IpNet;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
};

pub const MAX_SIZE: usize = 1 << 20;
pub const ACTIVE_BRIDGE: u64 = 2 << 40;
pub const MULTICAST_REPLICATOR: u64 = 8 << 40;
pub const NETWORK_RELAY: u64 = 16 << 40;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Authentication {
    pub enabled: bool,
    pub version: u64,
    pub url: String,
    pub expiry: u64,
    pub issuer: String,
    pub central: String,
    pub nonce: String,
    pub state: String,
    pub client_id: String,
    pub provider: String,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Config {
    pub link: LinkConfig,
    pub timestamp: u64,
    pub revision: u64,
    pub issued_to: u64,
    pub credential_time_delta: u64,
    pub network_type: u8,
    pub name: String,
    pub dns_domain: String,
    pub dns_servers: Vec<SocketAddr>,
    pub authentication: Authentication,
    pub remote_trace_target: u64,
    pub remote_trace_level: u64,
    pub membership: Option<Membership>,
    pub ownership: Vec<Credential>,
    pub tags: Vec<Credential>,
    pub capabilities: Vec<Credential>,
    pub specialists: Vec<u64>,
    pub rules: Vec<Rule>,
}

pub(crate) fn string(dictionary: &Dictionary, key: &str, limit: usize) -> String {
    let data = dictionary.get(key).split(|&b| b == 0).next().unwrap();
    String::from_utf8_lossy(&data[..data.len().min(limit)]).into_owned()
}

impl Authentication {
    fn parse(dictionary: &Dictionary) -> Self {
        let mut value = Self {
            enabled: dictionary.boolean("ssoe", false),
            version: dictionary.uint("ssov", 0),
            ..Self::default()
        };
        if value.enabled && value.version <= 1 {
            value.url = string(dictionary, "aurl", 2047);
            value.expiry = dictionary.uint("aexpt", 0);
            if value.version == 1 {
                value.issuer = string(dictionary, "iurl", 2047);
                value.central = string(dictionary, "ssoce", 2047);
                value.nonce = string(dictionary, "sson", 127);
                value.state = string(dictionary, "ssos", 255);
                value.client_id = string(dictionary, "ssocid", 255);
                value.provider = string(dictionary, "ssop", 63);
                if value.provider.is_empty() {
                    value.provider = "default".into();
                }
            }
        }
        value
    }
}

fn prefix(tuple: SocketAddr) -> Result<IpNet> {
    let bits = u8::try_from(tuple.port()).map_err(|_| INVALID)?;
    IpNet::new(tuple.ip(), bits).map_err(|_| INVALID.into())
}

fn claims(bytes: &[u8], kind: u8) -> Result<Vec<Credential>> {
    let mut input = Reader::new(bytes);
    let mut claims = Vec::new();
    let ownership = kind == OWNERSHIP;
    while input.remaining() > 0 && (ownership || claims.len() < 128) {
        // The reference accepts a partial tag/capability list. Ownership is strict.
        let claim = match Credential::read(&mut input, kind) {
            Ok(claim) => claim,
            Err(_) if !ownership => break,
            Err(_) => return Err(INVALID.into()),
        };
        if !ownership || claims.len() < 4 {
            claims.push(claim);
        }
    }
    if !ownership {
        claims.sort_by_key(|claim| claim.id);
    }
    Ok(claims)
}

impl Config {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.is_empty() || data.len() > MAX_SIZE {
            return Err(INVALID.into());
        }
        Self::decode(&Dictionary::parse(data)?).map_err(|_| INVALID.into())
    }
    fn decode(d: &Dictionary) -> Result<Self> {
        let mut cfg = Self {
            link: LinkConfig {
                network_id: d.uint("nwid", 0),
                flags: d.uint("f", 0),
                mtu: (d.uint("mtu", DEFAULT_MTU.into()) as u32).clamp(MIN_MTU, MAX_MTU),
                multicast_limit: d.uint("ml", 0) as u32,
                ..LinkConfig::default()
            },
            timestamp: d.uint("ts", 0),
            revision: d.uint("r", 0),
            issued_to: d.uint("id", 0) & MASK,
            credential_time_delta: d.uint("ctmd", 0),
            network_type: d.uint("t", 0) as u8,
            name: string(d, "n", 127),
            remote_trace_target: d.uint("tt", 0) & MASK,
            remote_trace_level: d.uint("tl", 0),
            ..Self::default()
        };
        if cfg.link.network_id == 0 || cfg.issued_to == 0 {
            return Err(INVALID.into());
        }
        if d.uint("v", 0) < 6 {
            cfg.legacy(d)?;
            return Ok(cfg);
        }
        cfg.authentication = Authentication::parse(d);
        let mut input = Reader::new(d.get("I"));
        while input.remaining() > 0 && cfg.link.assigned.len() < 32 {
            cfg.link
                .assigned
                .push(prefix(input.socket()?.ok_or(INVALID)?)?);
        }
        let mut input = Reader::new(d.get("RT"));
        while input.remaining() > 0 && cfg.link.routes.len() < 128 {
            let target = input.socket()?;
            let via = input.socket()?.map(|v| v.ip());
            let flags = input.u16()?;
            let metric = input.u16()?;
            let target = match (target, via) {
                (Some(target), _) => prefix(target)?,
                (None, Some(IpAddr::V4(_))) => IpNet::new(Ipv4Addr::UNSPECIFIED.into(), 0).unwrap(),
                (None, Some(IpAddr::V6(_))) => IpNet::new(Ipv6Addr::UNSPECIFIED.into(), 0).unwrap(),
                (None, None) => continue,
            };
            cfg.link.routes.push(NetworkRoute {
                target,
                via,
                flags,
                metric,
            });
        }
        if !d.get("DNS").is_empty() {
            let mut input = Reader::new(d.get("DNS"));
            cfg.dns_domain = String::from_utf8_lossy(input.take(128)?)
                .trim_end_matches('\0')
                .to_owned();
            for _ in 0..4 {
                if let Some(server) = input.socket()? {
                    cfg.dns_servers.push(server);
                }
            }
        }
        if !d.get("C").is_empty() {
            let mut input = Reader::new(d.get("C"));
            cfg.membership = Some(Membership::read(&mut input)?);
            if input.remaining() != 0 {
                return Err(INVALID.into());
            }
        }
        cfg.ownership = claims(d.get("COO"), OWNERSHIP)?;
        cfg.tags = claims(d.get("TAG"), TAG)?;
        cfg.capabilities = claims(d.get("CAP"), CAPABILITY)?;
        cfg.specialists = d
            .get("S")
            .as_chunks::<8>()
            .0
            .iter()
            .take(512)
            .copied()
            .map(u64::from_be_bytes)
            .collect();
        cfg.rules = Rule::parse(d.get("R"))?;
        Ok(cfg)
    }

    fn legacy(&mut self, d: &Dictionary) -> Result<()> {
        self.link.flags = ENABLE_NDP_EMULATION;
        if d.boolean("eb", false) {
            self.link.flags |= ENABLE_BROADCAST;
        }
        self.network_type = u8::from(!d.boolean("p", true));
        for key in ["v4s", "v6s"] {
            for value in string(d, key, 1023)
                .split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                if self.link.assigned.len() >= 32 {
                    break;
                }
                let prefix = IpNet::from_str(value).map_err(|_| INVALID)?;
                let addr = prefix.addr();
                if addr.is_unspecified() || addr.is_multicast() {
                    return Err(INVALID.into());
                }
                if prefix.prefix_len() > 0
                    && prefix.prefix_len() < prefix.max_prefix_len()
                    && prefix.network() == addr
                {
                    continue;
                }
                self.link.assigned.push(prefix);
            }
        }
        let legacy = string(d, "com", 1023);
        if !legacy.is_empty() {
            self.membership = Some(Membership::legacy(legacy.as_bytes())?);
        }
        let types = string(d, "et", 1023);
        let types = if types.trim().is_empty() {
            "0"
        } else {
            types.trim()
        };
        for t in types.split(',').map(str::trim) {
            if self.rules.len() + 2 > 1024 {
                break;
            }
            if !t.as_bytes().iter().all(u8::is_ascii_hexdigit) {
                return Err(INVALID.into());
            }
            let ether_type = u16::from_str_radix(t, 16).map_err(|_| INVALID)?;
            if ether_type != 0 {
                self.rules.push(Rule::new(37, &ether_type.to_be_bytes()));
            }
            self.rules.push(Rule::new(1, &[]));
        }
        for value in string(d, "ab", 1023)
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .take(512)
        {
            if !value.as_bytes().iter().all(u8::is_ascii_hexdigit) {
                return Err(INVALID.into());
            }
            let address = u64::from_str_radix(value, 16).map_err(|_| INVALID)? & MASK;
            if is_reserved(address) {
                return Err(INVALID.into());
            }
            self.specialists.push(ACTIVE_BRIDGE | address);
        }
        Ok(())
    }

    pub fn ad_hoc(network_id: u64, address: u64, timestamp: u64) -> Option<Self> {
        if !is_ad_hoc(network_id) {
            return None;
        }
        let mut cfg = Self {
            link: LinkConfig {
                network_id,
                flags: ENABLE_NDP_EMULATION,
                mtu: DEFAULT_MTU,
                assigned: vec![six_plane_address(network_id, address)],
                ..LinkConfig::default()
            },
            timestamp,
            revision: 1,
            issued_to: address,
            credential_time_delta: 7_200_000,
            network_type: 1,
            ..Self::default()
        };
        if network_id & 0xffffff == 0 {
            let low = (network_id >> 40) as u16;
            let high = (network_id >> 24) as u16;
            if low > high {
                return None;
            }
            cfg.name = format!("adhoc-{low:04x}-{high:04x}");
            let range = [low.to_be_bytes(), high.to_be_bytes()].concat();
            cfg.rules = vec![
                Rule::new(37 | 0x80, &[0x86, 0xdd]),
                Rule::new(0, &[]),
                Rule::new(36, &[58]),
                Rule::new(1, &[]),
                Rule::new(36, &[17]),
                Rule::new(36 | 0x40, &[6]),
                Rule::new(40, &range),
                Rule::new(1, &[]),
                Rule::new(41 | 0x80, &2u64.to_be_bytes()),
                Rule::new(1, &[]),
                Rule::new(41, &2u64.to_be_bytes()),
                Rule::new(41, &16u64.to_be_bytes()),
                Rule::new(1, &[]),
                Rule::new(0, &[]),
            ];
        } else if network_id & 0xff == 1 {
            let octet = (network_id >> 48) as u8;
            cfg.name = format!("adhoc-{octet}.0.0.0");
            cfg.link.multicast_limit = 1024;
            let v4 = Ipv4Addr::new(
                octet,
                (address >> 16) as u8,
                (address >> 8) as u8,
                address as u8,
            );
            cfg.link.assigned.push(IpNet::new(v4.into(), 8).unwrap());
            let hub = network_id >> 8 & MASK;
            if hub != 0 {
                cfg.specialists.push(hub);
            }
            cfg.rules.push(Rule::new(1, &[]));
        } else {
            return None;
        }
        Some(cfg)
    }
    pub fn hub(&self) -> Option<u64> {
        let nwid = self.link.network_id;
        let hub = nwid >> 8 & MASK;
        (is_ad_hoc(nwid) && nwid & 0xff == 1 && !is_reserved(hub)).then_some(hub)
    }
    pub fn specialists(&self, mask: u64) -> impl Iterator<Item = u64> + '_ {
        self.specialists
            .iter()
            .copied()
            .filter(move |id| id & mask != 0)
            .map(|id| id & MASK)
    }
    pub fn is_specialist(&self, addr: u64, mask: u64) -> bool {
        self.specialists(mask).any(|id| id == addr)
    }
    pub fn is_public(&self) -> bool {
        self.network_type == 1
    }
    pub fn managed_addresses_equal(&self, other: &Self) -> bool {
        let mut a = self.link.assigned.clone();
        let mut b = other.link.assigned.clone();
        a.sort_unstable();
        b.sort_unstable();
        a == b
    }

    /// Cached configurations are bound to the local identity. Fresh updates
    /// additionally require verification of every controller signature.
    pub fn for_node(&self, network_id: u64, address: u64) -> bool {
        self.link.network_id == network_id
            && self.issued_to == address
            && (self.is_public()
                || self.membership.as_ref().is_some_and(|com| {
                    com.issued_to() == address && com.network_id() == network_id
                }))
            && self
                .ownership
                .iter()
                .chain(&self.tags)
                .chain(&self.capabilities)
                .all(|claim| {
                    claim.network_id == network_id
                        && claim.issued_to() == address
                        && claim.signed_by() == controller(network_id)
                })
    }
    pub fn verify<'a>(
        &self,
        lookup: impl Fn(u64) -> Option<&'a Identity>,
    ) -> std::result::Result<bool, u64> {
        if !self.for_node(self.link.network_id, self.issued_to) {
            return Ok(false);
        }
        if !self.is_public()
            && !self.membership.as_ref().is_some_and(|com| {
                lookup(com.signed_by).is_some_and(|identity| com.verify(identity))
            })
        {
            return Ok(false);
        }
        for claim in self
            .ownership
            .iter()
            .chain(&self.tags)
            .chain(&self.capabilities)
        {
            if !claim.verify(&lookup)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl Rule {
    pub fn new(kind: u8, value: &[u8]) -> Self {
        Self {
            kind,
            value: value.to_vec(),
        }
    }
}

pub fn request(network_id: u64, config: Option<&Config>) -> Result<Vec<u8>> {
    let mut metadata = Writer::default();
    for (key, value) in [
        ("v", 7),
        ("vend", 1),
        ("pv", PROTOCOL_VERSION.into()),
        ("majv", VERSION.0.into()),
        ("minv", VERSION.1.into()),
        ("revv", VERSION.2.into()),
        ("mr", 1024),
        ("mc", 128),
        ("mcr", 64),
        ("mt", 128),
        ("f", 0),
        ("revr", 1),
    ] {
        metadata.uint(key, value)?;
    }
    let platform = match std::env::consts::OS {
        os @ ("windows" | "android" | "linux" | "aix" | "macos") => os,
        "solaris" | "illumos" => "solaris",
        "ios" => "ios_iphone",
        "freebsd" | "netbsd" | "openbsd" | "dragonfly" => "bsd",
        _ => "unknown",
    };
    let arch = match std::env::consts::ARCH {
        arch @ ("x86_64" | "x86" | "arm") => arch,
        "aarch64" => "arm64",
        "loongarch64" => "loongarch",
        "mips" | "mips64" | "mips32r6" | "mips64r6" => "mips",
        "riscv64" => "riscv",
        "powerpc64" => "powerpc",
        "s390x" => "s390",
        _ => "unknown",
    };
    metadata.write("o", format!("{platform}/{arch}").as_bytes())?;
    let data = metadata.finish();
    let mut payload = network_id.to_be_bytes().to_vec();
    payload.extend_from_slice(&(data.len() as u16).to_be_bytes());
    payload.extend_from_slice(&data);
    payload.extend_from_slice(&config.map_or(0, |c| c.revision).to_be_bytes());
    payload.extend_from_slice(&config.map_or(0, |c| c.timestamp).to_be_bytes());
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ad_hoc_networks_decode_port_ranges_and_optional_ipv4_hubs() {
        let network = Config::ad_hoc(0xff00_50ff_ff00_0000, 0x0102030405, 100).unwrap();
        assert_eq!(network.name, "adhoc-0050-ffff");
        assert_eq!(network.rules.len(), 14);
        assert_eq!(network.link.assigned.len(), 1);
        assert!(Config::ad_hoc(0xffff_ff00_5000_0000, 1, 1).is_none());
        let lan = Config::ad_hoc(0xff0a_0102_0304_0501, 0x0a0b0c0d0e, 100).unwrap();
        assert_eq!(lan.hub(), Some(0x0102030405));
        assert_eq!(lan.link.assigned[1].to_string(), "10.12.13.14/8");
        assert_eq!(lan.link.multicast_limit, 1024);
        assert!(Config::ad_hoc(0xff0a_0102_0304_0502, 1, 1).is_none());
    }

    #[test]
    fn optional_tag_failures_are_distinct_from_structural_errors() {
        let base = b"nwid=abc\nid=1\nv=7\n";
        for data in [b"TAG=x".as_slice(), b"CAP=x", b"mtu=ffffffff"] {
            assert!(Config::parse(&[base.as_slice(), data].concat()).is_ok());
        }
        for data in [
            b"COO=x".as_slice(),
            b"DNS=x",
            b"C=x",
            b"I=x",
            b"RT=x",
            b"R=x",
        ] {
            assert!(Config::parse(&[base.as_slice(), data].concat()).is_err());
        }
    }
}
