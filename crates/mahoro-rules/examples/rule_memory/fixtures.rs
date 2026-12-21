use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use mahoro_common::metadata::Metadata;
use mahoro_rules::geodata::router::{
    Cidr, Domain, DomainType, GeoIp, GeoIpList, GeoSite, GeoSiteList,
};
use mahoro_rules::mrs::{MrsRuleset, RuleBehavior, RuleFormat};
use prost::Message;

#[derive(Clone, Copy)]
pub struct Fixture<'a> {
    pub kind: &'a str,
    pub size: usize,
    pub seed: u32,
    pub partial: bool,
}

pub enum Entry {
    Domain(String, bool),
    Network(IpAddr, u8),
}

impl Fixture<'_> {
    pub fn entry(&self, i: usize) -> Entry {
        // A stride prime to four replaces all four pattern types. Keep the
        // deliberately overlapping first eight entries in both generations.
        let changed = self.partial && i % 11 == 8;
        let domain = match self.kind {
            "domain" | "mrs-domain" | "geosite" => true,
            "cidr" | "mrs-cidr" | "geoip" => false,
            "mixed" => i % 4 < 2,
            _ => panic!("unknown dataset"),
        };
        if domain {
            let key = |n: usize| (n as u32).wrapping_mul(0x9e37_79b1) ^ self.seed;
            let name = if i == 4 {
                format!("sub.d{:08x}.bench.test", key(1))
            } else {
                let tag = if changed { 'r' } else { 'd' };
                format!("{tag}{:08x}.bench.test", key(i))
            };
            return Entry::Domain(name, i % 2 == 1);
        }
        // Sparse /29 and /125 networks have an unmapped neighbor on each
        // side. The /30 and /126 at 6 and 7 fall inside entries 2 and 3.
        let nested = matches!(i, 6 | 7);
        let slot = if nested { i - 4 } else { i } as u32;
        let base = ((slot ^ (self.seed & 0xfffff)) << 4) | (u32::from(changed) << 24);
        let addr = base + if nested { 4 } else { 0 };
        if i.is_multiple_of(2) {
            Entry::Network(
                Ipv4Addr::from(0x0a00_0000 | addr).into(),
                29 + u8::from(nested),
            )
        } else {
            let ip = (0x2001_0db8u128 << 96) | u128::from(addr);
            Entry::Network(Ipv6Addr::from(ip).into(), 125 + u8::from(nested))
        }
    }

    pub fn generate(&self) -> Vec<u8> {
        let entries = (0..self.size).map(|i| self.entry(i));
        match self.kind {
            "geosite" => {
                let domain = entries
                    .map(|entry| {
                        let Entry::Domain(value, suffix) = entry else {
                            unreachable!()
                        };
                        Domain {
                            r#type: if suffix {
                                DomainType::Domain
                            } else {
                                DomainType::Full
                            } as i32,
                            value,
                            attribute: Vec::new(),
                        }
                    })
                    .collect();
                GeoSiteList {
                    entry: vec![GeoSite {
                        country_code: "ZZ".into(),
                        domain,
                    }],
                }
                .encode_to_vec()
            }
            "geoip" => {
                let cidr = entries
                    .map(|entry| {
                        let Entry::Network(ip, prefix) = entry else {
                            unreachable!()
                        };
                        let ip = match ip {
                            IpAddr::V4(ip) => ip.octets().to_vec(),
                            IpAddr::V6(ip) => ip.octets().to_vec(),
                        };
                        Cidr {
                            ip,
                            prefix: prefix.into(),
                        }
                    })
                    .collect();
                GeoIpList {
                    entry: vec![GeoIp {
                        country_code: "ZZ".into(),
                        cidr,
                        reverse_match: false,
                    }],
                }
                .encode_to_vec()
            }
            _ => {
                let mrs = self.behavior();
                let mut text = String::new();
                for (i, entry) in entries.enumerate() {
                    let target = target(i);
                    match entry {
                        Entry::Domain(name, suffix) => {
                            if mrs.is_some() {
                                let prefix = if suffix { "+." } else { "" };
                                writeln!(text, "{prefix}{name}").unwrap();
                            } else {
                                let kind = if suffix { "DOMAIN-SUFFIX" } else { "DOMAIN" };
                                writeln!(text, "{kind},{name},{target}").unwrap();
                            }
                        }
                        Entry::Network(ip, bits) => {
                            if mrs.is_some() {
                                writeln!(text, "{ip}/{bits}").unwrap();
                            } else {
                                let kind = if ip.is_ipv6() { "IP-CIDR6" } else { "IP-CIDR" };
                                writeln!(text, "{kind},{ip}/{bits},{target},no-resolve").unwrap();
                            }
                        }
                    }
                }
                if let Some(behavior) = mrs {
                    let rules =
                        MrsRuleset::parse(text.as_bytes(), behavior, RuleFormat::Text).unwrap();
                    assert_eq!(rules.count(), self.size);
                    let mut bytes = Vec::new();
                    rules.encode_mrs(&mut bytes).unwrap();
                    bytes
                } else {
                    text.into_bytes()
                }
            }
        }
    }

    pub fn behavior(&self) -> Option<RuleBehavior> {
        match self.kind {
            "mrs-domain" => Some(RuleBehavior::Domain),
            "mrs-cidr" => Some(RuleBehavior::IpCidr),
            _ => None,
        }
    }

    // Derived from the construction above, not from the measured matcher.
    pub fn query(&self, i: usize, variant: usize) -> (Metadata, Option<usize>) {
        let mut meta = Metadata::default();
        let hit = match self.entry(i) {
            Entry::Domain(name, suffix) => {
                meta.host = match variant {
                    0 => name,
                    1 => format!("www.{name}"),
                    _ => format!("not-{name}"),
                };
                if i == 4 {
                    Some(1)
                } else {
                    (variant == 0 || (variant == 1 && suffix)).then_some(i)
                }
            }
            Entry::Network(ip, _) => {
                let nested = matches!(i, 6 | 7);
                let offset = match variant {
                    0 => 0,
                    1 if nested => 3,
                    1 => 7,
                    _ if nested => 4,
                    _ => 8,
                };
                meta.dst_ip = Some(match ip {
                    IpAddr::V4(v) => Ipv4Addr::from(u32::from(v) + offset).into(),
                    IpAddr::V6(v) => Ipv6Addr::from(u128::from(v) + u128::from(offset)).into(),
                });
                (variant < 2).then_some(if nested { i - 4 } else { i })
            }
        };
        (meta, hit)
    }
}

pub fn target(i: usize) -> &'static str {
    ["DIRECT", "REJECT", "regional-egress", "private-network"][i % 4]
}
