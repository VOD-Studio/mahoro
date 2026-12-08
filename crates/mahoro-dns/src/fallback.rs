//! DNS fallback filters and address classification.

use std::fmt;
use std::net::IpAddr;

use hickory_proto::op::Message;
use hickory_proto::rr::RData;
use mahoro_rules::cidr::IpCidrSet;
use mahoro_rules::geodata::router::{DomainMatcher, IpMatcher};
use mahoro_rules::mmdb::IpReader;
use mahoro_rules::trie::DomainTrie;

use crate::resolver::NameServer;

pub enum GeoIpFilter {
    Lan,
    Dat(Box<dyn IpMatcher>),
    Mmdb {
        reader: Box<IpReader>,
        country: String,
    },
}

impl GeoIpFilter {
    fn requires_fallback(&self, ip: IpAddr) -> bool {
        if local_address(ip) {
            return false;
        }
        match self {
            Self::Lan => true,
            Self::Dat(matcher) => !matcher.match_ip(ip),
            Self::Mmdb { reader, country } => !reader.lookup_code(ip).contains(country),
        }
    }
}

#[derive(Default)]
pub struct DnsFallback {
    pub nameservers: Vec<NameServer>,
    pub lazy: bool,
    pub cidrs: IpCidrSet,
    pub domains: DomainTrie<()>,
    pub geoip: Option<GeoIpFilter>,
    pub geosites: Vec<Box<dyn DomainMatcher>>,
}

impl fmt::Debug for DnsFallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsFallback")
            .field("nameservers", &self.nameservers)
            .field("lazy", &self.lazy)
            .field("cidrs", &self.cidrs)
            .field("geoip", &self.geoip.is_some())
            .field("geosites", &self.geosites.len())
            .finish_non_exhaustive()
    }
}

impl DnsFallback {
    pub(crate) fn matches_domain(&self, domain: &str) -> bool {
        !domain.is_empty()
            && (self.domains.search(domain).is_some()
                || self
                    .geosites
                    .iter()
                    .any(|matcher| matcher.apply_domain(domain)))
    }

    pub(crate) fn accepts(&self, answer: &Message) -> bool {
        let mut ips = answer
            .answers
            .iter()
            .filter_map(|record| match record.data {
                RData::A(addr) => Some(IpAddr::V4(addr.0)),
                RData::AAAA(addr) => Some(IpAddr::V6(addr.0)),
                _ => None,
            })
            .map(|ip| ip.to_canonical());
        let accept = |ip| {
            !self.cidrs.is_contain(ip)
                && !self
                    .geoip
                    .as_ref()
                    .is_some_and(|filter| filter.requires_fallback(ip))
        };
        ips.next().is_some_and(accept) && ips.all(accept)
    }
}

fn local_address(ip: IpAddr) -> bool {
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
        }
}
