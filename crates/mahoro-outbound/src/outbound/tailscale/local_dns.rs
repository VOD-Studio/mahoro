//! Answer Tailscale's authoritative names before choosing a split or global
//! resolver. Extra records and known node names are available even when the
//! control server does not make the tailnet suffix authoritative.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, PTR, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tailscale::{DnsConfig, NodeInfo};

use super::RunningDevice;

const MAGIC_DNS_NAME: &str = "magicdns.localhost-tailscale-daemon";
const SERVICE_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
const SERVICE_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);
const REVERSE_V6: &str = "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa.";
const TTL: u32 = 5;
const NEGATIVE_TTL: u32 = 10;

/// The pinned local API accepts only these query names from miekg/dns.
/// MINFO is an unknown record in Hickory. ANY is distinct from Tailscale's ALL.
pub(super) fn supported(kind: RecordType) -> bool {
    matches!(
        kind,
        RecordType::A
            | RecordType::AAAA
            | RecordType::CNAME
            | RecordType::HINFO
            | RecordType::Unknown(14)
            | RecordType::MX
            | RecordType::NS
            | RecordType::OPT
            | RecordType::PTR
            | RecordType::SOA
            | RecordType::SRV
            | RecordType::TXT
    )
}

fn zone(config: &DnsConfig, tailnet: Option<&str>, name: &Name) -> Option<Name> {
    if config.magic_dns
        && let Some(tailnet) = tailnet
    {
        for root in [tailnet, REVERSE_V6] {
            if let Ok(domain) = Name::from_ascii(root)
                && domain.zone_of(name)
            {
                return Some(domain);
            }
        }
        if name.num_labels() >= 4 {
            let domain = name.trim_to(4);
            let ascii = domain.to_ascii();
            if let Some(second) = ascii
                .trim_end_matches('.')
                .strip_suffix(".100.in-addr.arpa")
                && second.parse::<u8>().is_ok_and(|n| (64..=127).contains(&n))
            {
                return Some(domain);
            }
        }
    }
    if !config.local_domains.is_empty() {
        let mut owner = name.clone();
        while !owner.is_root() {
            if config
                .local_domains
                .contains(owner.to_ascii().trim_end_matches('.'))
            {
                return Some(owner);
            }
            owner = owner.base_name();
        }
    }
    None
}

fn negative(zone: Name) -> Record {
    let serial = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    let ttl = NEGATIVE_TTL as i32;
    let soa = SOA::new(
        zone.clone(),
        zone.clone(),
        serial,
        ttl,
        ttl,
        ttl,
        NEGATIVE_TTL,
    );
    Record::from_rdata(zone, NEGATIVE_TTL, RData::SOA(soa))
}

fn address_data(ip: IpAddr) -> RData {
    match ip {
        IpAddr::V4(ip) => RData::A(A(ip)),
        IpAddr::V6(ip) => RData::AAAA(AAAA(ip)),
    }
}

fn matches_type(ip: IpAddr, kind: RecordType) -> bool {
    matches!(
        (ip, kind),
        (IpAddr::V4(_), RecordType::A) | (IpAddr::V6(_), RecordType::AAAA)
    )
}

fn node_record(node: &NodeInfo, kind: RecordType, show_v6: bool) -> Option<RData> {
    if kind == RecordType::AAAA && !show_v6 && node.addresses.iter().any(|ip| ip.addr().is_ipv4()) {
        return None;
    }
    node.addresses
        .iter()
        .map(|ip| ip.addr())
        .find(|ip| matches_type(*ip, kind))
        .map(address_data)
}

enum LocalAnswer {
    Missing,
    Found(Option<RData>),
}

impl RunningDevice {
    /// A known owner can have no records for the requested family. Keep that
    /// distinction from a miss, which may be forwarded outside local zones.
    async fn local_address(
        &self,
        config: &DnsConfig,
        me: &NodeInfo,
        host: &str,
        name: &Name,
        kind: RecordType,
    ) -> io::Result<LocalAnswer> {
        if host == MAGIC_DNS_NAME && matches!(kind, RecordType::A | RecordType::AAAA) {
            return Ok(LocalAnswer::Found(Some(if kind == RecordType::A {
                RData::A(A(SERVICE_V4))
            } else {
                RData::AAAA(AAAA(SERVICE_V6))
            })));
        }
        let mut known = false;
        for record in &config.extra_records {
            if record.name == host {
                known = true;
                if matches_type(record.addr, kind) {
                    return Ok(LocalAnswer::Found(Some(address_data(record.addr))));
                }
            }
        }
        if known {
            return Ok(LocalAnswer::Found(None));
        }
        let show_v6 = me.node_capabilities.contains_key("magicdns-aaaa");
        let mut owner = name.clone();
        while owner.num_labels() > 1 {
            let key = owner.to_ascii();
            if me.matches_name(&key) && (owner == *name || me.resolves_subdomains()) {
                return Ok(LocalAnswer::Found(node_record(me, kind, show_v6)));
            }
            if let Some(peer) = self
                .device()
                .peer_by_name(&key)
                .await
                .map_err(io::Error::other)?
                && (owner == *name || peer.resolves_subdomains())
            {
                return Ok(LocalAnswer::Found(node_record(&peer, kind, show_v6)));
            }
            owner = owner.base_name();
        }
        Ok(LocalAnswer::Missing)
    }

    async fn local_reverse(
        &self,
        config: &DnsConfig,
        me: &NodeInfo,
        name: &Name,
    ) -> io::Result<Option<RData>> {
        let Ok(reverse) = name.parse_arpa_name() else {
            return Ok(None);
        };
        if reverse.prefix_len() != reverse.max_prefix_len() {
            return Ok(None);
        }
        let ip = reverse.addr();
        let hostname = if ip == SERVICE_V4 || ip == SERVICE_V6 {
            MAGIC_DNS_NAME.to_owned()
        } else if let Some(record) = config.extra_records.iter().find(|record| record.addr == ip) {
            record.name.clone()
        } else if me.addresses.iter().any(|addr| addr.addr() == ip) {
            me.fqdn(true)
        } else if let Some(peer) = self
            .device()
            .peer_by_tailnet_ip(ip)
            .await
            .map_err(io::Error::other)?
        {
            peer.fqdn(true)
        } else {
            return Ok(None);
        };
        let name = Name::from_ascii(hostname).map_err(io::Error::other)?;
        Ok(Some(RData::PTR(PTR(name))))
    }

    pub(super) async fn local_dns(
        &self,
        config: &DnsConfig,
        question: &Query,
        id: u16,
    ) -> io::Result<Option<Message>> {
        let name = question.name().to_lowercase();
        let host = name.to_ascii();
        let host = host.trim_end_matches('.');
        let kind = question.query_type();
        let me = self.device().self_node().await.map_err(io::Error::other)?;
        let zone = zone(config, me.tailnet.as_deref(), &name);
        let onion = kind != RecordType::PTR && (host == "onion" || host.ends_with(".onion"));
        let local = if onion {
            LocalAnswer::Missing
        } else if kind == RecordType::PTR {
            match self.local_reverse(config, &me, &name).await? {
                Some(answer) => LocalAnswer::Found(Some(answer)),
                None => LocalAnswer::Missing,
            }
        } else {
            self.local_address(config, &me, host, &name, kind).await?
        };
        if !onion && matches!(local, LocalAnswer::Missing) && zone.is_none() {
            return Ok(None);
        }
        let mut response = Message::response(id, OpCode::Query);
        response.metadata.authoritative = true;
        response.metadata.recursion_desired = true;
        response.metadata.recursion_available = true;
        response.add_query(question.clone());
        match local {
            LocalAnswer::Missing => {
                response.metadata.response_code = ResponseCode::NXDomain;
                if let Some(zone) = zone {
                    response.add_authority(negative(zone));
                }
            }
            LocalAnswer::Found(Some(answer)) => {
                response.add_answer(Record::from_rdata(question.name().clone(), TTL, answer));
            }
            LocalAnswer::Found(None)
                if matches!(kind, RecordType::NS | RecordType::SOA | RecordType::HINFO) =>
            {
                response.metadata.response_code = ResponseCode::NotImp;
            }
            LocalAnswer::Found(None) if matches!(kind, RecordType::A | RecordType::AAAA) => {
                if let Some(zone) = zone {
                    response.add_authority(negative(zone));
                }
            }
            LocalAnswer::Found(None) => {}
        }
        Ok(Some(response))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authoritative_suffixes_cover_empty_routes_and_only_overlay_reverse_ranges() {
        let mut config = DnsConfig {
            magic_dns: true,
            local_domains: ["blocked.test".into(), "deep.blocked.test".into()].into(),
            ..DnsConfig::default()
        };
        let owner = |config: &DnsConfig, name: &str| {
            let name = Name::from_ascii(name).unwrap();
            zone(config, Some("tail.test"), &name)
                .map(|zone| zone.to_ascii().trim_end_matches('.').to_owned())
        };
        for (name, expected) in [
            ("node.tail.test.", "tail.test"),
            ("node.deep.blocked.test.", "deep.blocked.test"),
            ("1.0.64.100.in-addr.arpa.", "64.100.in-addr.arpa"),
            ("1.255.127.100.in-addr.arpa.", "127.100.in-addr.arpa"),
        ] {
            assert_eq!(owner(&config, name).as_deref(), Some(expected));
        }
        let v6 = Name::from(SERVICE_V6);
        assert_eq!(
            zone(&config, Some("tail.test"), &v6).unwrap().to_ascii(),
            REVERSE_V6
        );
        for name in [
            "node.nottail.test.",
            "1.0.63.100.in-addr.arpa.",
            "1.0.128.100.in-addr.arpa.",
        ] {
            assert_eq!(owner(&config, name), None);
        }
        config.magic_dns = false;
        assert_eq!(owner(&config, "node.tail.test."), None);
        assert_eq!(
            owner(&config, "node.blocked.test.").as_deref(),
            Some("blocked.test")
        );
    }

    #[test]
    fn query_types_match_names_recognized_by_the_local_api() {
        let types: Vec<_> = (1u16..=255)
            .filter(|id| supported(RecordType::from(*id)))
            .collect();
        assert_eq!(types, [1, 2, 5, 6, 12, 13, 14, 15, 16, 28, 33, 41]);
    }
}
