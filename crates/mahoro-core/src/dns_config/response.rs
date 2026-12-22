//! Compile Mahoro-only `dns.response-rules` without affecting upstream routing.
//!
//! ```yaml
//! dns:
//!   enable: true
//!   response-rules:
//!     - {domain: '+.video.test', types: [AAAA, HTTPS, SVCB], action: nodata}
//!     - {domain: local.test, action: fixed, address: 192.0.2.5, ttl: 30}
//!     - {geosite: cn, types: [A], action: forward}
//!     - {rule-set: blocked, action: refused}
//! ```
//!
//! | Client query stage | Decision |
//! | --- | --- |
//! | Hosts | Existing answers win. An unresolved alias is checked by its target name. |
//! | Response rules | First matching IN rule wins, including on upstream cache hits. |
//! | FakeIP | `fake-ip` requires FakeIP mode, ignores the filter and uses the real lease pool. `forward` skips FakeIP. No match uses the normal filter. |
//! | Forwarding | Existing IPv6 gate, upstream policy, fallback and cache apply. Local answers never enter that cache. |
//!
//! Internal proxy, routing, bootstrap, ECH and Controller `/dns/query` lookups bypass this table.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use hickory_proto::rr::{Name, RecordType};
use indexmap::IndexMap;
use mahoro_common::structure::DynValue;
use mahoro_dns::policy::{ResponseAction, ResponseRule};
use mahoro_rules::geodata::router::DomainMatcher;
use mahoro_rules::trie::{DomainSet, DomainSetBuilder};
use serde::de::{Deserializer, Error, SeqAccess, Visitor};

use super::{GeoSiteRules, RawDns, RuleProviders, domain_rule_provider};

#[derive(Debug)]
struct DomainPattern(DomainSet);

impl DomainMatcher for DomainPattern {
    fn apply_domain(&self, domain: &str) -> bool {
        self.0.has(domain)
    }

    fn count(&self) -> usize {
        1
    }
}

#[derive(Clone, Debug)]
enum Selector {
    Domain(Arc<DomainPattern>),
    GeoSite(String),
    RuleSet(String),
}

/// A syntactically validated rule. GeoSite and provider references are bound
/// to the candidate tunnel, not to the currently published configuration.
#[derive(Clone, Debug)]
pub struct RawDnsResponseRule {
    selector: Selector,
    types: Arc<[RecordType]>,
    action: ResponseAction,
}

impl RawDnsResponseRule {
    pub(super) fn uses_geosite(&self) -> bool {
        matches!(self.selector, Selector::GeoSite(_))
    }

    #[cfg(feature = "embed")]
    pub(super) fn provider(&self) -> Option<&str> {
        match &self.selector {
            Selector::RuleSet(name) => Some(name),
            _ => None,
        }
    }
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<Vec<RawDnsResponseRule>, D::Error> {
    struct Rules;
    impl<'de> Visitor<'de> for Rules {
        type Value = Vec<RawDnsResponseRule>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("dns.response-rules: expected a list of rules")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut rules = Vec::new();
            while let Some(item) = seq.next_element::<DynValue>()? {
                let index = rules.len();
                if index == 4096 {
                    return Err(A::Error::custom("dns.response-rules: at most 4096 rules"));
                }
                let rule = parse(item)
                    .map_err(|err| A::Error::custom(format!("dns.response-rules[{index}]{err}")))?;
                rules.push(rule);
            }
            Ok(rules)
        }
    }
    input.deserialize_seq(Rules)
}

fn parse(item: DynValue) -> Result<RawDnsResponseRule, String> {
    let DynValue::Map(mut fields) = item else {
        return Err(": expected a mapping".into());
    };
    let mut selector = None;
    for key in ["domain", "geosite", "rule-set"] {
        let Some(value) = fields.swap_remove(key) else {
            continue;
        };
        if selector.is_some() {
            return Err(format!(".{key}: specify only one selector"));
        }
        let DynValue::String(name) = value else {
            return Err(format!(".{key}: expected a string"));
        };
        if name.is_empty() || name.trim() != name || name.contains(char::is_control) {
            return Err(format!(".{key}: invalid selector"));
        }
        selector = Some(match key {
            "domain" => Selector::Domain(Arc::new(pattern(&name)?)),
            "geosite" => Selector::GeoSite(name),
            _ => Selector::RuleSet(name),
        });
    }
    let selector = selector.ok_or(": expected domain, geosite or rule-set")?;
    let action = parse_action(&mut fields)?;
    let types = match fields.swap_remove("types") {
        None => Arc::default(),
        Some(DynValue::Seq(list)) if (1..=256).contains(&list.len()) => {
            let mut types = Vec::with_capacity(list.len());
            for (index, item) in list.into_iter().enumerate() {
                let kind = record_type(item)
                    .ok_or_else(|| format!(".types[{index}]: invalid DNS record type"))?;
                if !action.supports(kind) {
                    return Err(format!(".types[{index}]: incompatible with action"));
                }
                types.push(kind);
            }
            types.into()
        }
        Some(_) => return Err(".types: expected a list of 1 to 256 DNS record types".into()),
    };
    if let Some((key, _)) = fields.first() {
        return Err(format!(".{key}: unexpected field for this action"));
    }
    Ok(RawDnsResponseRule {
        selector,
        types,
        action,
    })
}

fn pattern(pattern: &str) -> Result<DomainPattern, String> {
    // Normalize IDNA just like the decoded wire question. Preserve Clash's
    // suffix operators outside of the DNS name parser.
    let prefix = ["+.", "."]
        .into_iter()
        .find(|prefix| pattern.starts_with(prefix))
        .unwrap_or("");
    let tail = &pattern[prefix.len()..];
    if tail.is_empty() || tail.contains('\\') || tail.starts_with('.') {
        return Err(".domain: invalid DNS pattern".into());
    }
    let name = Name::from_utf8(tail).map_err(|err| format!(".domain: {err}"))?;
    let name = name.to_utf8();
    let mut builder = DomainSetBuilder::new();
    builder
        .insert(&format!("{prefix}{}", name.trim_end_matches('.')))
        .map_err(|err| format!(".domain: {err}"))?;
    Ok(DomainPattern(builder.build().expect("one DNS pattern")))
}

fn parse_action(fields: &mut IndexMap<String, DynValue>) -> Result<ResponseAction, String> {
    let Some(DynValue::String(action)) = fields.swap_remove("action") else {
        return Err(".action: expected a string".into());
    };
    match action.to_ascii_lowercase().as_str() {
        "nodata" => Ok(ResponseAction::NoData),
        "refused" => Ok(ResponseAction::Refused),
        "forward" => Ok(ResponseAction::Forward),
        "fake-ip" => Ok(ResponseAction::FakeIp),
        "fixed" => {
            let Some(DynValue::String(address)) = fields.swap_remove("address") else {
                return Err(".address: expected an IP address".into());
            };
            let ip = address
                .parse::<IpAddr>()
                .map_err(|_| ".address: invalid IP address")?;
            let ttl = match fields.swap_remove("ttl") {
                None => 60,
                Some(value) => unsigned(value)
                    .filter(|ttl| *ttl <= i32::MAX as u32)
                    .ok_or(".ttl: expected an integer from 0 to 2147483647")?,
            };
            Ok(ResponseAction::Fixed(ip, ttl))
        }
        _ => Err(".action: expected nodata, refused, fixed, forward or fake-ip".into()),
    }
}

fn unsigned(value: DynValue) -> Option<u32> {
    match value {
        DynValue::Int(number) => number.try_into().ok(),
        DynValue::Uint(number) => number.try_into().ok(),
        _ => None,
    }
}

fn record_type(value: DynValue) -> Option<RecordType> {
    let number = if let DynValue::String(mut name) = value {
        name.make_ascii_uppercase();
        if name != "*"
            && let Ok(kind) = name.parse::<RecordType>()
        {
            return Some(kind);
        }
        let digits = name.strip_prefix("TYPE").unwrap_or(&name);
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok()?
    } else {
        u16::try_from(unsigned(value)?).ok()?
    };
    (1..u16::MAX)
        .contains(&number)
        .then(|| RecordType::from(number))
}

pub(super) fn validate_fakeip(dns: &RawDns) -> Result<(), String> {
    for (index, rule) in dns.response_rules.iter().enumerate() {
        if rule.action != ResponseAction::FakeIp {
            continue;
        }
        if !dns.uses_fake_ip() {
            return Err(format!(
                "dns.response-rules[{index}].action: fake-ip requires enhanced-mode: fake-ip"
            ));
        }
        for (position, kind) in rule.types.iter().enumerate() {
            let missing = match kind {
                RecordType::A if dns.fake_ip_range.is_empty() => "fake-ip-range",
                RecordType::AAAA if dns.fake_ip_range6.is_empty() => "fake-ip-range6",
                _ => continue,
            };
            return Err(format!(
                "dns.response-rules[{index}].types[{position}]: {kind} requires {missing}"
            ));
        }
    }
    Ok(())
}

pub(crate) fn compile(
    dns: &RawDns,
    sites: &Arc<GeoSiteRules>,
    providers: &RuleProviders,
) -> Result<Box<[ResponseRule]>, String> {
    dns.response_rules
        .iter()
        .enumerate()
        .map(|(index, rule)| {
            let matcher: Arc<dyn DomainMatcher> = match &rule.selector {
                Selector::Domain(pattern) => pattern.clone(),
                Selector::GeoSite(name) => Arc::new(
                    sites
                        .list(name)
                        .map_err(|err| format!("dns.response-rules[{index}].geosite: {err}"))?,
                ),
                Selector::RuleSet(name) => domain_rule_provider(providers, name)
                    .map_err(|err| format!("dns.response-rules[{index}].rule-set: {err}"))?,
            };
            Ok(ResponseRule {
                matcher,
                types: rule.types.clone(),
                action: rule.action,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::config::unmarshal_raw_config;
    use crate::tunnel::Tunnel;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RData, RecordType};

    #[test]
    fn malformed_rules_report_the_rule_and_field_instead_of_matching_all_types() {
        for (fields, path) in [
            ("types: []", ".types"),
            ("types: null", ".types"),
            ("types: A", ".types"),
            ("types: [A, '']", ".types[1]"),
            ("types: [true]", ".types[0]"),
            ("types: [1.5]", ".types[0]"),
            ("types: [0]", ".types[0]"),
            ("types: [65536]", ".types[0]"),
            ("types: [TYPE-1]", ".types[0]"),
            ("types: [BADTYPE]", ".types[0]"),
            ("action: fake-ip, types: [A, HTTPS]", ".types[1]"),
            (
                "action: fixed, address: 192.0.2.1, types: [28]",
                ".types[0]",
            ),
            ("action: fixed, address: '::1', types: [A]", ".types[0]"),
            ("action: fixed, address: bad", ".address"),
            ("action: fixed, address: 192.0.2.1, ttl: -1", ".ttl"),
            ("action: fixed, address: 192.0.2.1, ttl: 2147483648", ".ttl"),
            ("action: forward, ttl: 2", ".ttl"),
            ("rule-set: mixed", ".rule-set"),
            ("action: drop", ".action"),
            ("type: A", ".type"),
        ] {
            let action = if fields.starts_with("action:") {
                ""
            } else {
                "action: nodata, "
            };
            let config = format!(
                "dns:\n  response-rules:\n    - {{domain: ok.test, action: forward}}\n    - {{domain: bad.test, {action}{fields}}}\n"
            );
            let error = unmarshal_raw_config(config.as_bytes())
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(&format!("dns.response-rules[1]{path}")),
                "{fields}: {error}"
            );
        }
    }

    #[tokio::test]
    async fn forced_fakeip_uses_the_shared_reverse_map_even_for_filtered_domains() {
        let raw = unmarshal_raw_config(
            br#"
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range6: fd42::/96
  fake-ip-filter: ['+.test']
  fake-ip-ttl: 19
  nameserver: [rcode://refused]
  response-rules:
    - {domain: '*.test', types: [A, AAAA], action: fake-ip}
"#,
        )
        .unwrap();
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let resolver = tunnel.resolver();
        for kind in [RecordType::A, RecordType::AAAA] {
            let mut query = Message::new(1, MessageType::Query, OpCode::Query);
            query.add_query(Query::query(
                Name::from_ascii("Leased.TEST.").unwrap(),
                kind,
            ));
            let answer = resolver.exchange(&query).await.unwrap();
            let record = &answer.answers[0];
            assert_eq!(record.ttl, 19);
            let ip = match record.data {
                RData::A(address) if kind == RecordType::A => address.0.into(),
                RData::AAAA(address) if kind == RecordType::AAAA => address.0.into(),
                _ => panic!("unexpected answer: {record:?}"),
            };
            assert!(resolver.is_fakeip(ip));
            assert_eq!(
                resolver.lookup_fakeip_host(ip).as_deref(),
                Some("leased.test")
            );
        }
    }
}
