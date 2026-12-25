//! Matchers for mihomo rule provider payloads.

use std::net::IpAddr;

use mahoro_common::metadata::Metadata;

use crate::mrs::{MrsError, MrsRuleset, RuleBehavior, RuleFormat, visit_rule_lines};
use crate::rule::index::{IpCidrTrie, RuleIndex, insert_cidr};
use crate::rule::parser::{parse_rule_payload, parse_rule_with_subrules};
use crate::rule::{Rule, RuleMatchHelper, RuleRef};

const CLASSICAL_INDEX_THRESHOLD: usize = 4;

#[derive(Debug, Clone, Copy)]
enum FallbackStep {
    Rule(usize),
    ResolveCidrs(usize),
}

#[derive(Debug)]
struct ClassicalIndex {
    index: RuleIndex,
    resolve_v4: IpCidrTrie,
    resolve_v6: IpCidrTrie,
    steps: Box<[FallbackStep]>,
}

/// Compiled classical rule provider preserving exact rule order and DNS/process side effects.
#[derive(Debug)]
pub struct ClassicalRules {
    rules: Vec<RuleRef>,
    compiled: Option<Box<ClassicalIndex>>,
}

impl ClassicalRules {
    /// Compiles `rules` into an order-preserving indexed matcher when beneficial.
    #[must_use]
    pub fn new(rules: Vec<RuleRef>) -> Self {
        let compiled = build_classical_index(&rules).map(Box::new);
        Self { rules, compiled }
    }

    #[must_use]
    pub fn rules(&self) -> &[RuleRef] {
        &self.rules
    }

    #[must_use]
    pub fn into_rules(self) -> Vec<RuleRef> {
        self.rules
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Evaluates the classical rule list against `metadata` with identical semantics to linear scan.
    pub fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> bool {
        let Some(compiled) = &self.compiled else {
            return self
                .rules
                .iter()
                .any(|rule| rule.matches(metadata, helper).0);
        };

        let mut best = compiled.index.first_match_no_disabled(metadata, 0);
        if let Some(ip) = metadata.dst_ip
            && let Some(hit) = match_resolve_cidr(&compiled.resolve_v4, &compiled.resolve_v6, ip, 0)
        {
            best = Some(best.map_or(hit, |prev| prev.min(hit)));
        }

        if compiled.steps.is_empty() {
            return best.is_some();
        }

        for &step in &compiled.steps {
            match step {
                FallbackStep::ResolveCidrs(idx) => {
                    if best.is_some_and(|b| b <= idx) {
                        return true;
                    }
                    if metadata.dst_ip.is_none()
                        && let Some(resolve) = helper.resolve_ip.as_deref_mut()
                    {
                        resolve(metadata);
                        if let Some(ip) = metadata.dst_ip {
                            if let Some(hit) =
                                compiled.index.first_dst_ip_match_no_disabled(ip, idx + 1)
                            {
                                best = Some(best.map_or(hit, |prev| prev.min(hit)));
                            }
                            if let Some(hit) = match_resolve_cidr(
                                &compiled.resolve_v4,
                                &compiled.resolve_v6,
                                ip,
                                idx,
                            ) {
                                best = Some(best.map_or(hit, |prev| prev.min(hit)));
                            }
                        }
                    }
                    if best.is_some_and(|b| b <= idx) {
                        return true;
                    }
                }
                FallbackStep::Rule(idx) => {
                    if best.is_some_and(|b| b <= idx) {
                        return true;
                    }
                    let had_dst_ip = metadata.dst_ip.is_some();
                    if self.rules[idx].matches(metadata, helper).0 {
                        return true;
                    }
                    if !had_dst_ip && let Some(ip) = metadata.dst_ip {
                        if let Some(hit) =
                            compiled.index.first_dst_ip_match_no_disabled(ip, idx + 1)
                        {
                            best = Some(best.map_or(hit, |prev| prev.min(hit)));
                        }
                        if let Some(hit) = match_resolve_cidr(
                            &compiled.resolve_v4,
                            &compiled.resolve_v6,
                            ip,
                            idx + 1,
                        ) {
                            best = Some(best.map_or(hit, |prev| prev.min(hit)));
                        }
                    }
                }
            }
        }

        best.is_some()
    }
}

fn match_resolve_cidr(
    v4: &IpCidrTrie,
    v6: &IpCidrTrie,
    ip: IpAddr,
    min_idx: usize,
) -> Option<usize> {
    match ip {
        IpAddr::V4(_) => v4.match_ip_no_disabled(ip, min_idx),
        IpAddr::V6(_) => v6.match_ip_no_disabled(ip, min_idx),
    }
}

fn build_classical_index(rules: &[RuleRef]) -> Option<ClassicalIndex> {
    if rules.len() < CLASSICAL_INDEX_THRESHOLD || rules.len() > u32::MAX as usize {
        return None;
    }
    let refs: Vec<&dyn Rule> = rules.iter().map(AsRef::as_ref).collect();
    let resolve_cidr_count = refs
        .iter()
        .filter(|rule| rule.resolve_ip_cidr().is_some())
        .count();
    let (index, raw_fallback) = if resolve_cidr_count >= CLASSICAL_INDEX_THRESHOLD {
        RuleIndex::build(&refs, 0)
    } else {
        RuleIndex::build(&refs, CLASSICAL_INDEX_THRESHOLD)
    };
    let index = index?;

    let mut resolve_v4 = IpCidrTrie::default();
    let mut resolve_v6 = IpCidrTrie::default();
    let mut steps = Vec::with_capacity(raw_fallback.len());
    let index_resolve_cidrs = resolve_cidr_count >= CLASSICAL_INDEX_THRESHOLD;
    let mut inserted_resolve_trigger = false;

    for idx in raw_fallback {
        if index_resolve_cidrs && let Some(prefix) = refs[idx].resolve_ip_cidr() {
            insert_cidr(prefix, idx as u32, (&mut resolve_v4, &mut resolve_v6));
            if !inserted_resolve_trigger {
                steps.push(FallbackStep::ResolveCidrs(idx));
                inserted_resolve_trigger = true;
            }
        } else {
            steps.push(FallbackStep::Rule(idx));
        }
    }

    resolve_v4.finish();
    resolve_v6.finish();

    Some(ClassicalIndex {
        index,
        resolve_v4,
        resolve_v6,
        steps: steps.into_boxed_slice(),
    })
}

#[derive(Debug)]
pub enum ProviderRules {
    Compiled(MrsRuleset),
    Classical(ClassicalRules),
    Empty,
}

fn parse_provider_classical_rule(line: &str) -> Option<RuleRef> {
    let (kind, payload, target, params) = parse_rule_payload(line, false);
    if matches!(kind.as_str(), "MATCH" | "RULE-SET" | "SUB-RULE") {
        return None;
    }
    let rule = parse_rule_with_subrules(&kind, &payload, &target, &params, None).ok()?;
    // Provider rules may not refer to other providers, including through logic rules.
    rule.provider_names().is_empty().then_some(rule)
}

impl ProviderRules {
    pub fn parse(
        bytes: &[u8],
        behavior: RuleBehavior,
        format: RuleFormat,
    ) -> Result<Self, MrsError> {
        if format == RuleFormat::Mrs {
            return MrsRuleset::decode_mrs(bytes, behavior).map(Self::Compiled);
        }
        if behavior == RuleBehavior::Classical {
            let mut rules = Vec::new();
            visit_rule_lines(bytes, format, |line| {
                if let Some(rule) = parse_provider_classical_rule(line) {
                    rules.push(rule);
                }
            })?;
            return Ok(Self::Classical(ClassicalRules::new(rules)));
        }
        match MrsRuleset::parse(bytes, behavior, format) {
            Ok(compiled) => Ok(Self::Compiled(compiled)),
            Err(MrsError::EmptyRule) => Ok(Self::Empty),
            Err(error) => Err(error),
        }
    }

    /// Parses rule-provider bytes while owning the buffer so raw file bytes can
    /// be released before domain-set compilation or MRS finalization.
    pub fn parse_owned(
        bytes: Vec<u8>,
        behavior: RuleBehavior,
        format: RuleFormat,
    ) -> Result<Self, MrsError> {
        if behavior == RuleBehavior::Classical {
            return Self::parse(&bytes, behavior, format);
        }
        match MrsRuleset::parse_owned(bytes, behavior, format) {
            Ok(compiled) => Ok(Self::Compiled(compiled)),
            Err(MrsError::EmptyRule) => Ok(Self::Empty),
            Err(error) => Err(error),
        }
    }

    pub fn from_payload(lines: &[String], behavior: RuleBehavior) -> Result<Self, MrsError> {
        let lines = lines
            .iter()
            .filter(|line| !line.is_empty())
            .map(String::as_str);
        if behavior == RuleBehavior::Classical {
            let rules = lines.filter_map(parse_provider_classical_rule).collect();
            return Ok(Self::Classical(ClassicalRules::new(rules)));
        }
        match MrsRuleset::from_lines(lines, behavior) {
            Ok(compiled) => Ok(Self::Compiled(compiled)),
            Err(MrsError::EmptyRule) => Ok(Self::Empty),
            Err(error) => Err(error),
        }
    }

    pub fn count(&self) -> usize {
        match self {
            Self::Compiled(rules) => rules.count(),
            Self::Classical(rules) => rules.len(),
            Self::Empty => 0,
        }
    }

    pub fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> bool {
        match self {
            Self::Compiled(rules @ MrsRuleset::Domain { .. }) => {
                rules.match_domain(metadata.rule_host())
            }
            Self::Compiled(rules @ MrsRuleset::IpCidr { .. }) => {
                if let Some(resolve) = helper.resolve_ip.as_deref_mut() {
                    resolve(metadata);
                }
                metadata.dst_ip.is_some_and(|ip| rules.match_ip(ip))
            }
            Self::Classical(rules) => rules.matches(metadata, helper),
            Self::Empty => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mrs::{convert_to_mrs, parse_rule_lines};

    #[test]
    fn streaming_parse_and_parse_owned_match_from_payload() {
        let domain_yaml = concat!(
            "# comment\n",
            "payload:\n",
            "  - 'example.com'\n",
            "  - '+.google.com'\n",
            "  - '.sub.example.org'\n",
            "  - 'bad/domain'\n",
        )
        .as_bytes();
        let expected_lines = parse_rule_lines(domain_yaml, RuleFormat::Yaml).unwrap();
        let expected = ProviderRules::from_payload(&expected_lines, RuleBehavior::Domain).unwrap();
        let streamed =
            ProviderRules::parse(domain_yaml, RuleBehavior::Domain, RuleFormat::Yaml).unwrap();
        let owned = ProviderRules::parse_owned(
            domain_yaml.to_vec(),
            RuleBehavior::Domain,
            RuleFormat::Yaml,
        )
        .unwrap();

        let mut mrs_bytes = Vec::new();
        convert_to_mrs(
            domain_yaml,
            RuleBehavior::Domain,
            RuleFormat::Yaml,
            &mut mrs_bytes,
        )
        .unwrap();
        let mrs_owned =
            ProviderRules::parse_owned(mrs_bytes, RuleBehavior::Domain, RuleFormat::Mrs).unwrap();

        assert_eq!(streamed.count(), expected.count());
        assert_eq!(owned.count(), expected.count());
        assert_eq!(mrs_owned.count(), expected.count());
        for host in [
            "example.com",
            "mail.google.com",
            "a.sub.example.org",
            "sub.example.org",
            "other.net",
        ] {
            let mut m1 = Metadata {
                host: host.into(),
                ..Default::default()
            };
            let mut m2 = m1.clone();
            let mut m3 = m1.clone();
            let mut m4 = m1.clone();
            let mut h = RuleMatchHelper::default();
            let e = expected.matches(&mut m1, &mut h);
            assert_eq!(streamed.matches(&mut m2, &mut h), e, "host={host}");
            assert_eq!(owned.matches(&mut m3, &mut h), e, "host={host}");
            assert_eq!(mrs_owned.matches(&mut m4, &mut h), e, "host={host}");
        }

        let ip_text = b"# header\n// alt comment\n10.0.0.0/8\n192.168.1.0/24\n2001:db8::/32\n";
        let ip_owned =
            ProviderRules::parse_owned(ip_text.to_vec(), RuleBehavior::IpCidr, RuleFormat::Text)
                .unwrap();
        assert_eq!(ip_owned.count(), 3);
        let mut ip_meta = Metadata {
            dst_ip: Some("10.1.2.3".parse().unwrap()),
            ..Default::default()
        };
        assert!(ip_owned.matches(&mut ip_meta, &mut RuleMatchHelper::default()));

        let classical_yaml = concat!(
            "rules:\n",
            "  - DOMAIN-SUFFIX,example.com\n",
            "  - RULE-SET,nested\n",
            "  - MATCH\n",
            "payload: ['DOMAIN,shadow.example.net']\n",
            "  - DOMAIN-SUFFIX,ignored-after-shadow.com\n",
        )
        .as_bytes();
        let classical_lines = parse_rule_lines(classical_yaml, RuleFormat::Yaml).unwrap();
        let classical_expected =
            ProviderRules::from_payload(&classical_lines, RuleBehavior::Classical).unwrap();
        let classical_owned = ProviderRules::parse_owned(
            classical_yaml.to_vec(),
            RuleBehavior::Classical,
            RuleFormat::Yaml,
        )
        .unwrap();
        assert_eq!(classical_owned.count(), classical_expected.count());
        assert_eq!(classical_owned.count(), 3);

        // Empty ruleset yields ProviderRules::Empty; missing YAML payload yields NoPayload.
        assert!(matches!(
            ProviderRules::parse_owned(
                b"payload:\n  # empty\n".to_vec(),
                RuleBehavior::Domain,
                RuleFormat::Yaml,
            ),
            Ok(ProviderRules::Empty)
        ));
        assert!(matches!(
            ProviderRules::parse_owned(
                b"no-header".to_vec(),
                RuleBehavior::Domain,
                RuleFormat::Yaml,
            ),
            Err(MrsError::NoPayload)
        ));
    }

    #[test]
    fn indexed_classical_provider_preserves_dns_and_geo_side_effects() {
        let lines: Vec<String> = vec![
            "DOMAIN-SUFFIX,early.test".into(),
            "DOMAIN-KEYWORD,kw-early".into(),
            "IP-CIDR,10.0.0.0/24".into(),
            "IP-CIDR,10.0.1.0/24".into(),
            "IP-CIDR,10.0.2.0/24".into(),
            "IP-CIDR,10.0.3.0/24".into(),
            "GEOIP,CN".into(),
            "IP-CIDR,10.0.4.0/24".into(),
            "DOMAIN-SUFFIX,late.test".into(),
        ];
        let provider = ProviderRules::from_payload(&lines, RuleBehavior::Classical).unwrap();
        let ProviderRules::Classical(ref classical) = provider else {
            panic!("expected classical");
        };
        assert!(classical.compiled.is_some());

        // 1. Early domain hit must NOT trigger DNS resolution.
        let mut m1 = Metadata {
            host: "sub.early.test".into(),
            ..Default::default()
        };
        let mut resolve_calls = 0usize;
        let mut resolve = |m: &mut Metadata| {
            resolve_calls += 1;
            m.dst_ip = Some("10.0.0.1".parse().unwrap());
        };
        let mut h = RuleMatchHelper {
            resolve_ip: Some(&mut resolve),
            ..Default::default()
        };
        assert!(provider.matches(&mut m1, &mut h));
        assert_eq!(resolve_calls, 0);

        // 2. Late domain rule after resolve-triggering IP-CIDR still triggers DNS and GEOIP.
        let mut m2 = Metadata {
            host: "sub.late.test".into(),
            ..Default::default()
        };
        let mut resolved = false;
        let geo_checked = std::cell::Cell::new(false);
        let mut resolve2 = |m: &mut Metadata| {
            resolved = true;
            m.dst_ip = Some("198.51.100.9".parse().unwrap());
        };
        let check_geo = |_country: &str, _m: &mut Metadata, _src: bool| {
            geo_checked.set(true);
            false
        };
        let mut h2 = RuleMatchHelper {
            resolve_ip: Some(&mut resolve2),
            match_geoip: Some(&check_geo),
            ..Default::default()
        };
        assert!(provider.matches(&mut m2, &mut h2));
        assert!(resolved);
        assert!(geo_checked.get());

        // 3. IP-CIDR hit before GEOIP does NOT invoke GEOIP.
        let mut m3 = Metadata {
            host: "cidr.hit.test".into(),
            ..Default::default()
        };
        geo_checked.set(false);
        let mut resolve3 = |m: &mut Metadata| {
            m.dst_ip = Some("10.0.2.42".parse().unwrap());
        };
        let mut h3 = RuleMatchHelper {
            resolve_ip: Some(&mut resolve3),
            match_geoip: Some(&check_geo),
            ..Default::default()
        };
        assert!(provider.matches(&mut m3, &mut h3));
        assert!(!geo_checked.get());
    }
}
