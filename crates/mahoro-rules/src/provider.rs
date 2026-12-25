//! Matchers for mihomo rule provider payloads.

use mahoro_common::metadata::Metadata;

use crate::mrs::{MrsError, MrsRuleset, RuleBehavior, RuleFormat, visit_rule_lines};
use crate::rule::parser::{parse_rule_payload, parse_rule_with_subrules};
use crate::rule::{RuleMatchHelper, RuleRef};

#[derive(Debug)]
pub enum ProviderRules {
    Compiled(MrsRuleset),
    Classical(Vec<RuleRef>),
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
            return Ok(Self::Classical(rules));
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
            return Ok(Self::Classical(rules));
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
            Self::Classical(rules) => rules.iter().any(|rule| rule.matches(metadata, helper).0),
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
}
