//! Matchers for mihomo rule provider payloads.

use mahoro_common::metadata::Metadata;

use crate::mrs::{MrsError, MrsRuleset, RuleBehavior, RuleFormat, RulePayload, parse_rule_lines};
use crate::rule::parser::{parse_rule_payload, parse_rule_with_subrules};
use crate::rule::{RuleMatchHelper, RuleRef};

#[derive(Debug)]
pub enum ProviderRules {
    Compiled(MrsRuleset),
    Classical(Vec<RuleRef>),
    Empty,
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
        let lines = if format == RuleFormat::Yaml {
            yaml_lines(bytes)?
        } else {
            parse_rule_lines(bytes, format)?
        };
        Self::from_payload(&lines, behavior)
    }

    pub fn from_payload(lines: &[String], behavior: RuleBehavior) -> Result<Self, MrsError> {
        let lines = lines
            .iter()
            .filter(|line| !line.is_empty())
            .map(String::as_str);
        if behavior == RuleBehavior::Classical {
            let rules = lines
                .filter_map(|line| {
                    let (kind, payload, target, params) = parse_rule_payload(line, false);
                    if matches!(kind.as_str(), "MATCH" | "RULE-SET" | "SUB-RULE") {
                        return None;
                    }
                    let rule =
                        parse_rule_with_subrules(&kind, &payload, &target, &params, None).ok()?;
                    // Provider rules may not refer to other providers, including through logic rules.
                    rule.provider_names().is_empty().then_some(rule)
                })
                .collect();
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

// Go reads provider YAML one line at a time, skipping invalid lines after the payload header.
fn yaml_lines(bytes: &[u8]) -> Result<Vec<String>, MrsError> {
    let text = String::from_utf8_lossy(bytes);
    let mut head = None;
    let mut document = String::new();
    let mut lines = Vec::new();
    for line in text.split_inclusive('\n') {
        if head.is_none() && !line.ends_with('\n') {
            return Err(MrsError::NoPayload);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(header) = head {
            document.clear();
            document.push_str(header);
            document.push_str(line);
            if let Ok(parsed) = serde_saphyr::from_str::<RulePayload>(&document)
                && let Some(rule) = parsed
                    .payload
                    .into_iter()
                    .next()
                    .or_else(|| parsed.rules.into_iter().next())
            {
                lines.push(rule);
            }
        } else {
            document.clear();
            document.push_str(line);
            document.push_str("  - ''");
            if let Ok(parsed) = serde_saphyr::from_str::<RulePayload>(&document)
                && (!parsed.payload.is_empty() || !parsed.rules.is_empty())
            {
                head = Some(line);
            }
        }
    }
    Ok(lines)
}
