//! Logic rules (`AND`, `OR`, `NOT`) and `SUB-RULE` dispatcher.
//!
//! Ported from `reference/mihomo/rules/logic/logic.go`.

use std::collections::HashMap;
use std::sync::Arc;

use mahoro_common::constant::RuleType;
use mahoro_common::metadata::Metadata;

use crate::rule::parser::{parse_rule_payload, parse_rule_with_subrules};
use crate::rule::{Rule, RuleError, RuleMatchHelper, RuleRef};

/// Map of named sub-rule chains (`sub-rules:` YAML block).
pub type SubRulesMap = Arc<HashMap<String, Vec<RuleRef>>>;

/// Composite logic rule (`AND` / `OR` / `NOT` / `SUB-RULE`).
#[derive(Debug)]
pub struct LogicRule {
    rule_type: RuleType,
    adapter: String,
    formatted_payload: String,
    rules: Vec<RuleRef>,
    sub_rules: Option<SubRulesMap>,
}

impl LogicRule {
    /// Constructs a `NOT,((...)),<adapter>` rule (must contain exactly 1 child rule).
    pub fn new_not(payload: &str, adapter: &str) -> Result<Self, RuleError> {
        let rules = parse_logic_children(payload)?;
        if rules.len() != 1 {
            return Err(RuleError::InvalidPayload(
                "not rule must contain one rule".to_owned(),
            ));
        }
        let formatted_payload = format!("(!({},{}))", rules[0].rule_type(), rules[0].payload());
        Ok(Self {
            rule_type: RuleType::Not,
            adapter: adapter.to_owned(),
            formatted_payload,
            rules,
            sub_rules: None,
        })
    }

    /// Constructs an `OR,((...),(...)),<adapter>` rule.
    pub fn new_or(payload: &str, adapter: &str) -> Result<Self, RuleError> {
        let rules = parse_logic_children(payload)?;
        let formatted_payload = format_joined(&rules, " || ");
        Ok(Self {
            rule_type: RuleType::Or,
            adapter: adapter.to_owned(),
            formatted_payload,
            rules,
            sub_rules: None,
        })
    }

    /// Constructs an `AND,((...),(...)),<adapter>` rule.
    pub fn new_and(payload: &str, adapter: &str) -> Result<Self, RuleError> {
        let rules = parse_logic_children(payload)?;
        let formatted_payload = format_joined(&rules, " && ");
        Ok(Self {
            rule_type: RuleType::And,
            adapter: adapter.to_owned(),
            formatted_payload,
            rules,
            sub_rules: None,
        })
    }

    /// Constructs a `SUB-RULE,(...),<sub-rule-name>` dispatcher.
    pub fn new_sub_rule(
        payload: &str,
        target: &str,
        sub_rules: Option<SubRulesMap>,
    ) -> Result<Self, RuleError> {
        let wrapped = format!("({payload})");
        let rules = parse_logic_children(&wrapped)?;
        if rules.len() != 1 {
            return Err(RuleError::InvalidPayload(
                "Sub-Rule rule must contain one rule".to_owned(),
            ));
        }
        Ok(Self {
            rule_type: RuleType::SubRules,
            adapter: target.to_owned(),
            formatted_payload: payload.to_owned(),
            rules,
            sub_rules,
        })
    }
}

impl Rule for LogicRule {
    fn rule_type(&self) -> RuleType {
        self.rule_type
    }

    fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> (bool, String) {
        match self.rule_type {
            RuleType::SubRules => {
                if self.rules[0].matches(metadata, helper).0
                    && let Some(map) = self.sub_rules.as_ref().or(helper.sub_rules)
                {
                    return match_sub_rules(metadata, &self.adapter, map, helper);
                }
                (false, String::new())
            }
            RuleType::Not => {
                if !self.rules[0].matches(metadata, helper).0 {
                    (true, self.adapter.clone())
                } else {
                    (false, String::new())
                }
            }
            RuleType::Or => {
                for r in &self.rules {
                    if r.matches(metadata, helper).0 {
                        return (true, self.adapter.clone());
                    }
                }
                (false, String::new())
            }
            RuleType::And => {
                for r in &self.rules {
                    if !r.matches(metadata, helper).0 {
                        return (false, self.adapter.clone());
                    }
                }
                (true, self.adapter.clone())
            }
            _ => (false, String::new()),
        }
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.formatted_payload
    }

    fn provider_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        for r in &self.rules {
            names.extend(r.provider_names());
        }
        names
    }

    fn children(&self) -> &[RuleRef] {
        &self.rules
    }
}

fn match_sub_rules(
    metadata: &mut Metadata,
    name: &str,
    sub_rules: &SubRulesMap,
    helper: &mut RuleMatchHelper<'_>,
) -> (bool, String) {
    let Some(chain) = sub_rules.get(name) else {
        return (false, String::new());
    };
    for rule in chain {
        let (matched, adapter) = rule.matches(metadata, helper);
        if matched {
            if adapter == "PASS-RULE"
                || helper
                    .check_pass_rule
                    .is_some_and(|check| check(&adapter, metadata))
            {
                continue;
            }
            return (true, adapter);
        }
    }
    (false, String::new())
}

fn format_joined(rules: &[RuleRef], sep: &str) -> String {
    let parts: Vec<String> = rules
        .iter()
        .map(|r| format!("({},{})", r.rule_type(), r.payload()))
        .collect();
    format!("({})", parts.join(sep))
}

fn parse_logic_children(payload: &str) -> Result<Vec<RuleRef>, RuleError> {
    if !payload.starts_with('(') || !payload.ends_with(')') {
        return Err(RuleError::InvalidPayload("payload format error".to_owned()));
    }
    let all_ranges = find_paren_ranges(payload)?;
    let top_children = extract_top_level_ranges(payload.len(), &all_ranges);
    let mut rules = Vec::with_capacity(top_children.len());
    for (start, end) in top_children {
        let sub_payload = &payload[start + 1..end];
        let (tp, inner_payload, target, params) = parse_rule_payload(sub_payload, false);
        match tp.as_str() {
            "MATCH" | "SUB-RULE" => {
                return Err(RuleError::InvalidPayload(format!(
                    "unsupported rule type [{tp}] on logic rule"
                )));
            }
            "" => {
                return Err(RuleError::InvalidPayload(format!(
                    "[{sub_payload}] format is error"
                )));
            }
            _ => {}
        }
        let rule = parse_rule_with_subrules(&tp, &inner_payload, &target, &params, None)?;
        rules.push(rule);
    }
    Ok(rules)
}

fn find_paren_ranges(payload: &str) -> Result<Vec<(usize, usize)>, RuleError> {
    let mut stack = Vec::new();
    let mut ranges = Vec::new();
    for (idx, ch) in payload.char_indices() {
        if ch == '(' {
            stack.push(idx);
        } else if ch == ')' {
            let Some(start) = stack.pop() else {
                return Err(RuleError::InvalidPayload("missing '('".to_owned()));
            };
            ranges.push((start, idx));
        }
    }
    if !stack.is_empty() {
        return Err(RuleError::InvalidPayload(
            "format error is missing )".to_owned(),
        ));
    }
    ranges.sort_by_key(|&(start, _)| start);
    Ok(ranges)
}

fn extract_top_level_ranges(total_len: usize, ranges: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut top = Vec::new();
    for &(start, end) in ranges {
        if start == 0 && end == total_len - 1 {
            continue;
        }
        let contained = top
            .iter()
            .any(|&(prev_start, prev_end)| prev_start < start && prev_end > end);
        if !contained {
            top.push((start, end));
        }
    }
    top
}
