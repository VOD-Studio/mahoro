//! Logic rules (`AND`, `OR`, `NOT`) and `SUB-RULE` dispatcher.
//!
//! Ported from `reference/mihomo/rules/logic/logic.go`.

use std::collections::HashMap;
use std::fmt::Write;
use std::sync::Arc;

use mahoro_common::constant::RuleType;
use mahoro_common::metadata::Metadata;

use crate::rule::parser::RuleFields;
use crate::rule::{Rule, RuleError, RuleMatchHelper, RuleRef};

/// Map of named sub-rule chains (`sub-rules:` YAML block).
pub type SubRulesMap = Arc<HashMap<String, Vec<RuleRef>>>;

/// Composite logic rule (`AND` / `OR` / `NOT` / `SUB-RULE`).
#[derive(Debug)]
pub struct LogicRule {
    rule_type: RuleType,
    adapter: String,
    formatted_payload: Box<str>,
    rules: Box<[RuleRef]>,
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
            formatted_payload: formatted_payload.into(),
            rules: rules.into(),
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
            formatted_payload: formatted_payload.into(),
            rules: rules.into(),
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
            formatted_payload: formatted_payload.into(),
            rules: rules.into(),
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
            formatted_payload: payload.into(),
            rules: rules.into(),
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
    for (index, rule) in chain.iter().enumerate() {
        let (matched, adapter) = rule.matches(metadata, helper);
        if matched {
            if adapter == "PASS-RULE"
                || helper
                    .check_pass_rule
                    .is_some_and(|check| check(&adapter, metadata))
            {
                continue;
            }
            mahoro_common::notes::number("sub-rule", rule.rule_type().as_str(), (index + 1) as u64);
            return (true, adapter);
        }
    }
    (false, String::new())
}

fn format_joined(rules: &[RuleRef], sep: &str) -> String {
    let mut result = String::from("(");
    for (i, rule) in rules.iter().enumerate() {
        if i != 0 {
            result.push_str(sep);
        }
        write!(result, "({},{})", rule.rule_type(), rule.payload()).unwrap();
    }
    result.push(')');
    result
}

fn parse_logic_children(payload: &str) -> Result<Vec<RuleRef>, RuleError> {
    if !payload.starts_with('(') || !payload.ends_with(')') {
        return Err(RuleError::InvalidPayload("payload format error".to_owned()));
    }

    // Check the entire expression before reporting any child errors. Only
    // strip an enclosing pair if it spans the whole expression: (a),(b)
    // and ((a),(b)) both have two immediate children.
    let mut depth = 0usize;
    let mut counts = [0usize; 2];
    for byte in payload.bytes() {
        match byte {
            b'(' => {
                if let Some(count) = counts.get_mut(depth) {
                    *count += 1;
                }
                depth += 1;
            }
            b')' if depth == 0 => {
                return Err(RuleError::InvalidPayload("missing '('".to_owned()));
            }
            b')' => depth -= 1,
            _ => {}
        }
    }
    if depth != 0 {
        return Err(RuleError::InvalidPayload(
            "format error is missing )".to_owned(),
        ));
    }

    let (body, count) = if counts[0] == 1 {
        (&payload[1..payload.len() - 1], counts[1])
    } else {
        (payload, counts[0])
    };
    let mut rules = Vec::with_capacity(count);
    let mut start = 0;
    for (i, byte) in body.bytes().enumerate() {
        match byte {
            b'(' => {
                if depth == 0 {
                    start = i + 1;
                }
                depth += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    rules.push(parse_child(&body[start..i])?);
                }
            }
            _ => {}
        }
    }
    Ok(rules)
}

fn parse_child(payload: &str) -> Result<RuleRef, RuleError> {
    let fields = RuleFields::parse(payload, false);
    match fields.kind() {
        tp @ ("MATCH" | "SUB-RULE") => Err(RuleError::InvalidPayload(format!(
            "unsupported rule type [{tp}] on logic rule"
        ))),
        "" => Err(RuleError::InvalidPayload(format!(
            "[{payload}] format is error"
        ))),
        _ => fields.compile(None),
    }
}
