//! Clash/mihomo rule string parser (`ParseRulePayload` & `ParseRule`).
//!
//! Ported from `reference/mihomo/rules/common/base.go` and `reference/mihomo/rules/parser.go`.

use std::borrow::Cow;
use std::sync::Arc;

use mahoro_common::constant::RuleType;

use crate::rule::common::{
    DomainKeywordRule, DomainRegexRule, DomainRule, DomainSuffixRule, DomainWildcardRule, DscpRule,
    GeoIpRule, GeoSiteRule, InNameRule, InTypeRule, InUserRule, IpAsnRule, IpCidrRule,
    IpSuffixRule, MatchRule, NetworkTypeRule, PortRule, ProcessRule, RematchNameRule,
    RuleSetRefRule, UidRule, parse_flags, parse_params,
};
use crate::rule::logic::{LogicRule, SubRulesMap};
use crate::rule::{RuleError, RuleIndexKind, RuleRef};

/// Split a rule before validating its target. Most rules borrow every field.
pub struct RuleFields<'a> {
    kind: Cow<'a, str>,
    payload: Cow<'a, str>,
    target: &'a str,
    params: Option<&'a str>,
}

fn field(input: &str) -> (&str, Option<&str>) {
    let (value, tail) = match input.split_once(',') {
        Some((value, tail)) => (value, Some(tail)),
        None => (input, None),
    };
    (value.trim_matches(' '), tail)
}

// Logic and regex payloads can span several comma-separated fields. Mihomo
// strips spaces from each field, but never tabs or spaces inside a field.
fn joined_payload(input: &str) -> Cow<'_, str> {
    let input = input.trim_matches(' ');
    if !input
        .as_bytes()
        .windows(2)
        .any(|p| matches!(p, b" ," | b", "))
    {
        return Cow::Borrowed(input);
    }
    let mut result = String::with_capacity(input.len());
    for (i, part) in input.split(',').enumerate() {
        if i != 0 {
            result.push(',');
        }
        result.push_str(part.trim_matches(' '));
    }
    Cow::Owned(result)
}

impl<'a> RuleFields<'a> {
    #[must_use]
    pub fn parse(raw: &'a str, need_target: bool) -> Self {
        let (kind, rest) = field(raw);
        let kind = if kind.bytes().any(|b| b.is_ascii_lowercase()) {
            Cow::Owned(kind.to_ascii_uppercase())
        } else {
            Cow::Borrowed(kind)
        };
        let rest = rest.unwrap_or_default();
        let (payload, target, params) = match kind.as_ref() {
            "MATCH" => (Cow::Borrowed(""), field(rest).0, None),
            "NOT" | "OR" | "AND" | "SUB-RULE" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX"
            | "PROCESS-PATH-REGEX" => {
                let (payload, target) = if need_target {
                    rest.rsplit_once(',').unwrap_or(("", rest))
                } else {
                    (rest, "")
                };
                (joined_payload(payload), target.trim_matches(' '), None)
            }
            _ => {
                let (payload, tail) = field(rest);
                let (target, params) = if need_target {
                    tail.map_or(("", None), field)
                } else {
                    ("", tail)
                };
                (Cow::Borrowed(payload), target, params)
            }
        };
        Self {
            kind,
            payload,
            target,
            params,
        }
    }

    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    #[must_use]
    pub fn target(&self) -> &'a str {
        self.target
    }

    pub fn compile(&self, sub_rules: Option<&SubRulesMap>) -> Result<RuleRef, RuleError> {
        self.compile_reusing(sub_rules, None)
    }

    /// Reuse only immutable patterns. Logic rules can refer to a different
    /// sub-rule map even if their spelling is identical.
    pub fn compile_reusing(
        &self,
        sub_rules: Option<&SubRulesMap>,
        previous: Option<&RuleRef>,
    ) -> Result<RuleRef, RuleError> {
        let flags = self.params.map_or((false, false), |params| {
            parse_flags(params.split(',').map(|p| p.trim_matches(' ')))
        });
        if let Some(old) = previous
            && old.adapter() == self.target
            && old.payload() == self.payload
        {
            let same = match (self.kind(), old.index_kind()) {
                ("DOMAIN", Some(RuleIndexKind::Domain(_)))
                | ("DOMAIN-SUFFIX", Some(RuleIndexKind::DomainSuffix(_))) => true,
                (
                    "IP-CIDR" | "IP-CIDR6",
                    Some(RuleIndexKind::IpCidrNoResolve { is_source_ip, .. }),
                ) => flags == (is_source_ip, true),
                (
                    "SRC-IP-CIDR",
                    Some(RuleIndexKind::IpCidrNoResolve {
                        is_source_ip: true, ..
                    }),
                ) => true,
                _ => false,
            };
            if same {
                return Ok(old.clone());
            }
        }
        compile(&self.kind, &self.payload, self.target, flags, sub_rules)
    }
}

/// Splits a raw rule string (`TP,PAYLOAD,TARGET[,PARAMS...]`) matching `common.ParseRulePayload`.
#[must_use]
pub fn parse_rule_payload(
    rule_raw: &str,
    need_target: bool,
) -> (String, String, String, Vec<String>) {
    let fields = RuleFields::parse(rule_raw, need_target);
    let params = fields.params.map_or_else(Vec::new, |params| {
        params
            .split(',')
            .map(|p| p.trim_matches(' ').to_owned())
            .collect()
    });
    (
        fields.kind.into_owned(),
        fields.payload.into_owned(),
        fields.target.to_owned(),
        params,
    )
}

/// Parses a single rule line from YAML `rules:` (with target) into a [`RuleRef`].
pub fn parse_rule_line(
    rule_raw: &str,
    sub_rules: Option<SubRulesMap>,
) -> Result<RuleRef, RuleError> {
    let fields = RuleFields::parse(rule_raw, true);
    if fields.target.is_empty() {
        return Err(RuleError::InvalidPayload(format!(
            "missing target in rule: {rule_raw}"
        )));
    }
    fields.compile(sub_rules.as_ref())
}

/// Parses rule components into a concrete [`RuleRef`], mirroring `rules.ParseRule`.
pub fn parse_rule_with_subrules(
    tp: &str,
    payload: &str,
    target: &str,
    params: &[String],
    sub_rules: Option<SubRulesMap>,
) -> Result<RuleRef, RuleError> {
    compile(
        tp,
        payload,
        target,
        parse_params(params),
        sub_rules.as_ref(),
    )
}

fn compile(
    tp: &str,
    payload: &str,
    target: &str,
    (is_src, no_resolve): (bool, bool),
    sub_rules: Option<&SubRulesMap>,
) -> Result<RuleRef, RuleError> {
    if tp != "MATCH" && payload.is_empty() {
        return Err(RuleError::MissingPayload(tp.to_owned()));
    }

    let rule: RuleRef = match tp {
        "DOMAIN" => Arc::new(DomainRule::new(payload, target)),
        "DOMAIN-SUFFIX" => Arc::new(DomainSuffixRule::new(payload, target)),
        "DOMAIN-KEYWORD" => Arc::new(DomainKeywordRule::new(payload, target)),
        "DOMAIN-REGEX" => Arc::new(DomainRegexRule::new(payload, target)?),
        "DOMAIN-WILDCARD" => Arc::new(DomainWildcardRule::new(payload, target)),
        "GEOSITE" => Arc::new(GeoSiteRule::new(payload, target)?),
        "GEOIP" => Arc::new(GeoIpRule::new(payload, target, is_src, no_resolve)),
        "SRC-GEOIP" => Arc::new(GeoIpRule::new(payload, target, true, true)),
        "IP-ASN" => Arc::new(IpAsnRule::new(payload, target, is_src, no_resolve)?),
        "SRC-IP-ASN" => Arc::new(IpAsnRule::new(payload, target, true, true)?),
        "IP-CIDR" | "IP-CIDR6" => Arc::new(IpCidrRule::new(payload, target, is_src, no_resolve)?),
        "SRC-IP-CIDR" => Arc::new(IpCidrRule::new(payload, target, true, true)?),
        "IP-SUFFIX" => Arc::new(IpSuffixRule::new(payload, target, is_src, no_resolve)?),
        "SRC-IP-SUFFIX" => Arc::new(IpSuffixRule::new(payload, target, true, true)?),
        "SRC-PORT" => Arc::new(PortRule::new(payload, target, RuleType::SrcPort)?),
        "DST-PORT" => Arc::new(PortRule::new(payload, target, RuleType::DstPort)?),
        "IN-PORT" => Arc::new(PortRule::new(payload, target, RuleType::InPort)?),
        "DSCP" => Arc::new(DscpRule::new(payload, target)?),
        "PROCESS-NAME" => Arc::new(ProcessRule::new(payload, target, RuleType::ProcessName)?),
        "PROCESS-PATH" => Arc::new(ProcessRule::new(payload, target, RuleType::ProcessPath)?),
        "PROCESS-NAME-REGEX" => Arc::new(ProcessRule::new(
            payload,
            target,
            RuleType::ProcessNameRegex,
        )?),
        "PROCESS-PATH-REGEX" => Arc::new(ProcessRule::new(
            payload,
            target,
            RuleType::ProcessPathRegex,
        )?),
        "PROCESS-NAME-WILDCARD" => Arc::new(ProcessRule::new(
            payload,
            target,
            RuleType::ProcessNameWildcard,
        )?),
        "PROCESS-PATH-WILDCARD" => Arc::new(ProcessRule::new(
            payload,
            target,
            RuleType::ProcessPathWildcard,
        )?),
        "NETWORK" => Arc::new(NetworkTypeRule::new(payload, target)?),
        "UID" => Arc::new(UidRule::new(payload, target)?),
        "IN-TYPE" => Arc::new(InTypeRule::new(payload, target)?),
        "IN-USER" => Arc::new(InUserRule::new(payload, target)?),
        "IN-NAME" => Arc::new(InNameRule::new(payload, target)?),
        "REMATCH-NAME" => Arc::new(RematchNameRule::new(payload, target)?),
        "SUB-RULE" => Arc::new(LogicRule::new_sub_rule(
            payload,
            target,
            sub_rules.cloned(),
        )?),
        "AND" => Arc::new(LogicRule::new_and(payload, target)?),
        "OR" => Arc::new(LogicRule::new_or(payload, target)?),
        "NOT" => Arc::new(LogicRule::new_not(payload, target)?),
        "RULE-SET" => Arc::new(RuleSetRefRule::new(payload, target, is_src, no_resolve)),
        "MATCH" => Arc::new(MatchRule::new(target)),
        other => return Err(RuleError::UnsupportedType(other.to_owned())),
    };

    Ok(rule)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use mahoro_common::metadata::{InboundType, Metadata, Network};

    use super::{parse_rule_line, parse_rule_payload};
    use crate::rule::{Rule, RuleMatchHelper, RuleWrapper};

    #[test]
    fn field_boundaries_preserve_commas_spaces_and_empty_parameters() {
        assert_eq!(
            parse_rule_payload(" ip-cidr , 10.0.0.0/8 , src , ,\tno-resolve ,", false),
            (
                "IP-CIDR".into(),
                "10.0.0.0/8".into(),
                String::new(),
                vec!["src".into(), "".into(), "\tno-resolve".into(), "".into()],
            )
        );
        let rule = parse_rule_line(" domain-regex , ^foo bar{1 , 3}$ , P ", None).unwrap();
        assert_eq!((rule.payload(), rule.adapter()), ("^foo bar{1,3}$", "P"));
        let rule = parse_rule_line("AND,((PROCESS-PATH-REGEX,^a, ,b$)),P", None).unwrap();
        assert_eq!(rule.children()[0].payload(), "^a,,b$");
        let rule = parse_rule_line("MATCH, P ,ignored", None).unwrap();
        assert_eq!(rule.adapter(), "P");
    }

    #[test]
    fn normalized_payloads_keep_utf8_adapter_boundaries() {
        let rule = parse_rule_line("DOMAIN-SUFFIX,İ.TEST,出口A", None).unwrap();
        assert_eq!((rule.payload(), rule.adapter()), ("i.test", "出口A"));
        let domain = "LongLabel.".repeat(6);
        let rule = parse_rule_line(&format!("DOMAIN,{domain}TEST,出口A"), None).unwrap();
        assert_eq!(rule.payload(), domain.to_ascii_lowercase() + "test");
        assert_eq!(rule.adapter(), "出口A");
        let rule = parse_rule_line("REMATCH-NAME,甲 /　乙　/ 丙,出口B", None).unwrap();
        let mut metadata = Metadata {
            rematch_name: "乙".into(),
            ..Metadata::default()
        };
        assert_eq!(rule.payload(), "甲 /　乙　/ 丙");
        assert_eq!(
            rule.matches(&mut metadata, &mut RuleMatchHelper::default()),
            (true, "出口B".into())
        );
    }

    #[test]
    fn partial_ip_patterns_compare_the_correct_end_of_the_same_family() {
        for (line, address, matched) in [
            ("IP-CIDR,192.0.2.129/25,P", "192.0.2.128", true),
            ("IP-CIDR,192.0.2.129/25,P", "192.0.2.127", false),
            ("IP-SUFFIX,0.0.1.5/9,P", "192.0.3.5", true),
            ("IP-SUFFIX,0.0.1.5/9,P", "192.0.2.5", false),
            ("IP-CIDR6,::/0,P", "192.0.2.1", false),
            ("IP-SUFFIX,::/0,P", "2001:db8::1", true),
            ("IP-SUFFIX,::1/128,P", "2001:db8::1", false),
            ("IP-CIDR6,::1/128,P", "::1", true),
        ] {
            let rule = parse_rule_line(line, None).unwrap();
            let mut metadata = Metadata {
                dst_ip: Some(address.parse().unwrap()),
                ..Metadata::default()
            };
            assert_eq!(
                rule.matches(&mut metadata, &mut RuleMatchHelper::default())
                    .0,
                matched,
                "{line} {address}"
            );
        }
    }

    #[test]
    fn logic_checks_balance_before_children_and_accepts_sibling_groups() {
        let rule = parse_rule_line("OR,(DOMAIN,a),(DOMAIN,b),P", None).unwrap();
        assert_eq!(rule.payload(), "((Domain,a) || (Domain,b))");
        let err = parse_rule_line("OR,((INVALID,a),(DOMAIN,b),P", None).unwrap_err();
        assert_eq!(err.to_string(), "format error is missing )");
    }

    #[test]
    fn inbound_lists_preserve_display_payloads_and_trim_match_values() {
        let mut metadata = Metadata {
            in_name: "Bar".into(),
            in_user: "Alice".into(),
            ..Metadata::default()
        };
        let mut helper = RuleMatchHelper::default();
        let kinds = parse_rule_line("IN-TYPE,socks / http,DIRECT", None).unwrap();
        assert_eq!(kinds.payload(), "SOCKS / HTTP");
        for kind in [InboundType::Socks4, InboundType::Socks5, InboundType::Http] {
            metadata.inbound_type = kind;
            assert!(kinds.matches(&mut metadata, &mut helper).0);
        }
        metadata.inbound_type = InboundType::Https;
        assert!(!kinds.matches(&mut metadata, &mut helper).0);
        for (kind, value) in [("NAME", "Foo / Bar"), ("USER", "Alice / Bob")] {
            let rule = parse_rule_line(&format!("IN-{kind},{value},DIRECT"), None).unwrap();
            assert_eq!(rule.payload(), value);
            assert!(rule.matches(&mut metadata, &mut helper).0);
        }
        for field in ["type", "name", "user"] {
            let err = parse_rule_line(&format!("in-{field},bad / / x,DIRECT"), None).unwrap_err();
            assert_eq!(err.to_string(), format!("in {field} couldn't be empty"));
        }
    }

    #[test]
    fn parses_and_matches_all_core_and_logic_rule_types() {
        let mut sub_map = HashMap::new();
        sub_map.insert(
            "sub1".to_owned(),
            vec![
                parse_rule_line("DST-PORT,443,PROXY", None).unwrap(),
                parse_rule_line("MATCH,DIRECT", None).unwrap(),
            ],
        );
        let sub_rules = Arc::new(sub_map);
        assert_eq!(
            parse_rule_line("UID,1000-2000,DIRECT", None).is_ok(),
            cfg!(any(target_os = "linux", target_os = "android"))
        );

        let rules = [
            parse_rule_line("DOMAIN,exact.example.com,PROXY", None).unwrap(),
            parse_rule_line("DOMAIN-SUFFIX,google.com,PROXY", None).unwrap(),
            parse_rule_line("DOMAIN-KEYWORD,tracker,REJECT", None).unwrap(),
            parse_rule_line(r"DOMAIN-REGEX,^cdn(?=\d+)\d+\.test\.io$,PROXY", None).unwrap(),
            parse_rule_line("DOMAIN-WILDCARD,*.cdn.*.net,PROXY", None).unwrap(),
            parse_rule_line("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve", None).unwrap(),
            parse_rule_line("IP-SUFFIX,0.0.0.1/8,DIRECT,no-resolve", None).unwrap(),
            parse_rule_line("DST-PORT,80/443/8000-8080,PROXY", None).unwrap(),
            parse_rule_line("DSCP,46,DIRECT", None).unwrap(),
            parse_rule_line("IN-TYPE,SOCKS5/HTTP,PROXY", None).unwrap(),
            parse_rule_line("IN-USER,alice/bob,PROXY", None).unwrap(),
            parse_rule_line("IN-NAME,mixed-in,PROXY", None).unwrap(),
            parse_rule_line("PROCESS-NAME,curl,DIRECT", None).unwrap(),
            parse_rule_line("NETWORK,UDP,DIRECT", None).unwrap(),
            parse_rule_line(
                "AND,((DOMAIN-SUFFIX,github.com),(NOT,((DST-PORT,22)))),PROXY",
                None,
            )
            .unwrap(),
            parse_rule_line("SUB-RULE,(NETWORK,TCP),sub1", Some(sub_rules)).unwrap(),
            parse_rule_line("MATCH,FINAL", None).unwrap(),
        ];

        let mut helper = RuleMatchHelper::default();

        // Lookaround regex test
        let mut m1 = Metadata {
            host: "cdn42.test.io".to_owned(),
            ..Metadata::default()
        };
        assert_eq!(
            rules[3].matches(&mut m1, &mut helper),
            (true, "PROXY".into())
        );

        // IP-SUFFIX trailing 8 bits (.1)
        let mut m2 = Metadata {
            dst_ip: Some("192.168.5.1".parse().unwrap()),
            ..Metadata::default()
        };
        assert_eq!(
            rules[6].matches(&mut m2, &mut helper),
            (true, "DIRECT".into())
        );

        // Nested AND + NOT logic rule
        let mut m3 = Metadata {
            host: "api.github.com".to_owned(),
            dst_port: 443,
            ..Metadata::default()
        };
        assert_eq!(
            rules[14].matches(&mut m3, &mut helper),
            (true, "PROXY".into())
        );
        m3.dst_port = 22;
        assert!(!rules[14].matches(&mut m3, &mut helper).0);

        // SUB-RULE dispatch
        let mut m4 = Metadata {
            network: Network::Tcp,
            dst_port: 443,
            ..Metadata::default()
        };
        assert_eq!(
            rules[15].matches(&mut m4, &mut helper),
            (true, "PROXY".into())
        );
        m4.dst_port = 80;
        assert_eq!(
            rules[15].matches(&mut m4, &mut helper),
            (true, "DIRECT".into())
        );

        // RuleWrapper disable + hit/miss counter
        let wrapped = RuleWrapper::new(rules[9].clone());
        let mut m5 = Metadata {
            inbound_type: InboundType::Socks5,
            ..Metadata::default()
        };
        assert!(wrapped.matches(&mut m5, &mut helper).0);
        assert_eq!(wrapped.hit_count(), 1);
        wrapped.set_disabled(true);
        assert!(!wrapped.matches(&mut m5, &mut helper).0);
        assert_eq!(wrapped.miss_count(), 0);
    }
}
