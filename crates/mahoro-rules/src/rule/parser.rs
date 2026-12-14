//! Clash/mihomo rule string parser (`ParseRulePayload` & `ParseRule`).
//!
//! Ported from `reference/mihomo/rules/common/base.go` and `reference/mihomo/rules/parser.go`.

use std::sync::Arc;

use mahoro_common::constant::RuleType;

use crate::rule::common::{
    DomainKeywordRule, DomainRegexRule, DomainRule, DomainSuffixRule, DomainWildcardRule, DscpRule,
    GeoIpRule, GeoSiteRule, InNameRule, InTypeRule, InUserRule, IpAsnRule, IpCidrRule,
    IpSuffixRule, MatchRule, NetworkTypeRule, PortRule, ProcessRule, RematchNameRule,
    RuleSetRefRule, UidRule, parse_params,
};
use crate::rule::logic::{LogicRule, SubRulesMap};
use crate::rule::{RuleError, RuleRef};

/// Splits a raw rule string (`TP,PAYLOAD,TARGET[,PARAMS...]`) matching `common.ParseRulePayload`.
#[must_use]
pub fn parse_rule_payload(
    rule_raw: &str,
    need_target: bool,
) -> (String, String, String, Vec<String>) {
    let mut items: Vec<&str> = rule_raw.split(',').map(|s| s.trim_matches(' ')).collect();
    let tp = items.first().copied().unwrap_or("").to_ascii_uppercase();
    let mut payload = String::new();
    let mut target = String::new();
    let mut params = Vec::new();

    if items.len() > 1 {
        match tp.as_str() {
            "MATCH" => {
                target = items[1].to_owned();
            }
            "NOT" | "OR" | "AND" | "SUB-RULE" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX"
            | "PROCESS-PATH-REGEX" => {
                if need_target && let Some(last) = items.pop() {
                    target = last.to_owned();
                }
                if items.len() > 1 {
                    payload = items[1..].join(",");
                }
            }
            _ => {
                payload = items[1].to_owned();
                if items.len() > 2 {
                    if need_target {
                        target = items[2].to_owned();
                        if items.len() > 3 {
                            params = items[3..].iter().map(|s| (*s).to_owned()).collect();
                        }
                    } else {
                        params = items[2..].iter().map(|s| (*s).to_owned()).collect();
                    }
                }
            }
        }
    }

    (tp, payload, target, params)
}

/// Parses a single rule line from YAML `rules:` (with target) into a [`RuleRef`].
pub fn parse_rule_line(
    rule_raw: &str,
    sub_rules: Option<SubRulesMap>,
) -> Result<RuleRef, RuleError> {
    let (tp, payload, target, params) = parse_rule_payload(rule_raw, true);
    if target.is_empty() {
        return Err(RuleError::InvalidPayload(format!(
            "missing target in rule: {rule_raw}"
        )));
    }
    parse_rule_with_subrules(&tp, &payload, &target, &params, sub_rules)
}

/// Parses rule components into a concrete [`RuleRef`], mirroring `rules.ParseRule`.
pub fn parse_rule_with_subrules(
    tp: &str,
    payload: &str,
    target: &str,
    params: &[String],
    sub_rules: Option<SubRulesMap>,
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
        "GEOIP" => {
            let (is_src, no_resolve) = parse_params(params);
            Arc::new(GeoIpRule::new(payload, target, is_src, no_resolve))
        }
        "SRC-GEOIP" => Arc::new(GeoIpRule::new(payload, target, true, true)),
        "IP-ASN" => {
            let (is_src, no_resolve) = parse_params(params);
            Arc::new(IpAsnRule::new(payload, target, is_src, no_resolve)?)
        }
        "SRC-IP-ASN" => Arc::new(IpAsnRule::new(payload, target, true, true)?),
        "IP-CIDR" | "IP-CIDR6" => {
            let (is_src, no_resolve) = parse_params(params);
            Arc::new(IpCidrRule::new(payload, target, is_src, no_resolve)?)
        }
        "SRC-IP-CIDR" => Arc::new(IpCidrRule::new(payload, target, true, true)?),
        "IP-SUFFIX" => {
            let (is_src, no_resolve) = parse_params(params);
            Arc::new(IpSuffixRule::new(payload, target, is_src, no_resolve)?)
        }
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
        "SUB-RULE" => Arc::new(LogicRule::new_sub_rule(payload, target, sub_rules)?),
        "AND" => Arc::new(LogicRule::new_and(payload, target)?),
        "OR" => Arc::new(LogicRule::new_or(payload, target)?),
        "NOT" => Arc::new(LogicRule::new_not(payload, target)?),
        "RULE-SET" => {
            let (is_src, no_resolve) = parse_params(params);
            Arc::new(RuleSetRefRule::new(payload, target, is_src, no_resolve))
        }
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

    use super::parse_rule_line;
    use crate::rule::{Rule, RuleMatchHelper, RuleWrapper};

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
