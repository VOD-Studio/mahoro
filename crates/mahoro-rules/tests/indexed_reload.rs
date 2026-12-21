use std::collections::HashMap;
use std::sync::Arc;

use mahoro_common::metadata::Metadata;
use mahoro_rules::mrs::RuleBehavior;
use mahoro_rules::provider::ProviderRules;
use mahoro_rules::rule::logic::SubRulesMap;
use mahoro_rules::rule::parser::{RuleFields, parse_rule_line};
use mahoro_rules::rule::{CompiledRuleTable, Rule, RuleMatchHelper, RuleWrapper};

fn compile(
    lines: &[&str],
    chains: Option<&SubRulesMap>,
    previous: Option<&CompiledRuleTable>,
) -> CompiledRuleTable {
    let rules = lines
        .iter()
        .enumerate()
        .map(|(i, line)| {
            let old = previous.map(|t| t.rules()[i].unwrap_inner());
            let inner = RuleFields::parse(line, true)
                .compile_reusing(chains, old)
                .unwrap();
            Arc::new(RuleWrapper::new(inner))
        })
        .collect();
    CompiledRuleTable::compile(rules, previous)
}

// Merge the first indexed hit with the earlier dynamic rules. Compare against
// independent wrappers evaluated in input order, including their counters.
fn compare(
    table: &CompiledRuleTable,
    linear: &CompiledRuleTable,
    mut meta: Metadata,
    helper: &mut RuleMatchHelper<'_>,
) -> Option<(usize, String)> {
    let rules = table.rules();
    let mut original = meta.clone();
    let expected = linear.rules().iter().enumerate().find_map(|(i, rule)| {
        let (hit, adapter) = rule.matches(&mut original, helper);
        hit.then_some((i, adapter))
    });
    let indexed = table.first_indexed_match(&meta, 0);
    let winner = table
        .fallback()
        .iter()
        .copied()
        .take_while(|&i| i < indexed.unwrap_or(rules.len()))
        .filter(|&i| !rules[i].is_disabled())
        .find_map(|i| {
            let (hit, adapter) = rules[i].unwrap_inner().matches(&mut meta, helper);
            hit.then_some((i, adapter))
        })
        .or_else(|| indexed.map(|i| (i, rules[i].adapter().to_owned())));
    assert_eq!(winner, expected);
    table.record_prefix_misses(winner.as_ref().map_or(rules.len(), |w| w.0), 1);
    if let Some((i, _)) = &winner {
        rules[*i].record_hit_at(1);
    }
    table.flush_pending_misses();
    assert_eq!(rules.len(), linear.rules().len());
    for (actual, expected) in rules.iter().zip(linear.rules()) {
        assert_eq!(actual.rule_type(), expected.rule_type());
        assert_eq!(actual.payload(), expected.payload());
        assert_eq!(actual.adapter(), expected.adapter());
        assert_eq!(actual.hit_count(), expected.hit_count());
        assert_eq!(actual.miss_count(), expected.miss_count());
        assert_eq!(actual.is_disabled(), expected.is_disabled());
    }
    winner
}

#[test]
fn shared_prefix_shortcut_checks_all_bits_and_keeps_terminal_nodes() {
    let mut lines = vec![
        "IP-CIDR,192.0.2.99/32,V4,no-resolve",
        "IP-CIDR6,2001:db8::1234/128,V6,no-resolve",
        "SRC-IP-CIDR,2001:db8:1::/48,NARROW",
        "SRC-IP-CIDR,2001:db8::/32,BROAD",
    ];
    lines.extend(["DOMAIN,unrelated.test,OTHER"; 16]);
    let table = compile(&lines, None, None);
    for (address, expected) in [
        ("192.0.2.99", Some(0)),
        ("192.0.2.98", None),
        ("193.0.2.99", None),
        ("2001:db8::1234", Some(1)),
        ("2001:db8::1235", None),
        ("2001:db9::1234", None),
    ] {
        assert_eq!(
            table.first_dst_ip_match(address.parse().unwrap(), 0),
            expected
        );
    }
    let source = |ip: &str| Metadata {
        src_ip: Some(ip.parse().unwrap()),
        ..Default::default()
    };
    let narrow = source("2001:db8:1::1");
    assert_eq!(table.first_indexed_match(&narrow, 0), Some(2));
    assert_eq!(
        table.first_indexed_match(&source("2001:db8:2::1"), 0),
        Some(3)
    );
    table.set_rules_disabled(&HashMap::from([(2, true)]));
    assert_eq!(table.first_indexed_match(&narrow, 0), Some(3));
    table.set_rules_disabled(&HashMap::from([(2, false)]));
    assert_eq!(table.first_indexed_match(&narrow, 0), Some(2));
}

#[test]
fn cidr_text_preserves_spelling_and_utf8_targets_across_reload() {
    // Keep the configured host bits and IPv6 spelling in the controller
    // payload even when two patterns cover the same binary network.
    let payload = "2001:0DB8::A/64";
    for target in [
        "出口",
        "出口-123456789012345678",
        "出口-12345678901234567890",
    ] {
        let line = format!("IP-CIDR6,{payload},{target},no-resolve");
        let old = parse_rule_line(&line, None).unwrap();
        let mut meta = Metadata {
            dst_ip: Some("2001:db8::b".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!((old.payload(), old.adapter()), (payload, target));
        assert_eq!(
            old.matches(&mut meta, &mut RuleMatchHelper::default()),
            (true, target.to_owned())
        );
        let updated = format!("IP-CIDR6,{payload},{target}");
        let current = RuleFields::parse(&updated, true)
            .compile_reusing(None, Some(&old))
            .unwrap();
        let mut unresolved = Metadata::default();
        let mut resolve = |m: &mut Metadata| m.dst_ip = meta.dst_ip;
        let mut helper = RuleMatchHelper {
            resolve_ip: Some(&mut resolve),
            ..Default::default()
        };
        assert!(!old.matches(&mut unresolved, &mut helper).0);
        assert_eq!(
            current.matches(&mut unresolved, &mut helper),
            (true, target.to_owned())
        );
    }
}

#[test]
fn duplicates_prefixes_and_terminal_match_keep_their_positions_when_toggled() {
    let lines = [
        "DOMAIN,WWW.EXAMPLE.TEST,PASS",
        "DOMAIN-SUFFIX,example.test,SUFFIX",
        "DOMAIN,www.example.test,EXACT",
        "DOMAIN-SUFFIX,example.test,LATER",
        "IP-CIDR,10.0.0.0/8,WIDE,no-resolve",
        "IP-CIDR,10.1.0.0/16,NARROW,no-resolve",
        "IP-CIDR,10.0.0.0/8,REPEATED,no-resolve",
        "IP-CIDR6,2001:db8::/32,V6,no-resolve",
        "IP-CIDR6,2001:db8:1::/48,V6-SPECIFIC,no-resolve",
        "IP-CIDR6,2001:db8::/32,V6-AGAIN,no-resolve",
        "MATCH,TERMINAL",
        "DOMAIN,after.test,AFTER",
        "DOMAIN-SUFFIX,after.test,AFTER-SUFFIX",
        "SRC-IP-CIDR,10.0.0.0/8,SOURCE",
        "SRC-IP-CIDR,10.0.0.0/8,SOURCE-AGAIN",
        "IP-CIDR,0.0.0.0/0,V4-ROOT,no-resolve",
        "IP-CIDR6,::/0,V6-ROOT,no-resolve",
        "DOMAIN,www.example.test,LAST",
    ];
    let table = compile(&lines, None, None);
    let linear = compile(&lines, None, None);
    let host = |host: &str| Metadata {
        host: host.into(),
        ..Default::default()
    };
    let ip = |addr: &str| Metadata {
        dst_ip: Some(addr.parse().unwrap()),
        ..Default::default()
    };
    let source = Metadata {
        src_ip: Some("10.1.0.1".parse().unwrap()),
        ..Default::default()
    };
    let domain = host("www.example.test");
    let mut helper = RuleMatchHelper {
        resolve_ip: Some(&mut |_| panic!("no-resolve performed DNS")),
        ..Default::default()
    };
    // PASS resumes at the next original index, not the next unique key.
    assert_eq!(
        compare(&table, &linear, domain.clone(), &mut helper),
        Some((0, "PASS".to_owned()))
    );
    assert_eq!(table.first_indexed_match(&domain, 1), Some(1));
    assert_eq!(table.first_indexed_match(&domain, 2), Some(2));
    assert_eq!(table.first_indexed_match(&domain, 4), Some(17));
    for (disabled, indexes) in [
        (true, &[0, 4, 7, 10, 13][..]),
        (true, &[1, 5, 8]),
        (true, &[2, 6, 9]),
        (false, &[0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 13]),
    ] {
        let updates = indexes.iter().map(|&i| (i, disabled)).collect();
        for t in [&table, &linear] {
            t.set_rules_disabled(&updates);
        }
        for meta in [
            domain.clone(),
            host("after.test"),
            host("absent.test"),
            source.clone(),
            ip("10.1.255.255"),
            ip("2001:db8:1::1"),
        ] {
            compare(&table, &linear, meta, &mut helper);
        }
    }
}

#[test]
fn reload_uses_current_sub_rules_and_provider_even_with_unchanged_indexed_patterns() {
    let mut lines = vec![
        "SUB-RULE,(DOMAIN,chain.test),chain",
        "AND,((RULE-SET,feed),(NOT,((DOMAIN,skip.test)))),PROVIDER",
        "DOMAIN,static.test,STATIC",
    ];
    lines.extend(["DOMAIN-SUFFIX,example.test,LATER"; 16]);
    lines.push("MATCH,FINAL");
    let chains = |target: &str| {
        Arc::new(HashMap::from([(
            "chain".into(),
            vec![
                parse_rule_line("MATCH,PASS-RULE", None).unwrap(),
                parse_rule_line(&format!("MATCH,{target}"), None).unwrap(),
            ],
        )]))
    };
    let old = compile(&lines, Some(&chains("OLD")), None);
    old.set_rules_disabled(&HashMap::from([(2, true)]));
    lines[2] = "DOMAIN,static.test,NEW-STATIC";
    let current = compile(&lines, Some(&chains("NEW")), Some(&old));
    let linear = compile(&lines, Some(&chains("NEW")), None);
    for (pattern, target) in [("obsolete.test", "FINAL"), ("+.test", "PROVIDER")] {
        let provider =
            ProviderRules::from_payload(&[pattern.to_owned()], RuleBehavior::Domain).unwrap();
        let mut helper = RuleMatchHelper {
            match_rule_set: Some(&|name, m, h| name == "feed" && provider.matches(m, h)),
            ..Default::default()
        };
        for (host, expected) in [
            ("chain.test", "NEW"),
            ("live.test", target),
            ("skip.test", "FINAL"),
            (
                "static.test",
                if target == "FINAL" {
                    "NEW-STATIC"
                } else {
                    target
                },
            ),
        ] {
            let meta = Metadata {
                host: host.into(),
                ..Default::default()
            };
            let (_, adapter) = compare(&current, &linear, meta, &mut helper).unwrap();
            assert_eq!(adapter, expected);
        }
    }
}
