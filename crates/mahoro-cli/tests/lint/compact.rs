use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

fn run(args: &[&str], yaml: &str, exit: i32) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_mahoro"))
        .args(args)
        .current_dir(dir.path())
        .env("CLASH_POST_UP", "touch ran-post-up")
        .env("CLASH_POST_DOWN", "touch ran-post-down")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(yaml.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(exit), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("DO_NOT_PRINT"));
    assert!(
        dir.path().read_dir().unwrap().next().is_none(),
        "lint wrote files"
    );
    output
}

fn lint(input: &str, exit: i32) -> Vec<Value> {
    let output = run(
        &["--lint", "--json", "-d", "missing", "-f", "-"],
        input,
        exit,
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["version"], 1);
    assert_eq!(report["truncated"], false);
    let diagnostics = report["diagnostics"].as_array().unwrap();
    for d in diagnostics {
        assert!(d["path"].is_string() && d["message"].is_string());
        assert!(d["line"].is_u64() && d["column"].is_u64(), "{d}");
    }
    diagnostics.clone()
}

#[test]
fn merged_keys_report_definitions_and_allow_real_aliases() {
    let found = lint(
        r#"base: &dns
  enable: true
  nameservre: [127.0.0.1]
  fallback-filter: {geoip: false, extra: true}
dns:
  <<: *dns
  mixed-port: 7890
  nameserver-policy: {example.com: '127.0.0.1'}
tls: {custom-certificates: []}
secret: DO_NOT_PRINT
"#,
        0,
    );
    let entries: Vec<_> = found
        .iter()
        .map(|d| json!([d["severity"], d["code"], d["path"], d["line"]]))
        .collect();
    assert_eq!(entries.len(), 4, "{entries:?}");
    for expected in [
        json!(["warning", "unknown-option", "dns.nameservre", 3]),
        json!(["warning", "unknown-option", "dns.fallback-filter.extra", 4]),
        json!(["warning", "misplaced-option", "dns.mixed-port", 7]),
        json!([
            "warning",
            "ineffective-dns-fallback",
            "dns.fallback-filter",
            4
        ]),
    ] {
        assert!(entries.contains(&expected), "{entries:?}");
    }
}

#[test]
fn rule_numbers_are_local_to_the_original_lists() {
    let found = lint(
        r#"rules:
  - DOMAIN-SUFFIX,Example.COM,DIRECT
  - DOMAIN,notexample.com,DIRECT
  - DOMAIN,x.example.com,REJECT
  - DOMAIN-SUFFIX,sub.example.com,REJECT
  - IP-CIDR,10.0.1.2/8,REJECT,no-resolve
  - IP-CIDR,10.1.0.0/16,DIRECT
  - SRC-IP-CIDR,10.1.0.0/24,DIRECT
  - IP-CIDR,10.1.0.0/24,DIRECT,no-resolve
  - SUB-RULE,(NETWORK,TCP),named
  - MATCH,DIRECT
  - NETWORK,UDP,REJECT
sub-rules:
  named: ['IP-CIDR6,2001:db8::/32,DIRECT', 'IP-CIDR6,2001:db8:1::/48,REJECT', 'DOMAIN,x.example.com,DIRECT', 'DOMAIN,x.example.com,DIRECT']
"#,
        0,
    );
    let summary: Vec<_> = found
        .iter()
        .map(|d| json!([d["code"], d["path"], d["rule"], d["previous_rule"]]))
        .collect();
    assert_eq!(
        summary,
        [
            json!(["domain-shadow", "rules[2]", 3, 1]),
            json!(["domain-shadow", "rules[3]", 4, 1]),
            json!(["cidr-shadow", "rules[7]", 8, 5]),
            json!(["after-match", "rules[10]", 11, 10]),
            json!(["cidr-shadow", "sub-rules[0][1]", 2, 1]),
            json!(["duplicate-rule", "sub-rules[0][3]", 4, 3]),
        ]
    );
    assert!(found[4]["column"].as_u64().unwrap() > 20);
}

#[test]
fn dynamic_members_pass_and_conditional_rules_are_not_blockers() {
    let found = lint(
        r#"rule-providers:
  live: {type: http, behavior: domain, url: 'https://example.invalid/?token=DO_NOT_PRINT'}
proxy-providers:
  source: {type: file, path: DO_NOT_PRINT}
proxy-groups:
  - {name: Provider, type: select, use: [source]}
  - {name: Maybe, type: select, proxies: [PASS, DIRECT]}
  - {name: Local, type: select, proxies: [DIRECT, REJECT]}
rules:
  - MATCH,PASS
  - MATCH,PASS-RULE
  - AND,((NETWORK,TCP),(DST-PORT,443)),REJECT
  - RULE-SET,live,DIRECT
  - MATCH,Maybe
  - MATCH,Provider
  - NETWORK,UDP,Provider
  - DOMAIN-SUFFIX,example.org,PASS
  - DOMAIN,www.example.org,Local
  - MATCH,DIRECT
"#,
        0,
    );
    assert_eq!(found.len(), 2, "{found:?}");
    for d in found {
        assert_eq!(d["code"], "provider-unavailable");
        assert_eq!(d["severity"], "info");
    }
}

#[test]
fn udp_diagnosis_requires_proof_across_the_whole_group() {
    let found = lint(
        r#"proxies:
  - {Name: Web, type: http, Server: localhost, Port: 8080, dialer_proxy: DIRECT}
  - {name: Mux, type: http, server: localhost, port: 8081, smux: {enabled: true}}
proxy-groups:
  - {name: Mixed, type: select, proxies: [Web, DIRECT]}
  - {name: Nested, type: select, proxies: [OnlyWeb]}
  - {name: OnlyWeb, type: select, proxies: [Web]}
  - {name: Disabled, type: select, proxies: [DIRECT], disable-udp: true}
rules:
  - NETWORK,UDP,Web
  - NETWORK,UDP,Nested
  - NETWORK,UDP,Mixed
  - NETWORK,UDP,Mux
  - AND,((NETWORK,UDP),(DST-PORT,53)),Disabled
  - NETWORK,TCP,Web
  - MATCH,Web
  - MATCH,DIRECT
"#,
        0,
    );
    let gaps: Vec<_> = found
        .iter()
        .map(|d| json!([d["code"], d["rule"]]))
        .collect();
    assert_eq!(
        gaps,
        [
            json!(["udp-unavailable", 1]),
            json!(["udp-unavailable", 2]),
            json!(["udp-unavailable", 5])
        ]
    );
}

#[test]
fn disabled_interception_and_valid_fallback_are_quiet() {
    assert!(
        lint(
            r#"tls: {custom-certifactes: []}
http-engine: {enable: false}
mitm: {enable: false}
capture: {enable: false}
dns: {fallback: [1.1.1.1], fallback-filter: {geoip: false, ipcidr: [192.0.2.0/24]}}
rules: ['MATCH,DIRECT']
"#,
            0
        )
        .is_empty()
    );
    let found = lint(
        "http-engine: {enable: true}\n",
        if cfg!(feature = "mitm") { 0 } else { 1 },
    );
    if cfg!(feature = "mitm") {
        assert!(found.is_empty());
    } else {
        assert_eq!(found[0]["code"], "feature-disabled");
        assert_eq!(found[0]["path"], "http-engine.enable");
    }
}

#[test]
fn alias_targets_and_circular_chains_are_diagnosed_at_their_source() {
    let found = lint(
        r#"nested: &nested ['SUB-RULE,(NETWORK,TCP),first']
sub-rules:
  first: ['SUB-RULE,(NETWORK,TCP),second']
  second: *nested
"#,
        1,
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["code"], "invalid-chain");
    assert_eq!(found[0]["path"], "sub-rules[1][0]");
    assert_eq!(found[0]["line"], 1);
}

#[test]
fn build_and_platform_findings_follow_the_active_binary() {
    let found = lint(
        "proxies: [{type: wireguard, name: wg, private-key: DO_NOT_PRINT}]\nexternal-controller-pipe: '\\\\.\\pipe\\off'\n",
        if cfg!(feature = "proto-wireguard") {
            0
        } else {
            1
        },
    );
    assert_eq!(
        found
            .iter()
            .any(|d| d["code"] == "feature-disabled" && d["path"] == "proxies[0].type"),
        !cfg!(feature = "proto-wireguard")
    );
    assert_eq!(found.iter().any(|d| d["code"] == "platform-unsupported" && d["path"] == "external-controller-pipe"), !cfg!(windows));
}

#[test]
fn nested_options_and_dns_rules_have_independent_sources() {
    let found = lint(
        r#"nameserver: [127.0.0.1]
dns:
  enhanced-mode: fake-ip
  fake-ip-filter-mode: rule
  fake-ip-filter: ['MATCH,real-ip', 'DOMAIN,x.test,fake-ip']
  fallback-lazy-query: true
proxy-providers:
  local:
    type: inline
    health-check: {enable: false, interval: 30, intrval: 10}
    header: {Authorization: [DO_NOT_PRINT]}
    payload: []
sniffer: {sniff: {TLS: {ports: [443], portz: [80]}}}
rules: ['MATCH,DIRECT']
"#,
        0,
    );
    for (code, path, line) in [
        ("misplaced-option", "nameserver", 1),
        ("after-match", "dns.fake-ip-filter[1]", 5),
        ("ineffective-dns-fallback", "dns.fallback-lazy-query", 6),
        (
            "unknown-option",
            "proxy-providers[0].health-check.intrval",
            10,
        ),
        ("unknown-option", "sniffer.sniff[0].portz", 13),
    ] {
        assert!(
            found
                .iter()
                .any(|d| d["code"] == code && d["path"] == path && d["line"] == line),
            "{found:?}"
        );
    }
    assert_eq!(found.len(), 5);
}

#[test]
fn unsupported_group_and_invalid_yaml_have_distinct_errors() {
    let group = lint(
        "proxy-groups: [{name: DO_NOT_PRINT, type: relay, proxies: [DIRECT]}]\n",
        1,
    );
    assert_eq!(group[0]["code"], "unsupported-option");
    assert_eq!(group[0]["path"], "proxy-groups[0].type");
    let invalid = lint("secret: DO_NOT_PRINT\nrules: [DO_NOT_PRINT\n", 1);
    assert_eq!(invalid[0]["code"], "yaml-syntax");
    assert_eq!(invalid[0]["line"], 2);
}

#[test]
fn syntax_input_and_semantic_failures_do_not_print_values() {
    let found = lint(
        "rules: ['RULE-SET,DO_NOT_PRINT,DIRECT', 'MATCH,DO_NOT_PRINT']\n",
        1,
    );
    assert_eq!(found[0]["code"], "unknown-provider");
    assert_eq!(found[1]["code"], "unknown-target");
    let found = lint("secret: DO_NOT_PRINT\ndns: {enable: DO_NOT_PRINT}\n", 1);
    assert_eq!(found[0]["line"], 2);
    let output = run(
        &["lint", "--compact", "--json", "-d", "DO_NOT_PRINT"],
        "",
        2,
    );
    let error: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(error["diagnostics"][0]["code"], "input");
    let output = run(
        &["lint", "--compact", "-"],
        "rules: ['MATCH,DIRECT', 'MATCH,REJECT']\n",
        0,
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("warning[after-match] rules[1]: Rule 2 follows unconditional MATCH rule 1"),
        "{text}"
    );
}

#[test]
fn trace_schema_distinguishes_unknown_fields_from_real_limits() {
    let found = lint(
        "connection-notes: true\nconnection-trace: {enable: true, max-flows: 256, max-flow: 3}\n",
        0,
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["code"], "unknown-option");
    assert_eq!(found[0]["path"], "connection-trace.max-flow");
    let found = lint("connection-trace: {enable: true, max-flows: 0}\n", 1);
    assert_eq!(found[0]["code"], "invalid-option");
    assert_eq!(found[0]["path"], "connection-trace");
}

#[test]
fn omitted_errors_still_fail_the_private_check() {
    use std::fmt::Write as _;
    let mut yaml = String::new();
    for i in 0..1024 {
        writeln!(&mut yaml, "unknown-{i}: true").unwrap();
    }
    yaml.push_str("rules: ['MATCH,DO_NOT_PRINT']\n");
    let output = run(&["--lint", "--json", "-"], &yaml, 1);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["truncated"], true);
    assert_eq!(report["diagnostics"].as_array().unwrap().len(), 1024);
}
