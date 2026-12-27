//! Integration tests for the standalone configuration linter (`mahoro_core::lint`).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use mahoro_core::lint::{
    BuildCapabilities, LINT_SCHEMA_VERSION, LintOptions, Severity, lint_bytes,
};

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/lint")
        .join(name)
}

#[test]
fn detects_expected_defects_with_locations_rule_numbers_and_merges() {
    let bytes = std::fs::read(fixture_path("defects.yaml")).expect("read defects fixture");
    let dir = tempfile::tempdir().expect("tempdir");
    let opts = LintOptions {
        source: "defects.yaml".to_owned(),
        home: dir.path().to_path_buf(),
        ..LintOptions::default()
    };

    let report = lint_bytes(&bytes, &opts);
    assert_eq!(report.schema_version, LINT_SCHEMA_VERSION);
    assert_eq!(report.summary.errors, 0, "{:#?}", report.findings);

    let find = |code: &str, path: &str| {
        report
            .findings
            .iter()
            .find(|f| f.code == code && f.path == path)
            .unwrap_or_else(|| panic!("missing {code} at {path}; got: {:#?}", report.findings))
    };

    // Anchor holder `p_base` must NOT be flagged as unknown option.
    assert!(
        !report.findings.iter().any(|f| f.path == "p_base"),
        "anchor holder p_base must not trigger unknown option: {:#?}",
        report.findings
    );

    // Unknown, misplaced, unsupported options.
    let unknown = find("config.unknown-option", "typo-top-level");
    assert_eq!(unknown.severity, Severity::Warning);
    assert!(unknown.location.is_some());

    let misplaced_root = find("config.misplaced-option", "nameserver");
    assert!(misplaced_root.explanation.contains("dns.nameserver"));

    let unsupported_cfw = find("config.unsupported-option", "cfw-bypass");
    assert_eq!(unsupported_cfw.severity, Severity::Warning);

    let misplaced_dns = find("config.misplaced-option", "dns.geoip");
    assert!(misplaced_dns.explanation.contains("dns.fallback-filter"));

    // YAML merge (`<<: *base`) tracks both reference site and definition line!
    let merged_misplaced = find("config.misplaced-option", "proxies[0].disable-udp");
    let merged_loc = merged_misplaced
        .location
        .as_ref()
        .expect("merged option location");
    assert!(
        merged_loc.defined_line.is_some() && merged_loc.defined_line != Some(merged_loc.line),
        "expected distinct defined_line for YAML merge key: {merged_loc:?}"
    );

    // Misplaced options on proxy-group.
    let _ = find("config.misplaced-option", "proxy-groups[0].udp");
    let _ = find("config.misplaced-option", "proxy-groups[0].tolerance");

    // Ineffective DNS fallback filter with empty dns.fallback.
    let _ = find("dns.fallback-ineffective", "dns.fallback-filter");

    // Statically provable UDP gaps (NETWORK,udp rule + hysteria2 dialer-proxy).
    let udp_rule = find("udp.capability-gap", "rules[0]");
    assert!(!udp_rule.related.is_empty());
    let udp_dialer = find("udp.capability-gap", "proxies[2].dialer-proxy");
    assert!(!udp_dialer.related.is_empty());

    // Domain shadowing names BOTH original 1-based rule numbers (#3 shadowed by #2).
    let dom_shadow = find("rule.shadowed-domain", "rules[2]");
    assert!(
        dom_shadow.message.contains("rule #3") && dom_shadow.message.contains("rule #2"),
        "expected both rule numbers in: {}",
        dom_shadow.message
    );
    assert_eq!(dom_shadow.related.len(), 1);
    assert_eq!(dom_shadow.related[0].path, "rules[1]");

    // CIDR shadowing names BOTH original 1-based rule numbers (#5 shadowed by #4).
    let cidr_shadow = find("rule.shadowed-cidr", "rules[4]");
    assert!(
        cidr_shadow.message.contains("rule #5") && cidr_shadow.message.contains("rule #4"),
        "expected both rule numbers in: {}",
        cidr_shadow.message
    );
    assert_eq!(cidr_shadow.related[0].path, "rules[3]");

    // Duplicate rule names BOTH original 1-based rule numbers (#6 duplicates #2).
    let dup = find("rule.duplicate", "rules[5]");
    assert!(
        dup.message.contains("rule #6") && dup.message.contains("rule #2"),
        "expected both rule numbers in: {}",
        dup.message
    );

    // Unreachable rule after unconditional terminal MATCH (#9 after #8).
    let after_match = find("rule.unreachable-after-match", "rules[8]");
    assert!(
        after_match.message.contains("rule #9") && after_match.message.contains("rule #8"),
        "expected both rule numbers in: {}",
        after_match.message
    );

    // Nested `sub-rules[corp]` shadowing & unreachable-after-match.
    let sub_shadow = find("rule.shadowed-domain", "sub-rules[corp][1]");
    assert!(sub_shadow.message.contains("rule #2") && sub_shadow.message.contains("rule #1"));
    let sub_after = find("rule.unreachable-after-match", "sub-rules[corp][3]");
    assert!(sub_after.message.contains("rule #4") && sub_after.message.contains("rule #3"));

    // Remote provider reported as `info`, NOT a defect!
    let remote = find(
        "data.remote-provider-unverified",
        "rule-providers.remote_ads",
    );
    assert_eq!(remote.severity, Severity::Info);

    // Secrets & subscription tokens must NOT appear in either JSON or human output.
    let json = report.to_json_pretty().expect("serialize json");
    let human = report.format_human();
    for secret in [
        "fixture-secret-password-999",
        "hy2-fixture-secret-888",
        "SUBSCRIPTION_TOKEN_SECRET_777",
    ] {
        assert!(!json.contains(secret), "secret leaked into JSON: {secret}");
        assert!(
            !human.contains(secret),
            "secret leaked into human output: {secret}"
        );
    }
}

#[test]
fn false_positive_control_emits_zero_errors_and_zero_warnings() {
    let bytes =
        std::fs::read(fixture_path("false_positives.yaml")).expect("read false_positives fixture");
    let dir = tempfile::tempdir().expect("tempdir");
    let opts = LintOptions {
        source: "false_positives.yaml".to_owned(),
        home: dir.path().to_path_buf(),
        ..LintOptions::default()
    };

    let report = lint_bytes(&bytes, &opts);
    assert_eq!(report.summary.errors, 0, "{:#?}", report.findings);
    assert_eq!(report.summary.warnings, 0, "{:#?}", report.findings);
    assert!(
        report.summary.infos >= 2,
        "expected info findings for remote providers: {:#?}",
        report.findings
    );
    // Info findings must NOT trigger failure even in strict mode.
    assert!(!report.should_fail(false));
    assert!(!report.should_fail(true));

    let json = report.to_json_pretty().expect("json");
    for secret in [
        "control-password-1234",
        "control-controller-secret-1234",
        "CONTROL_SUB_TOKEN_555",
        "CONTROL_RULES_TOKEN_666",
    ] {
        assert!(!json.contains(secret), "leaked secret: {secret}");
    }
}

#[test]
fn disabled_rules_do_not_act_as_unconditional_blockers() {
    let yaml = br#"
rules:
  - DOMAIN-SUFFIX,example.com,DIRECT
  - DOMAIN,api.example.com,REJECT
  - MATCH,DIRECT
  - DOMAIN,after.example.org,REJECT
sub-rules:
  corp:
    - MATCH,DIRECT
    - DOMAIN,internal.corp,REJECT
"#;
    let dir = tempfile::tempdir().expect("tempdir");
    let mut disabled_rules = HashSet::new();
    disabled_rules.insert(0);
    disabled_rules.insert(2);
    let mut disabled_sub_rules = HashMap::new();
    disabled_sub_rules.insert("corp".to_owned(), HashSet::from([0]));

    let opts = LintOptions {
        source: "disabled.yaml".to_owned(),
        home: dir.path().to_path_buf(),
        disabled_rules,
        disabled_sub_rules,
        ..LintOptions::default()
    };

    let report = lint_bytes(yaml, &opts);
    assert_eq!(report.summary.errors, 0, "{:#?}", report.findings);
    assert_eq!(report.summary.warnings, 0, "{:#?}", report.findings);
}

#[test]
fn provider_key_spelling_and_independent_sub_rule_errors_survive_linting() {
    let yaml = br#"proxy-providers:
  servers:
    type: inline
    payload: []
    HEALTH-CHECK:
      ENABLE: false
      BadKey: true
rule-providers:
  sites:
    type: inline
    behavior: domain
    payload: [example.org]
    Health-Check: {}
sub-rules:
  corp:
    - AND,((UID,1000),(NETWORK,TCP)),UnknownProxy
"#;
    let dir = tempfile::tempdir().unwrap();
    let options = LintOptions {
        home: dir.path().to_owned(),
        build: BuildCapabilities {
            target_os: "macos".to_owned(),
            ..BuildCapabilities::default()
        },
        ..LintOptions::default()
    };
    let report = lint_bytes(yaml, &options);
    let has = |code: &str, path: &str, line: usize| {
        report.findings.iter().any(|f| {
            f.code == code && f.path == path && f.location.as_ref().is_some_and(|l| l.line == line)
        })
    };
    assert!(has(
        "config.unknown-option",
        "proxy-providers.servers.HEALTH-CHECK.BadKey",
        7
    ));
    assert!(!report.findings.iter().any(|f| f.path.ends_with(".ENABLE")));
    assert!(has(
        "config.misplaced-option",
        "rule-providers.sites.Health-Check",
        13
    ));
    assert!(has("platform.unsupported", "sub-rules[corp][0]", 16));
    assert!(has("config.validation-error", "sub-rules[corp][0]", 16));
}

#[test]
fn feature_and_platform_mismatches_reproduce_across_default_and_reduced_profiles() {
    let yaml = br#"
mitm:
  enable: true
rewrite:
  - name: r1
    match: "^https://example\\.com/"
    action: reject
scripts:
  - name: s1
    type: http-request
    match: "^https://example\\.com/"
    code: "console.log('never-executed');"
proxies:
  - name: WgNode
    type: wireguard
    server: 192.0.2.30
    port: 51820
    ip: 10.0.0.2
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
tun:
  enable: true
  stack: gvisor
  auto-redirect: true
iptables:
  enable: true
external-controller-unix: /tmp/mahoro.sock
rules:
  - UID,1000,DIRECT
  - MATCH,DIRECT
"#;
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Reduced-feature macOS profile: mitm, mitm-script, wireguard, tun-userspace disabled;
    //    UID, iptables, tun.auto-redirect unsupported on macOS.
    let reduced_macos = BuildCapabilities {
        target_os: "macos".to_owned(),
        target_arch: "aarch64".to_owned(),
        low_memory: true,
        tun_userspace: false,
        mitm: false,
        mitm_script: false,
        controller_ech: false,
        utls_boring: false,
        proto_faketcp: false,
        proto_naive: false,
        proto_wireguard: false,
        proto_easytier: false,
        proto_masque: false,
        proto_openvpn: false,
        proto_tailscale: false,
        proto_zerotier: false,
        proto_ssh: false,
    };
    let report = lint_bytes(
        yaml,
        &LintOptions {
            source: "reduced.yaml".to_owned(),
            home: dir.path().to_path_buf(),
            build: reduced_macos,
            ..LintOptions::default()
        },
    );
    assert!(report.profile.low_memory);
    assert!(report.should_fail(false));
    for (code, path) in [
        ("feature.disabled", "mitm.enable"),
        ("feature.disabled", "rewrite"),
        ("feature.disabled", "scripts"),
        ("feature.disabled", "proxies[0].type"),
        ("feature.disabled", "tun.stack"),
        ("platform.unsupported", "tun.auto-redirect"),
        ("platform.unsupported", "iptables.enable"),
        ("platform.unsupported", "rules[0]"),
    ] {
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == code && f.path == path),
            "expected {code} at {path}; got: {:#?}",
            report.findings
        );
    }

    // 2. Full-feature Linux profile: none of those feature/platform mismatches should trigger.
    let full_linux = BuildCapabilities {
        target_os: "linux".to_owned(),
        target_arch: "x86_64".to_owned(),
        low_memory: false,
        tun_userspace: true,
        mitm: true,
        mitm_script: true,
        controller_ech: true,
        utls_boring: false,
        proto_faketcp: true,
        proto_naive: true,
        proto_wireguard: true,
        proto_easytier: true,
        proto_masque: true,
        proto_openvpn: true,
        proto_tailscale: false,
        proto_zerotier: false,
        proto_ssh: false,
    };
    let linux_report = lint_bytes(
        yaml,
        &LintOptions {
            source: "full-linux.yaml".to_owned(),
            home: dir.path().to_path_buf(),
            build: full_linux,
            ..LintOptions::default()
        },
    );
    assert!(
        !linux_report
            .findings
            .iter()
            .any(|f| f.code == "feature.disabled" || f.code == "platform.unsupported"),
        "full Linux profile should not report feature/platform mismatches: {:#?}",
        linux_report.findings
    );

    // 3. Windows profile rejects external-controller-unix.
    let windows_caps = BuildCapabilities {
        target_os: "windows".to_owned(),
        target_arch: "x86_64".to_owned(),
        ..BuildCapabilities::current()
    };
    let win_report = lint_bytes(
        b"external-controller-unix: /tmp/mahoro.sock\nrules: [MATCH,DIRECT]\n",
        &LintOptions {
            source: "win.yaml".to_owned(),
            home: dir.path().to_path_buf(),
            build: windows_caps,
            ..LintOptions::default()
        },
    );
    assert!(
        win_report
            .findings
            .iter()
            .any(|f| f.code == "platform.unsupported"
                && f.path == "external-controller-unix"
                && f.severity == Severity::Error),
        "{:#?}",
        win_report.findings
    );
}

#[test]
fn redacts_secrets_and_tokens_even_on_validation_and_yaml_errors() {
    let yaml = br#"
secret: SUPER_CONTROLLER_SECRET_42
authentication:
  - "alice:SUPER_AUTH_PASS_42"
proxy-providers:
  bad_sub:
    type: http
    url: "https://user_secret_42:pass_secret_42@sub.example.com/get?token=SUB_QUERY_SECRET_42"
    header:
      Authorization:
        - "Bearer BEARER_SECRET_TOKEN_42"
    size-limit: false
proxies:
  - name: BadProxy
    type: ss
    server: 192.0.2.50
    port: not-a-port
    cipher: aes-128-gcm
    password: SS_PASSWORD_SECRET_42
"#;
    let dir = tempfile::tempdir().expect("tempdir");
    let report = lint_bytes(yaml, &LintOptions::with_home(dir.path()));
    assert!(report.summary.errors >= 1);

    let json = report.to_json_pretty().expect("json");
    let human = report.format_human();
    for secret in [
        "SUPER_CONTROLLER_SECRET_42",
        "SUPER_AUTH_PASS_42",
        "user_secret_42",
        "pass_secret_42",
        "SUB_QUERY_SECRET_42",
        "BEARER_SECRET_TOKEN_42",
        "SS_PASSWORD_SECRET_42",
    ] {
        assert!(!json.contains(secret), "leaked {secret} in JSON:\n{json}");
        assert!(
            !human.contains(secret),
            "leaked {secret} in human:\n{human}"
        );
    }
}

#[test]
fn distinguishes_missing_geodata_and_local_files_from_defects() {
    let yaml = br#"
rule-providers:
  local_missing:
    type: file
    behavior: domain
    path: ./rules/missing-list.yaml
proxy-providers:
  local_proxies:
    type: file
    path: ./proxies/missing-nodes.yaml
rules:
  - RULE-SET,local_missing,DIRECT
  - GEOIP,CN,DIRECT
  - GEOSITE,cn,DIRECT
  - MATCH,DIRECT
"#;
    let dir = tempfile::tempdir().expect("tempdir");
    let report = lint_bytes(yaml, &LintOptions::with_home(dir.path()));
    assert_eq!(report.summary.errors, 0, "{:#?}", report.findings);
    assert_eq!(report.summary.warnings, 0, "{:#?}", report.findings);
    assert!(!report.should_fail(true));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "data.local-file-missing"
                && f.path == "rule-providers.local_missing.path")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "data.local-file-missing"
                && f.path == "proxy-providers.local_proxies.path")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "data.geodata-missing" && f.severity == Severity::Info)
    );
}

#[test]
fn inline_rule_provider_and_dns_fallback_edge_cases() {
    let yaml = br#"
dns:
  enable: true
  nameserver:
    - 1.1.1.1
  fallback:
    - 1.1.1.1
  fallback-filter:
    geoip: false
  nameserver-policy:
    "*": 8.8.8.8
rule-providers:
  inline_domains:
    type: inline
    behavior: domain
    payload:
      - "+.example.com"
      - "sub.example.com"
  inline_cidrs:
    type: inline
    behavior: ipcidr
    payload:
      - "10.0.0.0/8"
      - "10.2.0.0/16"
rules:
  - RULE-SET,inline_domains,DIRECT
  - RULE-SET,inline_cidrs,DIRECT
  - MATCH,DIRECT
"#;
    let dir = tempfile::tempdir().expect("tempdir");
    let report = lint_bytes(yaml, &LintOptions::with_home(dir.path()));
    assert_eq!(report.summary.errors, 0, "{:#?}", report.findings);
    assert!(
        report
            .findings
            .iter()
            .filter(|f| f.code == "dns.fallback-ineffective")
            .count()
            >= 3,
        "{:#?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "rule.shadowed-domain"
                && f.path == "rule-providers.inline_domains.payload[1]")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "rule.shadowed-cidr"
                && f.path == "rule-providers.inline_cidrs.payload[1]")
    );
}

#[test]
fn compiled_profile_matches_active_mitm_feature() {
    let yaml = br#"
mitm:
  enable: true
rules:
  - MATCH,DIRECT
"#;
    let dir = tempfile::tempdir().expect("tempdir");
    let report = lint_bytes(yaml, &LintOptions::with_home(dir.path()));
    let has_mitm_disabled = report
        .findings
        .iter()
        .any(|f| f.code == "feature.disabled" && f.path == "mitm.enable");
    #[cfg(feature = "mitm")]
    assert!(
        !has_mitm_disabled,
        "default build with mitm enabled should not report feature.disabled: {:#?}",
        report.findings
    );
    #[cfg(not(feature = "mitm"))]
    assert!(
        has_mitm_disabled,
        "reduced build without mitm must report feature.disabled: {:#?}",
        report.findings
    );
}

#[test]
fn mahoro_extensions_are_not_unknown_or_misplaced_options() {
    let dir = tempfile::tempdir().unwrap();
    let yaml = br#"
connection-notes: true
logbook: {enable: true, max-age-secs: 600, max-bytes: 65536}
memory-watchdog: {enable: true, report-only: true, budget-bytes: 134217728}
traffic-ledger: {enable: true, track-application: true}
proxy-groups:
  - {name: front, type: url-test, proxies: [DIRECT], chain-health: true}
  - {name: backup, type: fallback, proxies: [DIRECT], chain-health: true}
  - {name: adaptive, type: smart, proxies: [DIRECT], tolerance: 15}
dns:
  response-rules:
    - {domain: local.test, action: fixed, address: 192.0.2.8, ttl: 37}
http-engine:
  enable: true
  request-rules: ['USER-AGENT,Player/*,adaptive']
rules: ['MATCH,DIRECT']
"#;
    let mut options = LintOptions::with_home(dir.path());
    options.build.mitm = true;
    let report = lint_bytes(yaml, &options);
    assert_eq!(report.summary.warnings, 0, "{:#?}", report.findings);
    assert_eq!(report.summary.errors, 0, "{:#?}", report.findings);
    options.build.mitm = false;
    let reduced = lint_bytes(yaml, &options);
    assert!(
        reduced
            .findings
            .iter()
            .any(|f| { f.path == "http-engine.request-rules" && f.code == "feature.disabled" })
    );
}

#[test]
fn connection_trace_schema_accepts_valid_options_and_flags_invalid_subkeys() {
    let dir = tempfile::tempdir().expect("tempdir");

    let valid_yaml = br#"
connection-trace:
  enable: true
  max-events-per-flow: 64
  max-bytes-per-flow: 16384
  max-flows: 256
  max-total-bytes: 4194304
  retention-ttl-ms: 60000
  max-active-lifetime-ms: 3600000
rules:
  - MATCH,DIRECT
"#;
    let valid_report = lint_bytes(valid_yaml, &LintOptions::with_home(dir.path()));
    assert_eq!(
        valid_report.summary.errors, 0,
        "{:#?}",
        valid_report.findings
    );
    assert_eq!(
        valid_report.summary.warnings, 0,
        "{:#?}",
        valid_report.findings
    );

    let invalid_yaml = br#"
max-flows: 128
connection-trace:
  enable: true
  max-flow: 64
  bogus-trace-option: 1
rules:
  - MATCH,DIRECT
"#;
    let invalid_report = lint_bytes(invalid_yaml, &LintOptions::with_home(dir.path()));
    assert_eq!(
        invalid_report.summary.errors, 0,
        "{:#?}",
        invalid_report.findings
    );

    let misplaced = invalid_report
        .findings
        .iter()
        .find(|f| f.code == "config.misplaced-option" && f.path == "max-flows")
        .unwrap_or_else(|| {
            panic!(
                "expected misplaced-option at max-flows; got: {:#?}",
                invalid_report.findings
            )
        });
    assert!(
        misplaced.explanation.contains("connection-trace.max-flows"),
        "expected connection-trace.max-flows hint: {}",
        misplaced.explanation
    );

    let typo = invalid_report
        .findings
        .iter()
        .find(|f| f.code == "config.unknown-option" && f.path == "connection-trace.max-flow")
        .unwrap_or_else(|| {
            panic!(
                "expected unknown-option at connection-trace.max-flow; got: {:#?}",
                invalid_report.findings
            )
        });
    assert!(
        typo.explanation.contains("max-flows"),
        "expected suggestion for max-flows: {}",
        typo.explanation
    );

    assert!(
        invalid_report.findings.iter().any(|f| {
            f.code == "config.unknown-option" && f.path == "connection-trace.bogus-trace-option"
        }),
        "expected unknown-option at connection-trace.bogus-trace-option; got: {:#?}",
        invalid_report.findings
    );
}
