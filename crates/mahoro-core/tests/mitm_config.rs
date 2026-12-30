use mahoro_core::config::{
    RawMitm, parse_and_validate, parse_and_validate_at, unmarshal_raw_config,
};

#[test]
fn omitting_mitm_preserves_defaults_and_validates() {
    let validated = parse_and_validate(b"mixed-port: 7890\n").expect("valid config");
    assert_eq!(validated.raw.mitm, RawMitm::default());
    assert!(!validated.raw.mitm.enable);
    assert!(validated.raw.mitm.hostname.is_empty());
    assert_eq!(validated.raw.mitm.ports, vec!["443"]);
    assert!(validated.raw.mitm.h2);
    assert!(validated.raw.mitm.quic_downgrade);
    assert!(!validated.raw.mitm.skip_cert_verify);
    assert!(validated.raw.mitm.client_fingerprint.is_empty());
    assert!(!validated.raw.mitm.auto_bypass_on_pinning);
    #[cfg(feature = "mitm")]
    assert!(validated.mitm.is_none());
}

#[test]
fn null_mitm_and_all_fields_deserialize_with_int_and_string_ports() {
    let raw = unmarshal_raw_config(b"mitm:\n").expect("null mitm");
    assert_eq!(raw.mitm, RawMitm::default());

    let yaml = br#"
mitm:
  enable: false
  ca-cert: ca.crt
  ca-key: ca.key
  hostname:
    - "*.example.com"
    - "-secret.example.com"
  ports: [443, 8443, "8000-9000", "*"]
  h2: false
  quic-downgrade: false
  skip-cert-verify: true
  client-fingerprint: firefox
  auto-bypass-on-pinning: true
"#;
    let raw = unmarshal_raw_config(yaml).expect("parse full mitm");
    assert!(!raw.mitm.enable);
    assert_eq!(raw.mitm.ca_cert, "ca.crt");
    assert_eq!(raw.mitm.ca_key, "ca.key");
    assert_eq!(
        raw.mitm.hostname,
        vec!["*.example.com", "-secret.example.com"]
    );
    assert_eq!(raw.mitm.ports, vec!["443", "8443", "8000-9000", "*"]);
    assert!(!raw.mitm.h2);
    assert!(!raw.mitm.quic_downgrade);
    assert!(raw.mitm.skip_cert_verify);
    assert_eq!(raw.mitm.client_fingerprint, "firefox");
    assert!(raw.mitm.auto_bypass_on_pinning);

    // Null ports resets to default [443], whereas empty list stays empty.
    let null_ports = unmarshal_raw_config(b"mitm:\n  ports: null\n").unwrap();
    assert_eq!(null_ports.mitm.ports, vec!["443"]);
    let empty_ports = unmarshal_raw_config(b"mitm:\n  ports: []\n").unwrap();
    assert!(empty_ports.mitm.ports.is_empty());
}

#[test]
fn disabled_mitm_skips_ca_and_pattern_validation() {
    let dir = tempfile::tempdir().unwrap();
    let yaml = br#"
mitm:
  enable: false
  ca-cert: does-not-exist.crt
  hostname: [""]
  ports: ["99999"]
"#;
    parse_and_validate_at(yaml, dir.path()).expect("disabled mitm is ignored");
}

#[cfg(not(feature = "mitm"))]
#[test]
fn enabled_mitm_is_rejected_without_feature() {
    let err = parse_and_validate(b"mitm:\n  enable: true\n").unwrap_err();
    assert!(
        err.to_string().contains("mitm is disabled"),
        "unexpected error: {err}"
    );
}

#[cfg(feature = "mitm")]
#[test]
fn enabled_mitm_validation_is_side_effect_free_and_checks_inputs() {
    use mahoro_mitm::ca::RootCa;

    let home = tempfile::tempdir().unwrap();
    let yaml = br#"
mitm:
  enable: true
  hostname:
    - "*.example.com"
    - "-blocked.example.com"
  ports: [443, "8000-8010"]
"#;
    let validated = parse_and_validate_at(yaml, home.path()).expect("omitted CA is allowed");
    let mitm = validated.mitm.expect("compiled matcher");
    assert!(mitm.matcher.matches("api.example.com", 443));
    assert!(mitm.matcher.matches("api.example.com", 8005));
    assert!(!mitm.matcher.matches("blocked.example.com", 443));
    assert_eq!(
        std::fs::read_dir(home.path()).unwrap().count(),
        0,
        "validation must not create files in home dir"
    );

    // Partial CA config is rejected.
    assert!(
        parse_and_validate_at(b"mitm:\n  enable: true\n  ca-cert: only.crt\n", home.path())
            .is_err()
    );

    // Missing CA files are rejected.
    assert!(
        parse_and_validate_at(
            b"mitm:\n  enable: true\n  ca-cert: missing.crt\n  ca-key: missing.key\n",
            home.path()
        )
        .is_err()
    );

    // Valid relative CA files and inline PEM both pass.
    let ca = RootCa::generate().unwrap();
    let cert_path = home.path().join("custom.crt");
    let key_path = home.path().join("custom.key");
    ca.write_to_files(&cert_path, &key_path, false).unwrap();
    parse_and_validate_at(
        b"mitm:\n  enable: true\n  ca-cert: custom.crt\n  ca-key: custom.key\n",
        home.path(),
    )
    .expect("valid relative CA files");

    let indent = |pem: &str| {
        pem.lines()
            .map(|line| format!("    {line}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let inline_yaml = format!(
        "mitm:\n  enable: true\n  ca-cert: |\n{}\n  ca-key: |\n{}\n",
        indent(ca.cert_pem()),
        indent(ca.key_pem())
    );
    parse_and_validate_at(inline_yaml.as_bytes(), home.path()).expect("valid inline PEM");

    // Invalid PEM content is rejected.
    std::fs::write(&cert_path, "garbage").unwrap();
    assert!(
        parse_and_validate_at(
            b"mitm:\n  enable: true\n  ca-cert: custom.crt\n  ca-key: custom.key\n",
            home.path()
        )
        .is_err()
    );

    // Invalid matcher pattern is rejected.
    assert!(
        parse_and_validate_at(
            b"mitm:\n  enable: true\n  ports: [9000-8000]\n",
            home.path()
        )
        .is_err()
    );

    // PKCS#12 Root CA validation: file path, inline base64, wrong passphrase, and mutual exclusion with ca-cert/ca-key.
    let p12_bytes = ca.export_p12("topsecret").unwrap();
    let p12_path = home.path().join("root.p12");
    std::fs::write(&p12_path, &p12_bytes).unwrap();
    let p12_file_yaml = "mitm:\n  enable: true\n  ca-p12: root.p12\n  ca-passphrase: topsecret\n";
    assert!(
        parse_and_validate_at(p12_file_yaml.as_bytes(), home.path()).is_ok(),
        "valid file ca-p12 must pass -t"
    );

    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let p12_inline_yaml = format!(
        "mitm:\n  enable: true\n  ca-p12: \"{}\"\n  ca-passphrase: topsecret\n",
        STANDARD.encode(&p12_bytes)
    );
    assert!(
        parse_and_validate_at(p12_inline_yaml.as_bytes(), home.path()).is_ok(),
        "valid inline base64 ca-p12 must pass -t"
    );

    let bad_pass_yaml = "mitm:\n  enable: true\n  ca-p12: root.p12\n  ca-passphrase: wrong\n";
    assert!(
        parse_and_validate_at(bad_pass_yaml.as_bytes(), home.path()).is_err(),
        "wrong ca-passphrase must fail -t"
    );

    let mixed_yaml = "mitm:\n  enable: true\n  ca-p12: root.p12\n  ca-passphrase: topsecret\n  ca-cert: ca.crt\n  ca-key: ca.key\n";
    let mixed_err = parse_and_validate_at(mixed_yaml.as_bytes(), home.path()).unwrap_err();
    assert!(
        mixed_err.to_string().contains("cannot be combined"),
        "unexpected error: {mixed_err}"
    );
}

#[test]
fn omitting_m2_blocks_preserves_defaults_and_validates() {
    let validated = parse_and_validate(b"mixed-port: 7890\n").expect("valid config");
    assert!(!validated.raw.http_engine.enable);
    assert_eq!(validated.raw.http_engine.ports, vec!["80"]);
    assert_eq!(
        validated.raw.http_engine.max_body_size,
        mahoro_core::config::DEFAULT_HTTP_ENGINE_MAX_BODY_SIZE
    );
    assert!(validated.raw.rewrite.is_empty());
    assert!(validated.raw.map_local.is_empty());
    #[cfg(feature = "mitm")]
    {
        assert!(validated.http_engine.is_none());
        assert!(validated.mitm_rules.is_none());
    }
}

#[cfg(not(feature = "mitm"))]
#[test]
fn m2_blocks_are_rejected_without_mitm_feature() {
    let err = parse_and_validate(b"http-engine:\n  enable: true\n").unwrap_err();
    assert!(err.to_string().contains("http-engine is disabled"), "{err}");

    let err = parse_and_validate(
        b"rewrite:\n  - match: \"^https://ads\\\\.test/\"\n    action: reject\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("rewrite is disabled"), "{err}");

    let err = parse_and_validate(
        b"map-local:\n  - match: \"^https://mock\\\\.test/\"\n    body: \"ok\"\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("map-local is disabled"), "{err}");

    let err = parse_and_validate(b"capture:\n  enable: true\n").unwrap_err();
    assert!(err.to_string().contains("capture is disabled"), "{err}");
}

#[cfg(feature = "mitm")]
#[test]
fn m2_schema_validates_read_only_and_rejects_bad_rules_and_missing_paths() {
    let home = tempfile::tempdir().unwrap();
    let fixture = home.path().join("mock.json");
    std::fs::write(&fixture, r#"{"mock":true}"#).unwrap();

    let valid_yaml = br#"
http-engine:
  enable: true
  hostname:
    - "plain.test"
    - "-skip.plain.test"
  ports: [80, "8080-8081"]
  max-body-size: 512KB
rewrite:
  - id: ad-img
    name: Block Ad Pixel
    tag: ads
    match: "^https?://ads\\.test/pixel"
    method: GET
    action: reject-tinygif
  - id: strip-utm
    match: "^https://shop\\.test/item/(\\d+)\\?utm=.*"
    action: 302
    target: "https://shop.test/item/$1"
  - id: patch-json
    match: "^https://api\\.test/profile$"
    status: [200, "2xx"]
    content-type: "application/json"
    action: response-body
    pattern: "\"vip\":false"
    replacement: "\"vip\":true"
    max-body-size: 64KB
  - id: hdr-edit
    match: "^https://api\\.test/"
    action: request-header
    op: set
    header: X-Custom
    value: "enabled"
map-local:
  - id: local-file
    name: Local Fixture
    tag: dev
    match: "^https://api\\.test/mock$"
    path: mock.json
    headers:
      Access-Control-Allow-Origin: "*"
  - id: local-inline
    match: "^https://api\\.test/inline$"
    body: "hello"
    status: 201
    content-type: text/plain
"#;

    let validated = parse_and_validate_at(valid_yaml, home.path()).expect("valid M2 config");
    let he = validated.http_engine.expect("compiled http-engine");
    assert_eq!(he.max_body_size, 512 * 1024);
    assert!(he.matcher.matches("plain.test", 80));
    assert!(he.matcher.matches("plain.test", 8080));
    assert!(!he.matcher.matches("skip.plain.test", 80));
    let rules = validated.mitm_rules.expect("compiled M2 rules");
    assert_eq!(rules.summaries().len(), 6);

    // Malformed regex is rejected.
    assert!(
        parse_and_validate_at(
            b"rewrite:\n  - match: \"([unclosed\"\n    action: reject\n",
            home.path()
        )
        .is_err()
    );

    // Invalid rewrite action is rejected.
    assert!(
        parse_and_validate_at(
            b"rewrite:\n  - match: \"^https://a\\\\.test/\"\n    action: explode\n",
            home.path()
        )
        .is_err()
    );

    // Missing Map Local file path is rejected with actionable error.
    let missing_err = parse_and_validate_at(
        b"map-local:\n  - match: \"^https://a\\\\.test/\"\n    path: missing-file.json\n",
        home.path(),
    )
    .unwrap_err();
    assert!(
        missing_err.to_string().contains("not accessible"),
        "{missing_err}"
    );

    // Conflicting Map Local sources (`path` + `body`) are rejected.
    assert!(
        parse_and_validate_at(
            b"map-local:\n  - match: \"^https://a\\\\.test/\"\n    path: mock.json\n    body: hi\n",
            home.path()
        )
        .is_err()
    );

    // Duplicate rule ID across rewrite and map-local is rejected.
    assert!(
        parse_and_validate_at(
            b"rewrite:\n  - id: dup\n    match: \"^https://a\\\\.test/\"\n    action: reject\nmap-local:\n  - id: dup\n    match: \"^https://b\\\\.test/\"\n    body: ok\n",
            home.path()
        )
        .is_err()
    );
}

#[cfg(feature = "mitm")]
#[test]
fn capture_config_validates_human_sizes_and_rejects_invalid_values() {
    let home = tempfile::tempdir().unwrap();
    let yaml = br#"
capture:
  enable: true
  recording: false
  max-entries: 500
  max-memory: "64MB"
  max-body-size: "128KB"
  max-ws-frames: 64
  hostname:
    - "*.example.com"
    - "-secret.example.com"
  include-plaintext: false
  redact-headers:
    - Authorization
    - X-Secret
"#;
    let validated = parse_and_validate_at(yaml, home.path()).expect("valid capture config");
    let cap = validated.capture.expect("validated capture");
    assert!(!cap.config.recording);
    assert_eq!(cap.config.max_entries, 500);
    assert_eq!(cap.config.max_memory, 64 * 1024 * 1024);
    assert_eq!(cap.config.max_body_size, 128 * 1024);
    assert_eq!(cap.config.max_ws_frames, 64);
    assert!(!cap.config.include_plaintext);
    assert_eq!(cap.config.redact_headers, vec!["authorization", "x-secret"]);
    let matcher = cap.config.hostname_matcher.expect("hostname matcher");
    assert!(matcher.matches("api.example.com", 443));
    assert!(!matcher.matches("secret.example.com", 443));
    assert_eq!(
        std::fs::read_dir(home.path()).unwrap().count(),
        0,
        "validation must have zero disk side effects"
    );

    // Zero limits and invalid header names are rejected.
    assert!(parse_and_validate(b"capture:\n  enable: true\n  max-entries: 0\n").is_err());
    assert!(parse_and_validate(b"capture:\n  enable: true\n  max-memory: 0\n").is_err());
    assert!(parse_and_validate(b"capture:\n  enable: true\n  max-body-size: 0\n").is_err());
    assert!(
        parse_and_validate(b"capture:\n  enable: true\n  redact-headers: [\":authority\"]\n")
            .is_err()
    );
}

#[cfg(not(feature = "mitm-script"))]
#[test]
fn scripts_are_rejected_without_mitm_script_feature() {
    let err = parse_and_validate(
        b"scripts:\n  - name: s1\n    type: http-request\n    match: \"^https://a\\\\.test/\"\n    code: \"$done();\"\n",
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("scripts are disabled"),
        "unexpected error: {err}"
    );
}

#[cfg(feature = "mitm-script")]
#[test]
fn scripts_config_validates_read_only_offline_and_rejects_bad_definitions() {
    let home = tempfile::tempdir().unwrap();
    let local_js = home.path().join("local.js");
    std::fs::write(&local_js, "$done();").unwrap();

    let yaml = br#"
scripts:
  - name: inline-req
    type: http-request
    match: "^https://api\\.test/"
    code: "$done({ response: { status: 200, body: 'ok' } });"
    timeout-ms: 1500
    max-size: "1MB"
  - name: local-resp
    type: http-response
    match: "^https://api\\.test/v1"
    script-path: local.js
    requires-body: true
    binary-body-mode: true
    compat: qx
  - name: remote-script
    type: http-request
    match: "^https://remote\\.test/"
    script-path: "https://example.invalid/script.js"
    sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
"#;
    let validated = parse_and_validate_at(yaml, home.path()).expect("valid scripts config");
    assert_eq!(validated.scripts.len(), 3);
    assert!(validated.scripts[1].requires_body);
    assert!(validated.scripts[1].binary_body_mode);

    // Malformed regex, missing file, bad sha256, and duplicate names are rejected.
    assert!(
        parse_and_validate_at(
            b"scripts:\n  - name: bad\n    type: http-request\n    match: \"([unclosed\"\n    code: \"$done();\"\n",
            home.path()
        )
        .is_err()
    );
    assert!(
        parse_and_validate_at(
            b"scripts:\n  - name: missing\n    type: http-request\n    match: \"^https://a\"\n    script-path: nope.js\n",
            home.path()
        )
        .is_err()
    );
    assert!(
        parse_and_validate_at(
            b"scripts:\n  - name: badsha\n    type: http-request\n    match: \"^https://a\"\n    script-path: \"https://example.invalid/a.js\"\n    sha256: \"not-hex\"\n",
            home.path()
        )
        .is_err()
    );
    assert!(
        parse_and_validate_at(
            b"scripts:\n  - name: badcron\n    type: cron\n    cron: \"0 0 31 2 *\"\n    code: \"$done();\"\n",
            home.path()
        )
        .is_err()
    );
    assert!(
        parse_and_validate_at(
            b"scripts:\n  - name: goodcron\n    type: cron\n    cron: \"*/5 * * * * *\"\n    code: \"$done();\"\n",
            home.path()
        )
        .is_ok()
    );

    // Local module compiles and validates offline with zero disk writes; remote module performs zero network/disk I/O.
    let mod_file = home.path().join("local.sgmodule");
    std::fs::write(
        &mod_file,
        "#!name=LocalMod\n[MITM]\nhostname = %APPEND% api.example.com, -skip.example.com\n[URL Rewrite]\n^https://ad\\.example\\.com _ reject-tinygif\n",
    )
    .unwrap();
    let before_count = std::fs::read_dir(home.path()).unwrap().count();
    let cfg = parse_and_validate_at(
        b"modules:\n  - name: local-mod\n    path: local.sgmodule\n  - name: remote-mod\n    url: https://127.0.0.1:1/never-fetched.sgmodule\n",
        home.path(),
    )
    .expect("local and remote module validation succeeds offline");
    assert_eq!(cfg.modules.len(), 2);
    assert_eq!(
        std::fs::read_dir(home.path()).unwrap().count(),
        before_count,
        "offline validation must create zero files"
    );
    assert!(!home.path().join("modules").exists());

    // Local module with invalid regex fails offline validation cleanly.
    let bad_mod = home.path().join("bad.sgmodule");
    std::fs::write(&bad_mod, "[URL Rewrite]\n([unclosed _ reject\n").unwrap();
    assert!(
        parse_and_validate_at(
            b"modules:\n  - name: bad-mod\n    path: bad.sgmodule\n",
            home.path()
        )
        .is_err()
    );
}

#[cfg(feature = "mitm-script")]
#[test]
fn module_logic_preserves_sibling_groups_targets_and_native_predicates() {
    use mahoro_common::metadata::Metadata;
    use mahoro_rules::rule::{RuleMatchHelper, parser::parse_rule_line};
    use mahoro_script::module::compile_module;

    let module = compile_module(
        "routing",
        Some("routing.sgmodule"),
        r#"[Rule]
OR,(DOMAIN,a),(DOMAIN,b),REJECT
AND,((IN-NAME,office),(DOMAIN,ads.test)),REJECT
AND,(IN-USER,alice),(OR,(DOMAIN,a),(DOMAIN,b),extended-matching),REJECT-NO-DROP,pre-matching
NOT,(IN-NAME,office),DIRECT
AND,((DOMAIN,ads.test),(USER-AGENT,*demo*)),REJECT
"#,
        None,
        &Default::default(),
    )
    .unwrap();
    assert_eq!(module.warnings.len(), 1);
    assert!(module.warnings[0].directive.contains("USER-AGENT"));
    let rules: Vec<_> = module
        .rules
        .iter()
        .map(|line| parse_rule_line(line, None).unwrap())
        .collect();
    let route = |index: usize, host: &str, inbound: &str, user: &str| {
        let mut metadata = Metadata {
            host: host.into(),
            in_name: inbound.into(),
            in_user: user.into(),
            ..Default::default()
        };
        let (matched, target) =
            rules[index].matches(&mut metadata, &mut RuleMatchHelper::default());
        matched.then_some(target)
    };
    for host in ["a", "b"] {
        assert_eq!(route(0, host, "", "").as_deref(), Some("REJECT"));
        assert_eq!(route(2, host, "", "alice").as_deref(), Some("REJECT"));
    }
    assert_eq!(route(0, "c", "", ""), None);
    assert_eq!(
        route(1, "ads.test", "office", "").as_deref(),
        Some("REJECT")
    );
    assert_eq!(route(1, "ads.test", "home", ""), None);
    assert_eq!(route(1, "other.test", "office", ""), None);
    assert_eq!(route(2, "a", "", "bob"), None);
    assert_eq!(route(3, "a", "office", ""), None);
    assert_eq!(route(3, "a", "home", "").as_deref(), Some("DIRECT"));
}

#[cfg(feature = "mitm-script")]
#[test]
fn validates_shadowrocket_srmodule_jq_and_unicode_modules_without_id_collisions() {
    use mahoro_core::config::{
        compile_mitm_rules, compiled_module_to_raw_map_locals, compiled_module_to_raw_rewrites,
    };

    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("moyu.srmodule"),
        r#"#!name=墨鱼去广告模块
[MITM]
hostname = %APPEND% api.moyu.test:8444, 2402:4e00:1200:ed00:0:9089:6dac:96b6
[Body Rewrite]
http-response-jq ^https://api\.moyu\.test/feed 'del(.ads)'
[Script]
dup.js = type=http-response, pattern=^https://api\.moyu\.test/a, requires-body=1, max-size=0, script-path=https://127.0.0.1:1/dup.js
dup.js = type=http-response, pattern=^https://api\.moyu\.test/b, requires-body=1, max-size=-1, script-path=https://127.0.0.1:1/dup.js
"#,
    )
    .unwrap();
    std::fs::write(
        home.path().join("weibo.module"),
        r#"#!name=微博去广告模块
[URL Rewrite]
^https://api\.weibo\.test/ad _ reject-tinygif
"#,
    )
    .unwrap();

    let cfg = parse_and_validate_at(
        r#"
modules:
  - name: 墨鱼去广告模块
    path: moyu.srmodule
  - name: 微博去广告模块
    path: weibo.module
"#
        .as_bytes(),
        home.path(),
    )
    .expect("validate chinese srmodule + module");
    assert_eq!(cfg.modules.len(), 2);

    let mut rewrites = Vec::new();
    let mut map_locals = Vec::new();
    for m in &cfg.modules {
        if let mahoro_core::config::ValidatedModuleSource::Local { compiled, .. } = &m.source {
            rewrites.extend(compiled_module_to_raw_rewrites(compiled));
            map_locals.extend(compiled_module_to_raw_map_locals(compiled));
        }
    }
    assert_eq!(rewrites.len(), 2);
    assert_eq!(rewrites[0].action, "response-body-jq");
    compile_mitm_rules(&rewrites, &map_locals, 1024 * 1024, None)
        .expect("merged Chinese modules must compile without rule ID collisions");
}
