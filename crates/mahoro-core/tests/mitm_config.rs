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
}
