//! End-to-end CLI integration tests for `mahoro lint` and ADR-002 `-t` isolation.

#[path = "lint/compact.rs"]
mod compact;

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[cfg(any(not(feature = "mitm"), not(feature = "proto-wireguard")))]
use mahoro_core::lint::Severity;
use mahoro_core::lint::{LINT_SCHEMA_VERSION, LintReport};

fn mahoro_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mahoro")
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/lint")
        .join(name)
}

#[test]
fn lint_json_and_human_output_and_exit_codes() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Defects fixture has warnings (no errors): exit 0 normally, exit 1 under --strict.
    let out = Command::new(mahoro_bin())
        .args(["lint", "--json", "-d"])
        .arg(dir.path())
        .arg(fixture("defects.yaml"))
        .output()
        .expect("run mahoro lint --json");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: LintReport =
        serde_json::from_slice(&out.stdout).expect("parse versioned lint JSON");
    assert_eq!(report.schema_version, LINT_SCHEMA_VERSION);
    assert_eq!(report.summary.errors, 0);
    assert!(report.summary.warnings > 0);
    assert!(report.summary.infos > 0);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "rule.shadowed-domain"
                && f.message.contains("rule #3")
                && f.message.contains("rule #2"))
    );

    let strict_out = Command::new(mahoro_bin())
        .args(["lint", "--strict", "-d"])
        .arg(dir.path())
        .arg(fixture("defects.yaml"))
        .output()
        .expect("run mahoro lint --strict");
    assert_eq!(strict_out.status.code(), Some(1));
    let human = String::from_utf8(strict_out.stdout).expect("utf8");
    assert!(human.contains("warning[rule.shadowed-domain]"));
    assert!(human.contains("defined at line"));

    // 2. False-positive control fixture: exit 0 even with --strict (only info notes).
    let fp_out = Command::new(mahoro_bin())
        .args(["lint", "--strict", "--format", "json", "-d"])
        .arg(dir.path())
        .arg(fixture("false_positives.yaml"))
        .output()
        .expect("run mahoro lint --strict on false_positives");
    assert_eq!(
        fp_out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&fp_out.stdout),
        String::from_utf8_lossy(&fp_out.stderr)
    );
    let fp_report: LintReport = serde_json::from_slice(&fp_out.stdout).expect("parse fp JSON");
    assert_eq!(fp_report.summary.errors, 0);
    assert_eq!(fp_report.summary.warnings, 0);
    assert!(fp_report.summary.infos >= 2);
}

#[test]
fn lint_is_strictly_read_only_and_does_not_create_files_or_bind_listeners() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing_home = dir.path().join("never-created-home");
    let missing_cfg = missing_home.join("config.yaml");

    // Nonexistent config returns exit code 2 and must NOT create the home dir or starter config.
    let out = Command::new(mahoro_bin())
        .args(["lint", "-d"])
        .arg(&missing_home)
        .arg("-f")
        .arg(&missing_cfg)
        .output()
        .expect("run mahoro lint on missing file");
    assert_eq!(out.status.code(), Some(2));
    assert!(
        !missing_home.exists(),
        "lint must not create home directory"
    );
    assert!(
        !missing_cfg.exists(),
        "lint must not create starter config.yaml"
    );

    // Binding conflict test: occupy a loopback TCP port, then lint a config referencing that exact port
    // as mixed-port and external-controller. Linting must succeed without opening listeners.
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").expect("bind occupied port");
    let port = occupied.local_addr().unwrap().port();
    let cfg_path = dir.path().join("listeners.yaml");
    std::fs::write(
        &cfg_path,
        format!(
            "mixed-port: {port}\nexternal-controller: 127.0.0.1:{port}\nmode: rule\nrules:\n  - MATCH,DIRECT\n"
        ),
    )
    .unwrap();
    let out = Command::new(mahoro_bin())
        .args(["lint", "--strict", "--json", "-d"])
        .arg(dir.path())
        .arg(&cfg_path)
        .output()
        .expect("run mahoro lint on occupied port config");
    assert_eq!(out.status.code(), Some(0));
    drop(occupied);
}

#[test]
fn lint_reports_compiled_profile_differences_for_mitm_and_wireguard() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = dir.path().join("profile.yaml");
    std::fs::write(
        &cfg,
        br#"
mitm:
  enable: true
proxies:
  - name: Wg
    type: wireguard
    server: 192.0.2.99
    port: 51820
    ip: 10.0.0.2
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
rules:
  - MATCH,DIRECT
"#,
    )
    .unwrap();

    let out = Command::new(mahoro_bin())
        .args(["lint", "--json", "-d"])
        .arg(dir.path())
        .arg(&cfg)
        .output()
        .expect("run mahoro lint");
    let report: LintReport = serde_json::from_slice(&out.stdout).expect("parse json");

    #[cfg(feature = "mitm")]
    {
        assert!(report.profile.features.iter().any(|f| f == "mitm"));
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.code == "feature.disabled" && f.path == "mitm.enable")
        );
    }
    #[cfg(not(feature = "mitm"))]
    {
        assert_eq!(out.status.code(), Some(1));
        assert!(
            report.findings.iter().any(|f| f.code == "feature.disabled"
                && f.path == "mitm.enable"
                && f.severity == Severity::Error),
            "{:#?}",
            report.findings
        );
    }
    #[cfg(not(feature = "proto-wireguard"))]
    {
        assert_eq!(out.status.code(), Some(1));
        assert!(
            report.findings.iter().any(|f| f.code == "feature.disabled"
                && f.path == "proxies[0].type"
                && f.severity == Severity::Error),
            "{:#?}",
            report.findings
        );
    }
}

#[test]
fn existing_test_flag_and_help_usage_stay_intact() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = dir.path().join("valid.yaml");
    std::fs::write(&cfg, "mode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap();

    // `-t` output format must stay unchanged (no lint banners, no extra flags).
    let test_out = Command::new(mahoro_bin())
        .args(["-d"])
        .arg(dir.path())
        .args(["-t", "-f"])
        .arg(&cfg)
        .output()
        .expect("run mahoro -t");
    assert_eq!(test_out.status.code(), Some(0));
    let stdout = String::from_utf8(test_out.stdout).expect("utf8");
    let expected_suffix = format!("configuration file {} test is successful", cfg.display());
    assert_eq!(stdout.lines().last(), Some(expected_suffix.as_str()));
    assert!(!stdout.contains("schema_version"));

    // `-h` usage must NOT include any new root flags (skip `Usage of <binary path>:` header).
    let help_out = Command::new(mahoro_bin())
        .arg("-h")
        .output()
        .expect("run mahoro -h");
    assert_eq!(help_out.status.code(), Some(0));
    let stderr = String::from_utf8(help_out.stderr).expect("utf8");
    let flag_lines: String = stderr.lines().skip(1).collect::<Vec<_>>().join("\n");
    assert!(!flag_lines.contains("-lint"), "{stderr}");
    assert!(!flag_lines.contains("--json"), "{stderr}");
    assert!(!flag_lines.contains("--strict"), "{stderr}");

    // Invalid lint flag returns exit code 2.
    let bad_lint = Command::new(mahoro_bin())
        .args(["lint", "--not-a-flag"])
        .output()
        .expect("run mahoro lint --not-a-flag");
    assert_eq!(bad_lint.status.code(), Some(2));
}

#[test]
fn lint_reads_stdin_and_reports_yaml_syntax_errors_with_exit_code_1() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut child = Command::new(mahoro_bin())
        .args(["lint", "--json", "-d"])
        .arg(dir.path())
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mahoro lint -f -");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"mode: rule\nrules: [unclosed\n")
        .unwrap();
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(1));
    let report: LintReport = serde_json::from_slice(&out.stdout).expect("parse error json");
    assert_eq!(report.schema_version, LINT_SCHEMA_VERSION);
    assert_eq!(report.source, "<stdin>");
    assert_eq!(report.summary.errors, 1);
    assert_eq!(report.findings[0].code, "config.yaml-syntax");
    assert!(report.findings[0].location.is_some());
}
