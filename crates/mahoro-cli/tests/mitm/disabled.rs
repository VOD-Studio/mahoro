use std::process::Command;

use crate::common::bin;

#[test]
fn non_mitm_build_rejects_mitm_enable_and_generate() {
    let work = tempfile::tempdir().unwrap();
    let home = work.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let cfg = work.path().join("config.yaml");
    std::fs::write(&cfg, "mixed-port: 0\nmitm:\n  enable: true\n").unwrap();

    let test_out = Command::new(bin())
        .args(["-t", "-d"])
        .arg(&home)
        .arg("-f")
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(!test_out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );
    assert!(combined.contains("mitm is disabled"), "{combined}");

    let run_out = Command::new(bin())
        .args(["-d"])
        .arg(&home)
        .arg("-f")
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(!run_out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert!(combined.contains("mitm is disabled"), "{combined}");

    let gen_out = Command::new(bin())
        .args(["generate", "mitm-ca"])
        .output()
        .unwrap();
    assert!(!gen_out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&gen_out.stdout),
        String::from_utf8_lossy(&gen_out.stderr)
    );
    assert!(combined.contains("mitm is disabled"), "{combined}");

    std::fs::write(&cfg, "http-engine:\n  request-rules: []\n").unwrap();
    let empty_rules = Command::new(bin())
        .args(["-t", "-d"])
        .arg(&home)
        .arg("-f")
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(empty_rules.status.success(), "{empty_rules:?}");

    // M2 blocks (`http-engine`, `rewrite`, `map-local`) are also rejected in low-memory builds.
    for (yaml, expected) in [
        (
            "mixed-port: 0\nhttp-engine:\n  enable: true\n",
            "http-engine is disabled",
        ),
        (
            "http-engine:\n  request-rules:\n    - 'USER-AGENT,Player/*,DIRECT'\n",
            "http-engine is disabled",
        ),
        (
            "mixed-port: 0\nrewrite:\n  - match: \"^https://a\\\\.test/\"\n    action: reject\n",
            "rewrite is disabled",
        ),
        (
            "mixed-port: 0\nmap-local:\n  - match: \"^https://a\\\\.test/\"\n    body: ok\n",
            "map-local is disabled",
        ),
        (
            "mixed-port: 0\ncapture:\n  enable: true\n",
            "capture is disabled",
        ),
        (
            "mixed-port: 0\nscripts:\n  - name: s1\n    type: http-request\n    match: \"^https://a\"\n    code: \"$done();\"\n",
            "scripts are disabled",
        ),
        (
            "mixed-port: 0\nmodules:\n  - name: m1\n    url: https://example.invalid/a.sgmodule\n",
            "modules are disabled",
        ),
    ] {
        std::fs::write(&cfg, yaml).unwrap();
        let out = Command::new(bin())
            .args(["-t", "-d"])
            .arg(&home)
            .arg("-f")
            .arg(&cfg)
            .output()
            .unwrap();
        assert!(!out.status.success(), "expected failure for {yaml}");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(combined.contains(expected), "{combined}");
    }
}
